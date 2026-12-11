import Foundation

public struct HTTPDownloadResponse: Sendable {
    public let status: Int
    public let contentLength: Int64
    public init(status: Int, contentLength: Int64 = -1) {
        self.status = status
        self.contentLength = contentLength
    }
}

/// Write the signed CDN URL to the supplied new file. Verify TLS, follow only
/// HTTPS redirects, omit account cookies/headers and cooperate with cancellation.
/// The SDK validates the response and removes partial files on failure.
public typealias HTTPDownloadTransport =
    @Sendable (_ source: URL, _ destination: URL) async throws -> HTTPDownloadResponse

internal final class SystemDownload: NSObject, URLSessionDownloadDelegate, @unchecked Sendable {
    private final class Pending {
        let destination: URL
        let continuation: CheckedContinuation<HTTPDownloadResponse, Error>
        var redirects = 0
        init(_ destination: URL, _ continuation: CheckedContinuation<HTTPDownloadResponse, Error>) {
            self.destination = destination
            self.continuation = continuation
        }
    }
    private let lock = NSLock()
    private var pending: [Int: Pending] = [:]
    private lazy var session: URLSession = {
        let configuration = URLSessionConfiguration.ephemeral
        configuration.httpShouldSetCookies = false
        configuration.httpCookieStorage = nil
        configuration.urlCredentialStorage = nil
        configuration.urlCache = nil
        configuration.timeoutIntervalForRequest = 90
        configuration.timeoutIntervalForResource = 600
        return URLSession(configuration: configuration, delegate: self, delegateQueue: nil)
    }()

    func close() { session.invalidateAndCancel() }

    func download(_ source: URL, to destination: URL) async throws -> HTTPDownloadResponse {
        guard source.scheme == "https", source.user == nil, source.password == nil else {
            throw AppleAuthError("Only HTTPS downloads are supported")
        }
        let ticket = NetworkTicket()
        return try await withTaskCancellationHandler {
            try Task.checkCancellation()
            return try await withCheckedThrowingContinuation { continuation in
                let task = session.downloadTask(with: source)
                lock.lock()
                pending[task.taskIdentifier] = Pending(destination, continuation)
                lock.unlock()
                ticket.start(task)
            }
        } onCancel: { ticket.cancel() }
    }

    private func finish(_ task: URLSessionTask, _ result: Result<HTTPDownloadResponse, Error>) {
        lock.lock()
        let value = pending.removeValue(forKey: task.taskIdentifier)
        lock.unlock()
        value?.continuation.resume(with: result)
    }

    func urlSession(_ session: URLSession, task: URLSessionTask,
                    willPerformHTTPRedirection response: HTTPURLResponse, newRequest request: URLRequest,
                    completionHandler: @escaping (URLRequest?) -> Void) {
        lock.lock()
        let value = pending[task.taskIdentifier]
        value?.redirects += 1
        let allowed = value != nil && value!.redirects <= 5 && request.url?.scheme == "https" &&
            request.url?.user == nil && request.url?.password == nil
        lock.unlock()
        if allowed, let url = request.url {
            completionHandler(URLRequest(url: url))
        } else {
            finish(task, .failure(AppleAuthError("Invalid download redirect")))
            completionHandler(nil)
            task.cancel()
        }
    }

    func urlSession(_ session: URLSession, downloadTask: URLSessionDownloadTask,
                    didWriteData bytesWritten: Int64, totalBytesWritten: Int64,
                    totalBytesExpectedToWrite: Int64) {
        if totalBytesWritten > 1 << 34 || totalBytesExpectedToWrite > 1 << 34 {
            finish(downloadTask, .failure(AppleAuthError("Download exceeds 16 GiB")))
            downloadTask.cancel()
        }
    }

    func urlSession(_ session: URLSession, downloadTask: URLSessionDownloadTask,
                    didFinishDownloadingTo location: URL) {
        lock.lock()
        let value = pending[downloadTask.taskIdentifier]
        lock.unlock()
        guard let value else { return }
        do {
            guard let response = downloadTask.response as? HTTPURLResponse,
                  response.url?.scheme == "https", response.statusCode == 200 else {
                throw AppleAuthError("Download HTTP response rejected")
            }
            let size = try location.resourceValues(forKeys: [.fileSizeKey]).fileSize ?? 0
            guard size > 0, UInt64(size) <= 1 << 34,
                  response.expectedContentLength < 0 || Int64(size) == response.expectedContentLength else {
                throw AppleAuthError("Download size differs from the response")
            }
            try FileManager.default.setAttributes([.posixPermissions: 0o600], ofItemAtPath: location.path)
            try FileManager.default.moveItem(at: location, to: value.destination)
            finish(downloadTask, .success(HTTPDownloadResponse(status: response.statusCode,
                contentLength: response.expectedContentLength)))
        } catch { finish(downloadTask, .failure(error)) }
    }

    func urlSession(_ session: URLSession, task: URLSessionTask, didCompleteWithError error: Error?) {
        if let error { finish(task, .failure(error)) }
    }
}
