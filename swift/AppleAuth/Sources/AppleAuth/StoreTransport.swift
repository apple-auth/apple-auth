import Foundation
import apple_auth

public enum StoreTransportKind: UInt32, Sendable {
    case testFlight = 0
    case appStoreMac = 1
}

/// Removes dpInfo transport while retaining FairPlay content encryption.
/// Feed consecutive 32768-byte chunks; only the final chunk may be shorter.
/// Requires the regular client, but no downloads feature or HTTP transport.
public final class StoreTransport: @unchecked Sendable {
    private let lock = NSLock()
    private var handle: OpaquePointer?

    public init(kind: StoreTransportKind = .testFlight, hardware: Data, dpInfo: Data) throws {
        var native: OpaquePointer?
        try hardware.withUnsafeBytes { hardware in
            try dpInfo.withUnsafeBytes { info in
                try checkClient(aauth_store_transport_create(
                    aauth_store_transport_kind(rawValue: kind.rawValue),
                    hardware.bindMemory(to: UInt8.self).baseAddress, hardware.count,
                    info.bindMemory(to: UInt8.self).baseAddress, info.count, &native))
            }
        }
        guard let native else { throw AppleAuthError("Transport initialization returned no handle") }
        handle = native
    }

    public func decryptChunk(_ data: Data) throws -> Data {
        lock.lock(); defer { lock.unlock() }
        guard let handle else { throw AppleAuthError("Store transport is closed") }
        guard !data.isEmpty, data.count <= 32768 else {
            throw AppleAuthError("Transport chunks must contain 1...32768 bytes")
        }
        var output = data
        try output.withUnsafeMutableBytes { bytes in
            try checkClient(aauth_store_transport_decrypt_chunk(handle,
                bytes.bindMemory(to: UInt8.self).baseAddress, bytes.count))
        }
        return output
    }

    public func close() {
        lock.lock(); defer { lock.unlock() }
        if let handle { aauth_store_transport_free(handle) }
        handle = nil
    }
    deinit { if let handle { aauth_store_transport_free(handle) } }
}
