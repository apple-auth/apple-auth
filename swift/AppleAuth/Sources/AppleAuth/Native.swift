import Foundation
import apple_auth

public struct AppleAuthError: Error, LocalizedError, Sendable {
    public let code: Int32
    public let message: String
    public var errorDescription: String? { message }

    internal init(_ message: String, code: Int32 = -1) {
        self.message = message
        self.code = code
    }
}

internal func checkCore(_ status: aauth_status) throws {
    if status != AAUTH_OK {
        throw AppleAuthError(String(cString: aauth_last_error()), code: Int32(status.rawValue))
    }
}

internal func checkClient(_ status: aauth_status) throws {
    if status != AAUTH_OK {
        throw AppleAuthError(String(cString: aauth_client_last_error()), code: Int32(status.rawValue))
    }
}

internal func clientData(_ body: (UnsafeMutablePointer<aauth_client_buffer>) -> aauth_status) throws -> Data {
    var buffer = aauth_client_buffer(data: nil, size: 0)
    defer { aauth_client_buffer_free(&buffer) }
    try checkClient(body(&buffer))
    guard let bytes = buffer.data else { return Data() }
    return Data(bytes: bytes, count: buffer.size)
}

internal func withAccount<Value>(_ plist: Data, _ body: (OpaquePointer) throws -> Value) throws -> Value {
    var handle: OpaquePointer?
    try plist.withUnsafeBytes { raw in
        try checkClient(aauth_account_session_from_plist(raw.bindMemory(to: UInt8.self).baseAddress, raw.count, &handle))
    }
    guard let handle else { throw AppleAuthError("Account session returned no handle") }
    defer { aauth_account_session_free(handle) }
    return try body(handle)
}

private func coreData(_ body: (UnsafeMutablePointer<UInt8>?, Int, UnsafeMutablePointer<Int>) -> aauth_status) throws -> Data {
    var count = 0
    try checkCore(body(nil, 0, &count))
    var output = Data(count: count)
    try output.withUnsafeMutableBytes { raw in
        try checkCore(body(raw.bindMemory(to: UInt8.self).baseAddress, count, &count))
    }
    return output.prefix(count)
}

// Single-pass when the signature fits in the initial buffer (standard SAP 200/210 signatures are <= 565 bytes).
private func sapData(_ body: (UnsafeMutablePointer<UInt8>?, Int, UnsafeMutablePointer<Int>) -> aauth_status) throws -> Data {
    var output = Data(count: 640)
    var count = 0
    let status = output.withUnsafeMutableBytes { raw in
        body(raw.bindMemory(to: UInt8.self).baseAddress, 640, &count)
    }
    if status == AAUTH_OK {
        return output.prefix(count)
    }
    guard status == AAUTH_BUFFER_TOO_SMALL else {
        try checkCore(status)
        return Data()
    }
    output = Data(count: count)
    try output.withUnsafeMutableBytes { raw in
        try checkCore(body(raw.bindMemory(to: UInt8.self).baseAddress, count, &count))
    }
    return output.prefix(count)
}

public final class SRPHandshake {
    public enum PasswordProtocol: String, Sendable { case s2k, s2k_fo }
    private let handle: OpaquePointer

    public convenience init() throws { try self.init(secret: Data()) }

    internal init(secret: Data) throws {
        var value: OpaquePointer?
        try secret.withUnsafeBytes { raw in
            try checkCore(aauth_srp_create(raw.bindMemory(to: UInt8.self).baseAddress, raw.count, &value))
        }
        guard let value else { throw AppleAuthError("SRP initialization returned no session") }
        handle = value
    }

    deinit { aauth_srp_free(handle) }

    public var publicKey: Data {
        get throws { try coreData { aauth_srp_public_key(handle, $0, $1, $2) } }
    }

    public func complete(user: String, password: String, salt: Data, serverPublicKey: Data,
                         iterations: Int32, protocol method: PasswordProtocol) throws -> SRPProof {
        guard !user.contains("\0"), !password.contains("\0") else {
            throw AppleAuthError("Credentials must not contain a NUL character")
        }
        var value: OpaquePointer?
        try salt.withUnsafeBytes { saltBytes in
            try serverPublicKey.withUnsafeBytes { serverBytes in
                try checkCore(aauth_srp_complete(handle, user, password,
                    saltBytes.bindMemory(to: UInt8.self).baseAddress, saltBytes.count,
                    serverBytes.bindMemory(to: UInt8.self).baseAddress, serverBytes.count,
                    iterations, method.rawValue, &value))
            }
        }
        guard let value else { throw AppleAuthError("SRP challenge returned no proof") }
        return SRPProof(handle: value)
    }
}

public final class SRPProof {
    private let handle: OpaquePointer
    internal init(handle: OpaquePointer) { self.handle = handle }
    deinit { aauth_srp_proof_free(handle) }

    public var clientProof: Data {
        get throws { try coreData { aauth_srp_client_proof(handle, $0, $1, $2) } }
    }

    public func verify(serverProof: Data, decrypt encryptedSession: Data) throws -> Data {
        try serverProof.withUnsafeBytes { proof in
            try encryptedSession.withUnsafeBytes { encrypted in
                try coreData {
                    aauth_srp_verify_session(handle,
                        proof.bindMemory(to: UInt8.self).baseAddress, proof.count,
                        encrypted.bindMemory(to: UInt8.self).baseAddress, encrypted.count, $0, $1, $2)
                }
            }
        }
    }
}

public enum SAPPlatform: UInt32, Sendable, Codable {
    case macOS = 1
    case android = 66
}

public enum SAPVersion: UInt32, Sendable, Codable {
    case v200 = 200
    case v210 = 210
}

public struct SAPEntropy: Sendable {
    public let initial: Data
    public let profile: Data
    public let certificate: Data

    public init(initial: Data, profile: Data, certificate: Data) throws {
        guard initial.count == 104,
              profile.count == 33,
              certificate.count == 78 else {
            throw AppleAuthError("Expected SAP entropy sizes 104, 33 and 78 bytes")
        }
        self.initial = initial
        self.profile = profile
        self.certificate = certificate
    }
}

public final class SAPSession {
    private let handle: OpaquePointer

    public init(certificate: Data, platform: SAPPlatform = .android,
                version: SAPVersion = .v200, entropy: SAPEntropy? = nil) throws {
        var value: OpaquePointer?
        try certificate.withUnsafeBytes { cert in
            if let entropy {
                try entropy.initial.withUnsafeBytes { initBytes in
                    try entropy.profile.withUnsafeBytes { profBytes in
                        try entropy.certificate.withUnsafeBytes { certEnt in
                            try checkCore(aauth_sap_create(
                                cert.bindMemory(to: UInt8.self).baseAddress, cert.count,
                                platform.rawValue, version.rawValue,
                                initBytes.bindMemory(to: UInt8.self).baseAddress,
                                profBytes.bindMemory(to: UInt8.self).baseAddress,
                                certEnt.bindMemory(to: UInt8.self).baseAddress,
                                &value))
                        }
                    }
                }
            } else {
                try checkCore(aauth_sap_create(
                    cert.bindMemory(to: UInt8.self).baseAddress, cert.count,
                    platform.rawValue, version.rawValue,
                    nil, nil, nil, &value))
            }
        }
        guard let value else { throw AppleAuthError("SAP initialization returned no session") }
        handle = value
    }

    deinit { aauth_sap_free(handle) }

    public var version: SAPVersion {
        get throws {
            var raw: UInt32 = 0
            try checkCore(aauth_sap_version(handle, &raw))
            guard let resolved = SAPVersion(rawValue: raw) else {
                throw AppleAuthError("Unknown SAP version")
            }
            return resolved
        }
    }

    public var ready: Bool {
        get throws {
            var flag: Int32 = 0
            try checkCore(aauth_sap_ready(handle, &flag))
            return flag != 0
        }
    }

    public var primed: Bool {
        get throws {
            var flag: Int32 = 0
            try checkCore(aauth_sap_primed(handle, &flag))
            return flag != 0
        }
    }

    public var request: Data {
        get throws { try coreData { aauth_sap_request(handle, $0, $1, $2) } }
    }

    public func finish(reply: Data) throws {
        try reply.withUnsafeBytes { raw in
            try checkCore(aauth_sap_finish(handle, raw.bindMemory(to: UInt8.self).baseAddress, raw.count))
        }
    }

    public func prime(action: UInt32 = 0x64, body: Data = Data(), nonce: Data? = nil) throws -> Data {
        if let nonce, nonce.count != 16 {
            throw AppleAuthError("SAP nonce must be 16 bytes")
        }
        return try body.withUnsafeBytes { bodyBytes in
            if let nonce {
                return try nonce.withUnsafeBytes { nonceBytes in
                    try sapData {
                        aauth_sap_prime(handle, action,
                            bodyBytes.bindMemory(to: UInt8.self).baseAddress, bodyBytes.count,
                            nonceBytes.bindMemory(to: UInt8.self).baseAddress, $0, $1, $2)
                    }
                }
            }
            return try sapData {
                aauth_sap_prime(handle, action,
                    bodyBytes.bindMemory(to: UInt8.self).baseAddress, bodyBytes.count,
                    nil, $0, $1, $2)
            }
        }
    }

    public func verifyResponse(_ response: Data, body: Data = Data()) throws {
        try response.withUnsafeBytes { respBytes in
            try body.withUnsafeBytes { bodyBytes in
                try checkCore(aauth_sap_verify_response(handle,
                    respBytes.bindMemory(to: UInt8.self).baseAddress, respBytes.count,
                    bodyBytes.bindMemory(to: UInt8.self).baseAddress, bodyBytes.count))
            }
        }
    }

    public func sign(body: Data = Data(), nonce: Data? = nil) throws -> Data {
        if let nonce, nonce.count != 16 {
            throw AppleAuthError("SAP nonce must be 16 bytes")
        }
        return try body.withUnsafeBytes { bodyBytes in
            if let nonce {
                return try nonce.withUnsafeBytes { nonceBytes in
                    try sapData {
                        aauth_sap_sign(handle,
                            bodyBytes.bindMemory(to: UInt8.self).baseAddress, bodyBytes.count,
                            nonceBytes.bindMemory(to: UInt8.self).baseAddress, $0, $1, $2)
                    }
                }
            }
            return try sapData {
                aauth_sap_sign(handle,
                    bodyBytes.bindMemory(to: UInt8.self).baseAddress, bodyBytes.count,
                    nil, $0, $1, $2)
            }
        }
    }
}
