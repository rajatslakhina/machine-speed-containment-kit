import CryptoKit
import Foundation

/// The public half of a P-256 proof key as a JWK (RFC 7517), plus its
/// RFC 7638 thumbprint. The thumbprint is what a server binds a token to
/// (`cnf.jkt` in RFC 9449), so a token is only usable alongside a proof
/// signed by this exact key.
public struct PublicJWK: Sendable, Equatable, Codable {
    public let kty: String
    public let crv: String
    public let x: String
    public let y: String

    init(x: String, y: String) {
        kty = "EC"
        crv = "P-256"
        self.x = x
        self.y = y
    }

    /// RFC 7638: SHA-256 over the required members in lexicographic order,
    /// with no whitespace, base64url-encoded.
    public var thumbprint: String {
        let canonical = #"{"crv":"\#(crv)","kty":"\#(kty)","x":"\#(x)","y":"\#(y)"}"#
        return Base64URL.encode(Data(SHA256.hash(data: Data(canonical.utf8))))
    }

    /// Rebuilds a CryptoKit key, or nil when the JWK is not a valid P-256 point.
    func cryptoKitKey() -> P256.Signing.PublicKey? {
        guard kty == "EC", crv == "P-256",
              let xData = Base64URL.decode(x), xData.count == 32,
              let yData = Base64URL.decode(y), yData.count == 32
        else { return nil }
        var x963 = Data([0x04])
        x963.append(xData)
        x963.append(yData)
        return try? P256.Signing.PublicKey(x963Representation: x963)
    }

    /// The JWK of a CryptoKit P-256 public key, for apps that implement
    /// their own `ProofKey` (for example one restored from the Keychain).
    public init?(p256 key: P256.Signing.PublicKey) {
        guard let jwk = PublicJWK.from(key) else { return nil }
        self = jwk
    }

    static func from(_ key: P256.Signing.PublicKey) -> PublicJWK? {
        let x963 = key.x963Representation
        // Uncompressed SEC1 point: 0x04 || X (32 bytes) || Y (32 bytes).
        guard x963.count == 65, x963.first == 0x04 else { return nil }
        let x = x963.subdata(in: 1..<33)
        let y = x963.subdata(in: 33..<65)
        return PublicJWK(x: Base64URL.encode(x), y: Base64URL.encode(y))
    }
}

/// A key that can sign DPoP proofs. The private half never leaves the
/// conforming type; callers only ever see the public JWK and signatures.
public protocol ProofKey: Sendable {
    var publicJWK: PublicJWK { get }
    /// Whether the private key lives in tamper-resistant hardware and
    /// cannot be exported. Servers can use this to narrow scopes.
    var isHardwareBacked: Bool { get }
    /// Returns a 64-byte raw `r || s` ES256 signature over `message`.
    func sign(_ message: Data) throws -> Data
}

public enum ProofKeyError: Error, Equatable, Sendable {
    case hardwareUnavailable
    case keyGenerationFailed
    case keyRestoreFailed
    case malformedPublicKey
}

/// A software P-256 key. Exportable in principle, so it reports
/// `isHardwareBacked == false`. Used where no Secure Enclave key can be
/// made (for example a CI runner), in the tests and the drill, and as
/// the attacker's key in the drill.
public struct SoftwareProofKey: ProofKey {
    private let privateKey: P256.Signing.PrivateKey
    public let publicJWK: PublicJWK
    public var isHardwareBacked: Bool { false }

    public init() throws {
        let key = P256.Signing.PrivateKey()
        guard let jwk = PublicJWK.from(key.publicKey) else { throw ProofKeyError.malformedPublicKey }
        privateKey = key
        publicJWK = jwk
    }

    public func sign(_ message: Data) throws -> Data {
        try privateKey.signature(for: message).rawRepresentation
    }
}

/// A Secure Enclave P-256 key. The private key is generated inside the
/// enclave and cannot be read out, so a token bound to it cannot be used
/// from another device even if the token itself is stolen.
public struct SecureEnclaveProofKey: ProofKey {
    private let privateKey: SecureEnclave.P256.Signing.PrivateKey
    public let publicJWK: PublicJWK
    public var isHardwareBacked: Bool { true }

    public init() throws {
        guard SecureEnclave.isAvailable else { throw ProofKeyError.hardwareUnavailable }
        let key: SecureEnclave.P256.Signing.PrivateKey
        do {
            key = try SecureEnclave.P256.Signing.PrivateKey()
        } catch {
            throw ProofKeyError.keyGenerationFailed
        }
        guard let jwk = PublicJWK.from(key.publicKey) else { throw ProofKeyError.malformedPublicKey }
        privateKey = key
        publicJWK = jwk
    }

    /// Restores a key from `dataRepresentation`. The blob is an encrypted
    /// handle that only this device's Secure Enclave can use, so it is safe
    /// to keep in the Keychain; it is useless anywhere else.
    public init(dataRepresentation: Data) throws {
        guard SecureEnclave.isAvailable else { throw ProofKeyError.hardwareUnavailable }
        let key: SecureEnclave.P256.Signing.PrivateKey
        do {
            key = try SecureEnclave.P256.Signing.PrivateKey(dataRepresentation: dataRepresentation)
        } catch {
            throw ProofKeyError.keyRestoreFailed
        }
        guard let jwk = PublicJWK.from(key.publicKey) else { throw ProofKeyError.malformedPublicKey }
        privateKey = key
        publicJWK = jwk
    }

    /// The enclave's opaque handle for this key, for persisting across launches.
    public var dataRepresentation: Data { privateKey.dataRepresentation }

    public func sign(_ message: Data) throws -> Data {
        try privateKey.signature(for: message).rawRepresentation
    }
}

/// How to behave when the Secure Enclave is not available.
public enum HardwareKeyPolicy: Sendable, Equatable {
    /// Throw the enclave's error (`hardwareUnavailable` or `keyGenerationFailed`).
    case requireHardware
    /// Fall back to a software key when the enclave is absent or refuses to
    /// make a key, and say so through `isHardwareBacked`. The flag is
    /// self-reported: a server that must *trust* it needs App Attest too.
    case allowSoftwareFallback
}

public enum ProofKeyFactory {
    /// Makes a device-bound proof key, preferring the Secure Enclave.
    public static func makeDeviceKey(policy: HardwareKeyPolicy) throws -> any ProofKey {
        do {
            return try SecureEnclaveProofKey()
        } catch let error as ProofKeyError
                    where policy == .allowSoftwareFallback
                    && (error == .hardwareUnavailable || error == .keyGenerationFailed) {
            // The enclave is absent (for example on a CI runner) or refused to make a key.
            return try SoftwareProofKey()
        }
    }
}
