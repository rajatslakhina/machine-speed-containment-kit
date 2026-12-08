import CryptoKit
import Foundation

/// An instruction from the server to one device session: contain now, or
/// release after human review. Orders arrive two ways, a silent push (fast,
/// best-effort) and in the body of any refused request (slower, but
/// guaranteed on the device's next call), so both carry the same signed form.
public struct ContainmentOrder: Sendable, Equatable, Codable {
    public enum Action: String, Sendable, Codable {
        case contain
        case release
    }

    public let action: Action
    public let sessionID: String
    /// Strictly increasing per session. The device ignores any order whose
    /// sequence is not above the last one it applied, so a captured order
    /// cannot be replayed to flip state back.
    public let sequence: Int64
    public let issuedAtMillis: Int64
    /// A short machine-readable code, e.g. "velocity_trip".
    public let reason: String

    static let maxFieldBytes = 128

    public init(action: Action, sessionID: String, sequence: Int64, issuedAtMillis: Int64, reason: String) {
        self.action = action
        self.sessionID = sessionID
        self.sequence = sequence
        self.issuedAtMillis = issuedAtMillis
        self.reason = reason
    }

    /// True when every field can go into the canonical form unambiguously.
    var isWellFormed: Bool {
        !sessionID.isEmpty && !reason.isEmpty
            && sessionID.utf8.count <= Self.maxFieldBytes && reason.utf8.count <= Self.maxFieldBytes
            && !sessionID.contains("|") && !reason.contains("|")
            && sequence > 0
    }

    /// The exact bytes that are signed, UTF-8:
    /// `msc-order-v1|<action>|<sessionID>|<sequence>|<issuedAtMillis>|<reason>`.
    /// Versioned so the format can change.
    public var canonicalBytes: Data {
        Data("msc-order-v1|\(action.rawValue)|\(sessionID)|\(sequence)|\(issuedAtMillis)|\(reason)".utf8)
    }
}

public struct SignedContainmentOrder: Sendable, Equatable, Codable {
    public let order: ContainmentOrder
    /// Raw 64-byte ES256 signature (`r || s`) over `order.canonicalBytes`.
    public let signature: Data

    public init(order: ContainmentOrder, signature: Data) {
        self.order = order
        self.signature = signature
    }
}

/// Signs orders on the server. The device pins `publicKeyRepresentation`.
struct OrderSigner: Sendable {
    private let key: P256.Signing.PrivateKey

    init() { key = P256.Signing.PrivateKey() }

    var publicKeyRepresentation: Data { key.publicKey.rawRepresentation }

    func sign(_ order: ContainmentOrder) -> SignedContainmentOrder? {
        guard order.isWellFormed,
              let signature = try? key.signature(for: order.canonicalBytes)
        else { return nil }
        return SignedContainmentOrder(order: order, signature: signature.rawRepresentation)
    }
}

public enum OrderRejection: String, Error, Equatable, Sendable {
    case malformed
    case badSignature
    case wrongSession
    case staleSequence
    case tooOld
    case fromTheFuture
}

/// Checks an order against the server key the app shipped with.
public struct OrderVerifier: Sendable {
    private let publicKey: P256.Signing.PublicKey
    public let maxAgeMillis: Int64
    public let maxSkewMillis: Int64

    /// - Parameter pinnedPublicKey: the raw P-256 public key of the server's
    ///   order-signing key, compiled into the app.
    public init?(pinnedPublicKey: Data, maxAgeMillis: Int64 = 86_400_000, maxSkewMillis: Int64 = 300_000) {
        guard let key = try? P256.Signing.PublicKey(rawRepresentation: pinnedPublicKey) else { return nil }
        publicKey = key
        self.maxAgeMillis = max(0, maxAgeMillis)
        self.maxSkewMillis = max(0, maxSkewMillis)
    }

    public func check(
        _ signed: SignedContainmentOrder,
        expectedSessionID: String?,
        lastAppliedSequence: Int64,
        nowMillis: Int64
    ) -> OrderRejection? {
        let order = signed.order
        guard order.isWellFormed, signed.signature.count == 64,
              let signature = try? P256.Signing.ECDSASignature(rawRepresentation: signed.signature)
        else { return .malformed }
        guard publicKey.isValidSignature(signature, for: order.canonicalBytes) else { return .badSignature }
        guard let expectedSessionID, order.sessionID == expectedSessionID else { return .wrongSession }
        guard order.sequence > lastAppliedSequence else { return .staleSequence }
        guard order.issuedAtMillis >= Saturating.subtract(nowMillis, maxAgeMillis) else { return .tooOld }
        guard order.issuedAtMillis <= Saturating.add(nowMillis, maxSkewMillis) else { return .fromTheFuture }
        return nil
    }
}
