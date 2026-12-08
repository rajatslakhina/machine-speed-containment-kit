import CryptoKit
import Foundation

/// Why a proof was refused. Each case maps to one check in `DPoPVerifier`.
public enum ProofRejection: String, Error, Equatable, Sendable {
    case malformed
    case wrongType
    case unsupportedAlgorithm
    case privateKeyInHeader
    case badSignature
    case methodMismatch
    case urlMismatch
    case outsideTimeWindow
    case missingJTI
    case replayed
    case replayCacheFull
    case tokenHashMismatch
    /// The proof is validly signed, but by a key other than the one the
    /// access token is bound to. This is the stolen-token case.
    case keyNotBound
}

public enum ProofVerdict: Equatable, Sendable {
    case valid(thumbprint: String)
    case rejected(ProofRejection)
}

/// Server-side proof verification. `mutating` because a correct verifier
/// must remember every `jti` it has accepted within the time window.
public protocol ProofVerifying: Sendable {
    mutating func verify(
        _ proof: String,
        method: String,
        url: String,
        accessToken: String?,
        boundThumbprint: String?,
        nowMillis: Int64
    ) -> ProofVerdict
}

/// A strict RFC 9449 verifier with a bounded replay cache.
///
/// The replay cache fails closed: when it is full of unexpired entries, new
/// proofs are rejected with `.replayCacheFull` rather than accepted
/// unrecorded, because accepting a proof you cannot remember is exactly
/// what lets a captured proof be replayed.
public struct DPoPVerifier: ProofVerifying {
    public struct Configuration: Sendable, Equatable {
        /// How far in the past `iat` may be.
        public var maxAgeMillis: Int64
        /// How far in the future `iat` may be (clock skew).
        public var maxSkewMillis: Int64
        /// Upper bound on remembered `jti`s.
        public var replayCacheCapacity: Int
        /// Upper bound on the size of a proof, to cap parsing cost.
        public var maxProofBytes: Int

        public init(maxAgeMillis: Int64 = 60_000, maxSkewMillis: Int64 = 5_000,
                    replayCacheCapacity: Int = 10_000, maxProofBytes: Int = 8_192) {
            self.maxAgeMillis = max(0, maxAgeMillis)
            self.maxSkewMillis = max(0, maxSkewMillis)
            self.replayCacheCapacity = max(1, replayCacheCapacity)
            self.maxProofBytes = max(256, maxProofBytes)
        }
    }

    public let configuration: Configuration
    /// thumbprint|jti → the time after which the entry can be forgotten.
    private var seen: [String: Int64] = [:]

    public init(configuration: Configuration = Configuration()) {
        self.configuration = configuration
    }

    /// Number of remembered proofs; exposed for tests and metrics.
    public var replayCacheCount: Int { seen.count }

    public mutating func verify(
        _ proof: String,
        method: String,
        url: String,
        accessToken: String?,
        boundThumbprint: String?,
        nowMillis: Int64
    ) -> ProofVerdict {
        guard proof.utf8.count <= configuration.maxProofBytes else { return .rejected(.malformed) }
        let parts = proof.split(separator: ".", omittingEmptySubsequences: false)
        guard parts.count == 3,
              let headerData = Base64URL.decode(String(parts[0])),
              let claimsData = Base64URL.decode(String(parts[1])),
              let signatureData = Base64URL.decode(String(parts[2]))
        else { return .rejected(.malformed) }

        // Look at the raw header first: Codable would silently drop a
        // private-key member ("d"), and a proof carrying one is hostile.
        guard let rawHeader = try? JSONSerialization.jsonObject(with: headerData) as? [String: Any],
              let rawJWK = rawHeader["jwk"] as? [String: Any]
        else { return .rejected(.malformed) }
        guard rawJWK["d"] == nil else { return .rejected(.privateKeyInHeader) }

        guard let header = try? JSONDecoder().decode(DPoPHeader.self, from: headerData),
              let claims = try? JSONDecoder().decode(DPoPClaims.self, from: claimsData)
        else { return .rejected(.malformed) }
        guard header.typ == "dpop+jwt" else { return .rejected(.wrongType) }
        guard header.alg == "ES256" else { return .rejected(.unsupportedAlgorithm) }

        guard let publicKey = header.jwk.cryptoKitKey(),
              signatureData.count == 64,
              let signature = try? P256.Signing.ECDSASignature(rawRepresentation: signatureData)
        else { return .rejected(.badSignature) }
        let signingInput = Data("\(parts[0]).\(parts[1])".utf8)
        guard publicKey.isValidSignature(signature, for: signingInput) else { return .rejected(.badSignature) }

        guard claims.htm == method.uppercased() else { return .rejected(.methodMismatch) }
        guard let expectedHTU = normalizedHTU(url), claims.htu == expectedHTU else { return .rejected(.urlMismatch) }

        let iatMillis = Saturating.multiply(claims.iat, 1_000)
        let oldest = Saturating.subtract(nowMillis, configuration.maxAgeMillis)
        let newest = Saturating.add(nowMillis, configuration.maxSkewMillis)
        guard iatMillis >= oldest, iatMillis <= newest else { return .rejected(.outsideTimeWindow) }

        guard !claims.jti.isEmpty, claims.jti.utf8.count <= 128 else { return .rejected(.missingJTI) }

        if let accessToken {
            guard claims.ath == accessTokenHash(accessToken) else { return .rejected(.tokenHashMismatch) }
        }

        let thumbprint = header.jwk.thumbprint
        if let boundThumbprint, thumbprint != boundThumbprint { return .rejected(.keyNotBound) }

        // Replay check last, and only record proofs that passed everything
        // else, so garbage cannot fill the cache.
        let cacheKey = "\(thumbprint)|\(claims.jti)"
        if let expiry = seen[cacheKey], expiry > nowMillis { return .rejected(.replayed) }
        if seen.count >= configuration.replayCacheCapacity {
            seen = seen.filter { $0.value > nowMillis }
        }
        guard seen.count < configuration.replayCacheCapacity else { return .rejected(.replayCacheFull) }
        // An entry must outlive the window in which its iat stays acceptable.
        seen[cacheKey] = Saturating.add(iatMillis, Saturating.add(configuration.maxAgeMillis, 1))
        return .valid(thumbprint: thumbprint)
    }
}
