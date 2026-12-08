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

/// A strict RFC 9449 verifier with a bounded, per-key replay cache.
///
/// The replay cache fails closed: when a bound is hit, new proofs are
/// rejected with `.replayCacheFull` rather than accepted unrecorded,
/// because accepting a proof you cannot remember is exactly what lets a
/// captured proof be replayed.
///
/// Failing closed turns a *shared* cache into a lockout lever, so there is
/// no shared pool of entries. Each key (thumbprint) has its own cache of at
/// most `maxEntriesPerKey` live proofs: a key that floods can only exhaust
/// itself. The number of keys tracked at once is bounded by
/// `maxTrackedKeys`; keys whose proofs have all expired are dropped first,
/// and only a brand-new key is refused when the table is still full.
/// Worst-case memory is `maxTrackedKeys × maxEntriesPerKey` entries.
public struct DPoPVerifier: ProofVerifying {
    public struct Configuration: Sendable, Equatable {
        /// How far in the past `iat` may be.
        public var maxAgeMillis: Int64
        /// How far in the future `iat` may be (clock skew).
        public var maxSkewMillis: Int64
        /// Upper bound on keys with live entries. Size it above the number
        /// of sessions the edge allows (`EdgeGuard` enforces this).
        public var maxTrackedKeys: Int
        /// Upper bound on live remembered proofs per key. Must allow at
        /// least the requests a key may legitimately send within
        /// `maxAgeMillis + maxSkewMillis`, the window a proof stays
        /// acceptable (`EdgeGuard` raises it to fit its velocity policy).
        public var maxEntriesPerKey: Int
        /// Upper bound on the size of a proof, to cap parsing cost.
        public var maxProofBytes: Int

        public init(maxAgeMillis: Int64 = 60_000, maxSkewMillis: Int64 = 5_000,
                    maxTrackedKeys: Int = 20_000, maxEntriesPerKey: Int = 1_500,
                    maxProofBytes: Int = 8_192) {
            self.maxAgeMillis = max(0, maxAgeMillis)
            self.maxSkewMillis = max(0, maxSkewMillis)
            self.maxTrackedKeys = max(1, maxTrackedKeys)
            self.maxEntriesPerKey = max(1, maxEntriesPerKey)
            self.maxProofBytes = max(1_024, maxProofBytes)  // a real ES256 proof is ~600 bytes
        }

        /// Re-applies the bounds to fields that were set after construction.
        var clamped: Configuration {
            Configuration(maxAgeMillis: maxAgeMillis, maxSkewMillis: maxSkewMillis,
                          maxTrackedKeys: maxTrackedKeys, maxEntriesPerKey: maxEntriesPerKey,
                          maxProofBytes: maxProofBytes)
        }
    }

    /// One key's remembered proofs: jti → expiry.
    private struct KeyCache {
        var entries: [String: Int64]
        var latestExpiry: Int64
    }

    public let configuration: Configuration
    private var caches: [String: KeyCache] = [:]

    public init(configuration: Configuration = Configuration()) {
        self.configuration = configuration.clamped
    }

    /// Remembered proofs across all keys; exposed for tests and metrics.
    public var replayCacheCount: Int { caches.values.reduce(0) { $0 + $1.entries.count } }
    /// Keys with a cache; exposed for tests and metrics.
    public var trackedKeyCount: Int { caches.count }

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
        // RFC 9449 §4.3: compare htu after normalising both sides. The
        // normalisation is partial (scheme and host case, default port,
        // query, fragment, userinfo); percent-encoding case and dot-segments
        // are compared as sent.
        guard let expectedHTU = normalizedHTU(url), let presentedHTU = normalizedHTU(claims.htu),
              presentedHTU == expectedHTU
        else { return .rejected(.urlMismatch) }

        let iatMillis = Saturating.multiply(claims.iat, 1_000)
        let oldest = Saturating.subtract(nowMillis, configuration.maxAgeMillis)
        let newest = Saturating.add(nowMillis, configuration.maxSkewMillis)
        guard iatMillis >= oldest, iatMillis <= newest else { return .rejected(.outsideTimeWindow) }

        guard !claims.jti.isEmpty, claims.jti.utf8.count <= 128 else { return .rejected(.missingJTI) }

        if let accessToken {
            guard claims.ath == accessTokenHash(accessToken) else { return .rejected(.tokenHashMismatch) }
        }

        // Thumbprint of the *decoded* key, re-encoded canonically, so two
        // spellings of one key can never count as two keys.
        guard let canonicalJWK = PublicJWK.from(publicKey) else { return .rejected(.badSignature) }
        let thumbprint = canonicalJWK.thumbprint
        if let boundThumbprint, thumbprint != boundThumbprint { return .rejected(.keyNotBound) }

        // Replay check last, and only record proofs that passed everything
        // else, so garbage cannot fill a cache.
        // An entry must outlive the window in which its iat stays acceptable.
        let expiry = Saturating.add(iatMillis, Saturating.add(configuration.maxAgeMillis, 1))
        if var cache = caches[thumbprint] {
            if let seenUntil = cache.entries[claims.jti], seenUntil > nowMillis { return .rejected(.replayed) }
            if cache.entries.count >= configuration.maxEntriesPerKey {
                cache.entries = cache.entries.filter { $0.value > nowMillis }  // O(maxEntriesPerKey)
            }
            guard cache.entries.count < configuration.maxEntriesPerKey else {
                caches[thumbprint] = cache
                return .rejected(.replayCacheFull)
            }
            cache.entries[claims.jti] = expiry
            cache.latestExpiry = max(cache.latestExpiry, expiry)
            caches[thumbprint] = cache
        } else {
            if caches.count >= configuration.maxTrackedKeys {
                caches = caches.filter { $0.value.latestExpiry > nowMillis }  // O(keys), only when full
            }
            guard caches.count < configuration.maxTrackedKeys else { return .rejected(.replayCacheFull) }
            caches[thumbprint] = KeyCache(entries: [claims.jti: expiry], latestExpiry: expiry)
        }
        return .valid(thumbprint: thumbprint)
    }
}
