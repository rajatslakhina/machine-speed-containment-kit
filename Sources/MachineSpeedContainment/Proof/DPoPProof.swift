import CryptoKit
import Foundation

/// The JOSE header of a DPoP proof (RFC 9449 §4.2).
struct DPoPHeader: Codable, Equatable {
    let typ: String
    let alg: String
    let jwk: PublicJWK
}

/// The claims of a DPoP proof (RFC 9449 §4.2).
public struct DPoPClaims: Codable, Equatable, Sendable {
    /// Unique per proof; the server's replay cache keys on it.
    public let jti: String
    /// HTTP method, e.g. "POST".
    public let htm: String
    /// Target URI without query or fragment.
    public let htu: String
    /// Issued-at, in seconds since 1970.
    public let iat: Int64
    /// base64url(SHA-256(access token)); binds the proof to one token.
    public let ath: String?
}

public enum DPoPError: Error, Equatable, Sendable {
    case invalidURL
    case signingFailed
}

/// Normalises a URL to the RFC 9449 `htu` form: scheme and host lowercased,
/// default port dropped, query and fragment removed. Returns nil for
/// anything that is not an absolute http(s) URL.
func normalizedHTU(_ raw: String) -> String? {
    guard var components = URLComponents(string: raw),
          let scheme = components.scheme?.lowercased(), scheme == "https" || scheme == "http",
          let host = components.host?.lowercased(), !host.isEmpty
    else { return nil }
    components.scheme = scheme
    components.host = host
    if (scheme == "https" && components.port == 443) || (scheme == "http" && components.port == 80) {
        components.port = nil
    }
    components.query = nil
    components.fragment = nil
    components.user = nil
    components.password = nil
    if components.path.isEmpty { components.path = "/" }
    return components.string
}

/// base64url(SHA-256(token)), the `ath` claim.
public func accessTokenHash(_ token: String) -> String {
    Base64URL.encode(Data(SHA256.hash(data: Data(token.utf8))))
}

/// Builds signed DPoP proofs. Stateless: every call produces a fresh `jti`.
public enum DPoPProofBuilder {
    public static func make(
        key: any ProofKey,
        method: String,
        url: String,
        accessToken: String?,
        clock: any ContainmentClock,
        jti: String = UUID().uuidString
    ) throws -> String {
        guard let htu = normalizedHTU(url) else { throw DPoPError.invalidURL }
        let header = DPoPHeader(typ: "dpop+jwt", alg: "ES256", jwk: key.publicJWK)
        let claims = DPoPClaims(
            jti: jti,
            htm: method.uppercased(),
            htu: htu,
            iat: Saturating.divide(clock.nowMillis(), 1_000),
            ath: accessToken.map(accessTokenHash)
        )
        let encoder = JSONEncoder()
        encoder.outputFormatting = [.sortedKeys, .withoutEscapingSlashes]
        let headerPart = Base64URL.encode(try encoder.encode(header))
        let claimsPart = Base64URL.encode(try encoder.encode(claims))
        let signingInput = "\(headerPart).\(claimsPart)"
        let signature: Data
        do {
            signature = try key.sign(Data(signingInput.utf8))
        } catch {
            throw DPoPError.signingFailed
        }
        return "\(signingInput).\(Base64URL.encode(signature))"
    }
}
