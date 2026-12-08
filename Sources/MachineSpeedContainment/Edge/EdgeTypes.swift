/// A permission an access token can carry, e.g. "payments:write".
public struct Scope: Hashable, Sendable, Codable, ExpressibleByStringLiteral, CustomStringConvertible {
    public let rawValue: String
    public init(_ rawValue: String) { self.rawValue = rawValue }
    public init(stringLiteral value: String) { rawValue = value }
    public var description: String { rawValue }
}

/// How much damage one call can do. High-impact endpoints get a much
/// smaller velocity budget and count toward automatic containment.
public enum Impact: String, Hashable, Sendable, Codable {
    case standard
    case high
}

/// One API endpoint as the edge sees it.
public struct EdgeEndpoint: Hashable, Sendable {
    public let method: String
    public let url: String
    public let requiredScope: Scope
    public let impact: Impact

    public init(method: String, url: String, requiredScope: Scope, impact: Impact) {
        self.method = method.uppercased()
        self.url = url
        self.requiredScope = requiredScope
        self.impact = impact
    }
}

/// What a successful login or refresh hands the device.
public struct TokenGrant: Sendable, Equatable {
    public let sessionID: String
    public let accessToken: String
    public let refreshToken: String
    public let accessExpiresAtMillis: Int64
    public let scopes: Set<Scope>
}

/// The edge's answer to one resource request.
public enum EdgeResponse: Sendable, Equatable {
    case ok
    /// Unknown or expired token, or a proof that failed verification.
    case unauthorized(UnauthorizedReason)
    /// Valid caller, missing scope.
    case forbidden
    /// Velocity budget exhausted for this principal and impact class.
    case tooManyRequests
    /// The session is revoked. The body carries the signed order, so a
    /// device that missed the silent push still contains on its next call.
    case revoked(SignedContainmentOrder)

    public var isOK: Bool { self == .ok }
}

public enum UnauthorizedReason: Sendable, Equatable {
    case unknownToken
    case expiredToken
    case invalidProof(ProofRejection)
}

public enum EdgeError: Error, Equatable, Sendable {
    case invalidProof(ProofRejection)
    case unknownRefreshToken
    case sessionTableFull
    /// Refresh refused because the session is revoked; carries the order.
    case revoked(SignedContainmentOrder)
    case signingFailed
}
