/// A permission an access token can carry, e.g. "payments:write".
public struct Scope: Hashable, Sendable, Codable, ExpressibleByStringLiteral, CustomStringConvertible {
    public let rawValue: String
    public init(_ rawValue: String) { self.rawValue = rawValue }
    public init(stringLiteral value: String) { rawValue = value }
    public var description: String { rawValue }

    /// Encodes as a bare JSON string ("payments:write"), the way servers send scopes.
    public init(from decoder: any Decoder) throws {
        rawValue = try decoder.singleValueContainer().decode(String.self)
    }

    public func encode(to encoder: any Encoder) throws {
        var container = encoder.singleValueContainer()
        try container.encode(rawValue)
    }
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

/// What a successful login or refresh hands the device. Codable and
/// publicly constructible, so an app's own token client can decode one
/// from its server's response.
public struct TokenGrant: Sendable, Equatable, Codable {
    public let sessionID: String
    public let accessToken: String
    public let refreshToken: String
    public let accessExpiresAtMillis: Int64
    public let scopes: Set<Scope>

    public init(sessionID: String, accessToken: String, refreshToken: String,
                accessExpiresAtMillis: Int64, scopes: Set<Scope>) {
        self.sessionID = sessionID
        self.accessToken = accessToken
        self.refreshToken = refreshToken
        self.accessExpiresAtMillis = accessExpiresAtMillis
        self.scopes = scopes
    }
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

/// Errors from the token endpoint. An app's own `TokenRefreshing`
/// implementation should throw `.revoked(order)` when its server refuses a
/// refresh with a containment order, so the order reaches the device's
/// `ContainmentController`.
public enum EdgeError: Error, Equatable, Sendable {
    case invalidProof(ProofRejection)
    case unknownRefreshToken
    case sessionTableFull
    /// The token endpoint's own velocity budget is spent (see
    /// `EdgeGuard.Configuration.signInPolicy`).
    case rateLimited
    /// Refresh refused because the session is revoked, or sign-in refused
    /// because the principal is under containment (adopt that order with
    /// `ContainmentController.applyRefusedSignIn(_:)`); carries the order.
    case revoked(SignedContainmentOrder)
    /// The edge could not create a signed order (should not happen).
    case revocationFailed
}

/// A containment order and the principal it belongs to, for the push
/// transport: deliver it to every device of that principal.
public struct PushDelivery: Sendable, Equatable {
    public let principal: String
    public let order: SignedContainmentOrder

    public init(principal: String, order: SignedContainmentOrder) {
        self.principal = principal
        self.order = order
    }
}
