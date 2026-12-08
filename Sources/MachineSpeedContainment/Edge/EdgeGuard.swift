import CryptoKit
import Foundation

/// A reference implementation of the server edge, in-process.
///
/// It exists so the containment design can be exercised end to end, by the
/// tests and by the burst drill, without a backend. It is written to be
/// ported: every decision is a plain function of the session record, the
/// proof verifier and the velocity limiter. It is not a production server
/// (no persistence, no clustering; see the README's limits).
///
/// Order of checks for a resource request, and why:
/// 1. token lookup and revocation: a revoked session gets its signed order back;
/// 2. expiry;
/// 3. proof-of-possession: **before** velocity, so a thief holding only the
///    token cannot drain the victim's budget or trip the victim's
///    containment with unsigned noise;
/// 4. scope;
/// 5. velocity, counted only for proven callers.
public actor EdgeGuard {
    public struct Configuration: Sendable {
        public var tokenURL: String
        public var accessTokenTTLMillis: Int64
        /// How long after the access token expires the refresh token still works.
        public var refreshWindowMillis: Int64
        public var standardPolicy: VelocityLimiter<VelocityKey>.Policy
        public var highImpactPolicy: VelocityLimiter<VelocityKey>.Policy
        /// High-impact velocity refusals within `tripWindowMillis` that
        /// revoke the session automatically.
        public var tripThreshold: Int
        public var tripWindowMillis: Int64
        /// Validly signed proofs from the wrong key before the session is
        /// revoked. A stolen token is evidence, not just noise.
        public var stolenTokenThreshold: Int
        public var maxSessions: Int
        public var verifier: DPoPVerifier.Configuration

        public init(
            tokenURL: String = "https://api.example.com/oauth/token",
            accessTokenTTLMillis: Int64 = 300_000,
            refreshWindowMillis: Int64 = 86_400_000,
            standardPolicy: VelocityLimiter<VelocityKey>.Policy = .init(capacity: 60, refillPerSecond: 20),
            highImpactPolicy: VelocityLimiter<VelocityKey>.Policy = .init(capacity: 5, refillPerSecond: 1),
            tripThreshold: Int = 10,
            tripWindowMillis: Int64 = 10_000,
            stolenTokenThreshold: Int = 3,
            maxSessions: Int = 10_000,
            verifier: DPoPVerifier.Configuration = .init()
        ) {
            self.tokenURL = tokenURL
            self.accessTokenTTLMillis = max(1, accessTokenTTLMillis)
            self.refreshWindowMillis = max(0, refreshWindowMillis)
            self.standardPolicy = standardPolicy
            self.highImpactPolicy = highImpactPolicy
            self.tripThreshold = max(1, tripThreshold)
            self.tripWindowMillis = max(1, tripWindowMillis)
            self.stolenTokenThreshold = max(1, stolenTokenThreshold)
            self.maxSessions = max(1, maxSessions)
            self.verifier = verifier
        }
    }

    public struct VelocityKey: Hashable, Sendable {
        public let principal: String
        public let impact: Impact
    }

    private struct Session {
        let id: String
        let principal: String
        let thumbprint: String
        let scopes: Set<Scope>
        var accessToken: String
        var accessExpiresAt: Int64
        var refreshToken: String
        /// Refresh tokens this session has rotated away from. Presenting
        /// one means two parties hold the session's refresh credential.
        var retiredRefreshTokens: [String]
        var revocation: SignedContainmentOrder?
        var orderSequence: Int64
        var highImpactRefusals: [Int64]
        var wrongKeyProofs: Int
    }

    public let configuration: Configuration
    private var verifier: any ProofVerifying
    private var standardLimiter: VelocityLimiter<VelocityKey>
    private var highImpactLimiter: VelocityLimiter<VelocityKey>
    private let signer = OrderSigner()
    private let clock: any ContainmentClock

    private var sessions: [String: Session] = [:]
    private var sessionByAccessToken: [String: String] = [:]
    private var sessionByRefreshToken: [String: String] = [:]
    private var pushOutbox: [SignedContainmentOrder] = []

    static let retiredRefreshTokensKept = 8
    static let pushOutboxCapacity = 1_000

    /// - Parameter verifier: override only to demonstrate what a broken
    ///   verifier lets through (the drill's negative controls do this).
    public init(configuration: Configuration = Configuration(),
                clock: any ContainmentClock,
                verifier: (any ProofVerifying)? = nil) {
        self.configuration = configuration
        self.clock = clock
        self.verifier = verifier ?? DPoPVerifier(configuration: configuration.verifier)
        standardLimiter = VelocityLimiter(policy: configuration.standardPolicy)
        highImpactLimiter = VelocityLimiter(policy: configuration.highImpactPolicy)
    }

    /// The key the app pins to verify containment orders.
    public nonisolated var orderVerificationKey: Data { signer.publicKeyRepresentation }

    // MARK: - Token endpoint

    /// Login. The DPoP proof establishes which key every later token is bound to.
    public func issueSession(principal: String, scopes: Set<Scope>, proof: String) throws(EdgeError) -> TokenGrant {
        let now = clock.nowMillis()
        let verdict = verifier.verify(proof, method: "POST", url: configuration.tokenURL,
                                      accessToken: nil, boundThumbprint: nil, nowMillis: now)
        let thumbprint: String
        switch verdict {
        case let .valid(value): thumbprint = value
        case let .rejected(reason): throw .invalidProof(reason)
        }
        if sessions.count >= configuration.maxSessions { pruneDeadSessions(now: now) }
        guard sessions.count < configuration.maxSessions else { throw .sessionTableFull }

        let session = Session(
            id: "s-" + Self.randomToken(),
            principal: principal,
            thumbprint: thumbprint,
            scopes: scopes,
            accessToken: Self.randomToken(),
            accessExpiresAt: Saturating.add(now, configuration.accessTokenTTLMillis),
            refreshToken: Self.randomToken(),
            retiredRefreshTokens: [],
            revocation: nil,
            orderSequence: 0,
            highImpactRefusals: [],
            wrongKeyProofs: 0
        )
        sessions[session.id] = session
        sessionByAccessToken[session.accessToken] = session.id
        sessionByRefreshToken[session.refreshToken] = session.id
        return grant(for: session)
    }

    /// Refresh with rotation and reuse detection. Presenting a retired
    /// refresh token revokes the whole session: either the device or a
    /// thief is replaying, and the edge cannot tell which.
    public func refresh(refreshToken: String, proof: String) throws(EdgeError) -> TokenGrant {
        let now = clock.nowMillis()
        guard let id = sessionByRefreshToken[refreshToken], var session = sessions[id] else {
            throw .unknownRefreshToken
        }
        if let order = session.revocation { throw .revoked(order) }

        // Reuse is checked before the proof on purpose: holding a retired
        // refresh token at all means the credential leaked, whichever key
        // signs the proof.
        guard refreshToken == session.refreshToken else {
            if let order = revoke(sessionID: id, reason: "refresh_token_reuse") { throw .revoked(order) }
            throw .signingFailed
        }
        guard now < Saturating.add(session.accessExpiresAt, configuration.refreshWindowMillis) else {
            throw .unknownRefreshToken
        }

        let verdict = verifier.verify(proof, method: "POST", url: configuration.tokenURL,
                                      accessToken: nil, boundThumbprint: session.thumbprint, nowMillis: now)
        if case let .rejected(reason) = verdict {
            if reason == .keyNotBound, let order = noteWrongKeyProof(sessionID: id) { throw .revoked(order) }
            throw .invalidProof(reason)
        }

        sessionByAccessToken[session.accessToken] = nil
        session.retiredRefreshTokens.append(session.refreshToken)
        if session.retiredRefreshTokens.count > Self.retiredRefreshTokensKept,
           let dropped = session.retiredRefreshTokens.first {
            session.retiredRefreshTokens.removeFirst()
            sessionByRefreshToken[dropped] = nil
        }
        session.accessToken = Self.randomToken()
        session.accessExpiresAt = Saturating.add(now, configuration.accessTokenTTLMillis)
        session.refreshToken = Self.randomToken()
        sessions[id] = session
        sessionByAccessToken[session.accessToken] = id
        sessionByRefreshToken[session.refreshToken] = id
        return grant(for: session)
    }

    // MARK: - Resource requests

    public func handle(endpoint: EdgeEndpoint, accessToken: String, proof: String) -> EdgeResponse {
        let now = clock.nowMillis()
        guard let id = sessionByAccessToken[accessToken], let session = sessions[id] else {
            return .unauthorized(.unknownToken)
        }
        if let order = session.revocation { return .revoked(order) }
        guard now < session.accessExpiresAt else { return .unauthorized(.expiredToken) }

        let verdict = verifier.verify(proof, method: endpoint.method, url: endpoint.url,
                                      accessToken: accessToken, boundThumbprint: session.thumbprint, nowMillis: now)
        if case let .rejected(reason) = verdict {
            if reason == .keyNotBound, let order = noteWrongKeyProof(sessionID: id) { return .revoked(order) }
            return .unauthorized(.invalidProof(reason))
        }

        guard session.scopes.contains(endpoint.requiredScope) else { return .forbidden }

        let key = VelocityKey(principal: session.principal, impact: endpoint.impact)
        let allowed: Bool
        switch endpoint.impact {
        case .standard: allowed = standardLimiter.consume(key, now: now)
        case .high: allowed = highImpactLimiter.consume(key, now: now)
        }
        guard allowed else {
            if endpoint.impact == .high, let order = noteHighImpactRefusal(sessionID: id, now: now) {
                return .revoked(order)
            }
            return .tooManyRequests
        }
        return .ok
    }

    // MARK: - Containment

    /// Revokes a session and queues a signed contain order for silent push.
    /// Idempotent: a second call returns the first order.
    @discardableResult
    public func revoke(sessionID: String, reason: String) -> SignedContainmentOrder? {
        guard var session = sessions[sessionID] else { return nil }
        if let existing = session.revocation { return existing }
        guard let order = makeOrder(.contain, session: &session, reason: reason) else { return nil }
        session.revocation = order
        sessions[sessionID] = session
        enqueuePush(order)
        return order
    }

    /// After human review: issues a signed release order. The session's
    /// tokens stay dead; the device must sign in again, which issues a new
    /// session with new tokens.
    public func release(sessionID: String, reason: String = "human_review_cleared") -> SignedContainmentOrder? {
        guard var session = sessions[sessionID], session.revocation != nil else { return nil }
        guard let order = makeOrder(.release, session: &session, reason: reason) else { return nil }
        sessions[sessionID] = session
        enqueuePush(order)
        return order
    }

    /// Orders waiting for silent-push delivery. Draining hands them to the
    /// push transport (APNs in production, the drill in tests).
    public func drainPushOutbox() -> [SignedContainmentOrder] {
        defer { pushOutbox.removeAll() }
        return pushOutbox
    }

    public func isRevoked(sessionID: String) -> Bool { sessions[sessionID]?.revocation != nil }

    public var sessionCount: Int { sessions.count }

    // MARK: - Private

    private func grant(for session: Session) -> TokenGrant {
        TokenGrant(sessionID: session.id, accessToken: session.accessToken, refreshToken: session.refreshToken,
                   accessExpiresAtMillis: session.accessExpiresAt, scopes: session.scopes)
    }

    private func makeOrder(_ action: ContainmentOrder.Action, session: inout Session, reason: String) -> SignedContainmentOrder? {
        // A session issues at most a handful of orders; saturating keeps the
        // sequence monotonic without a trap even in theory.
        let next = Saturating.add(session.orderSequence, 1)
        guard next > session.orderSequence else { return nil }
        let order = ContainmentOrder(action: action, sessionID: session.id, sequence: next,
                                     issuedAtMillis: clock.nowMillis(), reason: reason)
        guard let signed = signer.sign(order) else { return nil }
        session.orderSequence = next
        return signed
    }

    private func enqueuePush(_ order: SignedContainmentOrder) {
        if pushOutbox.count >= Self.pushOutboxCapacity { pushOutbox.removeFirst() }
        pushOutbox.append(order)
    }

    private func noteWrongKeyProof(sessionID: String) -> SignedContainmentOrder? {
        guard var session = sessions[sessionID] else { return nil }
        session.wrongKeyProofs = min(session.wrongKeyProofs + 1, configuration.stolenTokenThreshold)
        sessions[sessionID] = session
        guard session.wrongKeyProofs >= configuration.stolenTokenThreshold else { return nil }
        return revoke(sessionID: sessionID, reason: "stolen_token_use")
    }

    private func noteHighImpactRefusal(sessionID: String, now: Int64) -> SignedContainmentOrder? {
        guard var session = sessions[sessionID] else { return nil }
        let windowStart = Saturating.subtract(now, configuration.tripWindowMillis)
        session.highImpactRefusals.removeAll { $0 < windowStart }
        session.highImpactRefusals.append(now)
        // Bounded: the list never needs more entries than the threshold.
        if session.highImpactRefusals.count > configuration.tripThreshold {
            session.highImpactRefusals.removeFirst(session.highImpactRefusals.count - configuration.tripThreshold)
        }
        sessions[sessionID] = session
        guard session.highImpactRefusals.count >= configuration.tripThreshold else { return nil }
        return revoke(sessionID: sessionID, reason: "velocity_trip")
    }

    private func pruneDeadSessions(now: Int64) {
        // Revoked sessions are kept until the table fills, so their orders
        // can still be served on the pull path. Once pruned, the device sees
        // `.unknownToken` and signs in again, which is also safe.
        let dead = sessions.values.filter {
            $0.revocation != nil || now >= Saturating.add($0.accessExpiresAt, configuration.refreshWindowMillis)
        }
        for session in dead {
            sessions[session.id] = nil
            sessionByAccessToken[session.accessToken] = nil
            sessionByRefreshToken[session.refreshToken] = nil
            for retired in session.retiredRefreshTokens { sessionByRefreshToken[retired] = nil }
        }
    }

    static func randomToken() -> String {
        let key = SymmetricKey(size: .bits256)
        return key.withUnsafeBytes { Base64URL.encode(Data($0)) }
    }
}
