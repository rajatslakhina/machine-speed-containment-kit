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
        /// Live (unrevoked) sessions one principal may hold. Signing in
        /// beyond it ends that principal's oldest live session, so one
        /// account cannot fill the session table.
        public var maxSessionsPerPrincipal: Int
        /// The previous refresh token stays acceptable, from the bound key
        /// only, until the rotated grant is first used for a request, and in
        /// any case for at least this long after the rotation. Such a retry
        /// gets the same rotated grant back. Covers a lost response for as
        /// long as the refresh window is open (after that the retry gets
        /// `.unknownRefreshToken` and the device signs in again); reuse after
        /// the rotation was used and this period ended, or from another key,
        /// revokes.
        public var refreshGraceMillis: Int64
        /// A stored order older than this is re-signed with a fresh
        /// `issuedAtMillis` (same sequence) before it is served on the pull
        /// path, so it never ages past the device's acceptance window.
        public var orderRefreshAfterMillis: Int64
        /// Velocity budget for the token endpoint (sign-in). Sign-in proofs
        /// come from keys nobody has seen yet, so without a budget anyone
        /// could fill the sign-in replay cache and the session table.
        public var signInPolicy: VelocityLimiter<String>.Policy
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
            maxSessionsPerPrincipal: Int = 5,
            refreshGraceMillis: Int64 = 30_000,
            orderRefreshAfterMillis: Int64 = 3_600_000,
            signInPolicy: VelocityLimiter<String>.Policy = .init(capacity: 20, refillPerSecond: 5),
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
            self.maxSessionsPerPrincipal = max(1, maxSessionsPerPrincipal)
            self.refreshGraceMillis = max(0, refreshGraceMillis)
            self.orderRefreshAfterMillis = max(1, orderRefreshAfterMillis)
            self.signInPolicy = signInPolicy
            self.verifier = verifier
        }

        /// The same values passed back through `init`, so fields that were
        /// set to out-of-range values after construction are clamped again.
        ///
        /// It also couples the replay cache to the rest of the policy: each
        /// key's cache must hold every proof the velocity budget allows
        /// within the proof window, and the key table must hold every
        /// session, or a well-behaved client would be refused.
        var clamped: Configuration {
            var result = Configuration(
                tokenURL: tokenURL, accessTokenTTLMillis: accessTokenTTLMillis,
                refreshWindowMillis: refreshWindowMillis,
                standardPolicy: standardPolicy.clamped, highImpactPolicy: highImpactPolicy.clamped,
                tripThreshold: tripThreshold, tripWindowMillis: tripWindowMillis,
                stolenTokenThreshold: stolenTokenThreshold, maxSessions: maxSessions,
                maxSessionsPerPrincipal: maxSessionsPerPrincipal, refreshGraceMillis: refreshGraceMillis,
                orderRefreshAfterMillis: orderRefreshAfterMillis,
                signInPolicy: signInPolicy.clamped, verifier: verifier.clamped)
            let std = result.standardPolicy
            let high = result.highImpactPolicy
            // An entry lives until iat + maxAge, and iat may be up to
            // maxSkew in the future, so the window is maxAge + maxSkew.
            let windowMillis = Saturating.add(result.verifier.maxAgeMillis, result.verifier.maxSkewMillis)
            let windowSeconds = Saturating.add(Saturating.divide(windowMillis, 1_000), 1)
            let perWindow = Saturating.multiply(Saturating.add(std.refillPerSecond, high.refillPerSecond), windowSeconds)
            let needed = Saturating.add(perWindow, Saturating.add(std.capacity, high.capacity))
            result.verifier.maxEntriesPerKey = max(result.verifier.maxEntriesPerKey, Int(clamping: needed))
            // Keys of sessions removed in the last proof window keep their
            // entries until they expire, and every sign-in brings a new key:
            // count the sign-in budget for one window on top of the sessions.
            let signIns = Saturating.add(result.signInPolicy.capacity,
                                         Saturating.multiply(result.signInPolicy.refillPerSecond, windowSeconds))
            let keys = Saturating.add(Saturating.add(Int64(result.maxSessions), 1), signIns)
            result.verifier.maxTrackedKeys = max(result.verifier.maxTrackedKeys, Int(clamping: keys))
            return result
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
        /// The contain order, once revoked. Never cleared: a release does not
        /// bring the tokens back.
        var revocation: SignedContainmentOrder?
        /// The newest order for this session (contain or release). This is
        /// what the pull path serves, so a device that missed the contain
        /// push but got the release still converges.
        var latestOrder: SignedContainmentOrder?
        var orderSequence: Int64
        var highImpactRefusals: [Int64]
        var wrongKeyProofs: Int
        /// The token rotated away from most recently, and when, for the
        /// retry grace window.
        var previousRefreshToken: String?
        var rotatedAt: Int64
        /// Set once the rotated grant has been used for a request; until
        /// then (and in any case for `refreshGraceMillis` after the
        /// rotation) a bound-key retry with the previous refresh token is
        /// honest.
        var rotationConfirmed: Bool
        /// Issue order, for evicting a principal's oldest session.
        let issueNumber: UInt64
    }

    public let configuration: Configuration
    private var verifier: any ProofVerifying
    private var signInLimiter: VelocityLimiter<String>
    private var standardLimiter: VelocityLimiter<VelocityKey>
    private var highImpactLimiter: VelocityLimiter<VelocityKey>
    private let signer = OrderSigner()
    private let clock: any ContainmentClock

    private var sessions: [String: Session] = [:]
    private var sessionByAccessToken: [String: String] = [:]
    private var sessionByRefreshToken: [String: String] = [:]
    private var sessionsByPrincipal: [String: Set<String>] = [:]
    private var issueCounter: UInt64 = 0
    private var pushOutbox: [PushDelivery] = []

    static let retiredRefreshTokensKept = 8
    static let pushOutboxCapacity = 1_000

    /// - Parameter verifier: override only to demonstrate what a broken
    ///   verifier lets through (the drill's negative controls do this).
    public init(configuration: Configuration = Configuration(),
                clock: any ContainmentClock,
                verifier: (any ProofVerifying)? = nil) {
        let configuration = configuration.clamped
        self.configuration = configuration
        self.clock = clock
        self.verifier = verifier ?? DPoPVerifier(configuration: configuration.verifier)
        signInLimiter = VelocityLimiter(policy: configuration.signInPolicy)
        standardLimiter = VelocityLimiter(policy: configuration.standardPolicy)
        highImpactLimiter = VelocityLimiter(policy: configuration.highImpactPolicy)
    }

    /// The key the app pins to verify containment orders.
    public nonisolated var orderVerificationKey: Data { signer.publicKeyRepresentation }

    // MARK: - Token endpoint

    /// Token issuance, called **after** the principal has authenticated
    /// (password, passkey, SSO — not modelled here). The DPoP proof
    /// establishes which key every later token is bound to.
    ///
    /// Rate-limited before any parsing: this endpoint accepts keys nobody
    /// has seen, so it is the one place an unauthenticated flood could
    /// fill shared state.
    ///
    /// **Containment holds across sign-ins.** While any session of this
    /// principal is revoked and not yet released, sign-in is refused with
    /// that session's order (`.revoked`). The device's containment state is
    /// in memory, so this server-side hold is what stops a force-quit and
    /// relaunch from walking out of containment. The app hands the order to
    /// `ContainmentController.applyRefusedSignIn(_:)`, which puts the
    /// relaunched device back in `.contained`. The order is that of the
    /// principal's newest held session, which may belong to another device,
    /// so pushes must fan out to every device of the principal
    /// (`drainPushDeliveries()`). `release(sessionID:)` lifts the hold for
    /// the whole principal.
    public func issueSession(principal: String, scopes: Set<Scope>, proof: String) throws(EdgeError) -> TokenGrant {
        let now = clock.nowMillis()
        guard signInLimiter.consume("token-endpoint", now: now) else { throw .rateLimited }
        if let held = heldOrder(principal: principal) { throw .revoked(held) }
        let verdict = verifier.verify(proof, method: "POST", url: configuration.tokenURL,
                                      accessToken: nil, boundThumbprint: nil, nowMillis: now)
        let thumbprint: String
        switch verdict {
        case let .valid(value): thumbprint = value
        case let .rejected(reason): throw .invalidProof(reason)
        }
        // One account may hold only so many live sessions: end its oldest.
        let live = (sessionsByPrincipal[principal] ?? []).compactMap { sessions[$0] }.filter { $0.revocation == nil }
        if live.count >= configuration.maxSessionsPerPrincipal,
           let oldest = live.min(by: { $0.issueNumber < $1.issueNumber }) {
            removeSession(oldest.id)
        }
        if sessions.count >= configuration.maxSessions { pruneDeadSessions(now: now) }
        guard sessions.count < configuration.maxSessions else { throw .sessionTableFull }
        issueCounter &+= 1  // ordering only; 2^64 sign-ins is unreachable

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
            latestOrder: nil,
            orderSequence: 0,
            highImpactRefusals: [],
            wrongKeyProofs: 0,
            previousRefreshToken: nil,
            rotatedAt: now,
            rotationConfirmed: true,
            issueNumber: issueCounter
        )
        sessions[session.id] = session
        sessionsByPrincipal[principal, default: []].insert(session.id)
        sessionByAccessToken[session.accessToken] = session.id
        sessionByRefreshToken[session.refreshToken] = session.id
        return grant(for: session)
    }

    /// Refresh with rotation and reuse detection.
    ///
    /// Presenting the *previous* refresh token with a proof from the bound
    /// key is treated as a retry after a lost response, and gets the current
    /// rotated grant back, until the rotated grant is first used for a
    /// request, and in any case for `refreshGraceMillis` after the rotation.
    /// While the refresh window is open, any other of the last
    /// `retiredRefreshTokensKept` (8) retired tokens, the previous one from
    /// another key, or the previous one after the rotation was used *and*
    /// the grace window ended, revokes the session (the first and last of
    /// these without looking at the proof): either a thief or the device is
    /// replaying, and the edge cannot tell which. Once the refresh window
    /// has closed, every refresh, retries included, is refused with
    /// `.unknownRefreshToken`, as is a retired token older than those kept.
    public func refresh(refreshToken: String, proof: String) throws(EdgeError) -> TokenGrant {
        let now = clock.nowMillis()
        guard let id = sessionByRefreshToken[refreshToken], var session = sessions[id] else {
            throw .unknownRefreshToken
        }
        if session.revocation != nil, let order = servedOrder(sessionID: id) { throw .revoked(order) }
        // The refresh window applies to retries too: a long-expired grant
        // is never handed back.
        guard now < Saturating.add(session.accessExpiresAt, configuration.refreshWindowMillis) else {
            throw .unknownRefreshToken
        }

        guard refreshToken == session.refreshToken else {
            // A retry of the last rotation whose result was never used (a
            // lost response), or one inside the grace window: from the bound
            // key it gets the current grant back; from another key it is theft.
            let retryWindowOpen = !session.rotationConfirmed
                || now <= Saturating.add(session.rotatedAt, configuration.refreshGraceMillis)
            if refreshToken == session.previousRefreshToken, retryWindowOpen {
                switch verifier.verify(proof, method: "POST", url: configuration.tokenURL, accessToken: nil,
                                       boundThumbprint: session.thumbprint, nowMillis: now) {
                case .valid:
                    return grant(for: session)
                case .rejected(.keyNotBound):
                    break  // another key holds this token: revoke below
                case let .rejected(reason):
                    throw .invalidProof(reason)  // clock skew, full cache…: not evidence of theft
                }
            }
            // Otherwise this is reuse: holding a retired refresh token outside
            // an honest retry means the credential leaked, whichever key signs.
            if let order = revoke(sessionID: id, reason: "refresh_token_reuse") { throw .revoked(order) }
            throw .revocationFailed
        }

        let verdict = verifier.verify(proof, method: "POST", url: configuration.tokenURL,
                                      accessToken: nil, boundThumbprint: session.thumbprint, nowMillis: now)
        if case let .rejected(reason) = verdict {
            if reason == .keyNotBound, let order = noteWrongKeyProof(sessionID: id) { throw .revoked(order) }
            throw .invalidProof(reason)
        }

        sessionByAccessToken[session.accessToken] = nil
        session.previousRefreshToken = session.refreshToken
        session.rotatedAt = now
        session.rotationConfirmed = false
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
        guard let id = sessionByAccessToken[accessToken], var session = sessions[id] else {
            return .unauthorized(.unknownToken)
        }
        if session.revocation != nil, let order = servedOrder(sessionID: id) { return .revoked(order) }
        guard now < session.accessExpiresAt else { return .unauthorized(.expiredToken) }

        let verdict = verifier.verify(proof, method: endpoint.method, url: endpoint.url,
                                      accessToken: accessToken, boundThumbprint: session.thumbprint, nowMillis: now)
        if case let .rejected(reason) = verdict {
            if reason == .keyNotBound, let order = noteWrongKeyProof(sessionID: id) { return .revoked(order) }
            return .unauthorized(.invalidProof(reason))
        }

        // The bound key used the rotated access token: the rotation is
        // confirmed, so the previous refresh token is retired for good once
        // `refreshGraceMillis` after the rotation has passed.
        if !session.rotationConfirmed {
            session.rotationConfirmed = true
            sessions[id] = session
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
        session.latestOrder = order
        sessions[sessionID] = session
        enqueuePush(order, principal: session.principal)
        return order
    }

    /// After human review: issues a signed release order. The session's
    /// tokens stay dead; the device must sign in again, which issues a new
    /// session with new tokens.
    ///
    /// **Review clears the account, not one device.** Containment holds
    /// sign-in per principal, so releasing one session also releases every
    /// other revoked, unreleased session of the same principal (each gets
    /// its own release order, queued for push). Otherwise a velocity trip,
    /// which revokes all of the principal's sessions, would leave sign-in
    /// refused after the review. Returns the order for `sessionID`.
    public func release(sessionID: String, reason: String = "human_review_cleared") -> SignedContainmentOrder? {
        guard let target = sessions[sessionID], target.revocation != nil else { return nil }
        var result: SignedContainmentOrder?
        for id in (sessionsByPrincipal[target.principal] ?? []).sorted() {
            guard var session = sessions[id], session.revocation != nil else { continue }
            // Already released sessions keep their order (idempotent), except
            // the one asked for, which gets a fresh release as before.
            if id != sessionID, session.latestOrder?.order.action == .release { continue }
            guard let order = makeOrder(.release, session: &session, reason: reason) else { continue }
            session.latestOrder = order
            sessions[id] = session
            enqueuePush(order, principal: session.principal)
            if id == sessionID { result = order }
        }
        return result
    }

    /// Orders waiting for silent-push delivery, without the principal each
    /// belongs to. Same queue as `drainPushDeliveries()` (draining either
    /// empties it). Deprecated: delivering by session alone can strand a
    /// relaunched device in containment; see `drainPushDeliveries()`.
    @available(*, deprecated, message: "Use drainPushDeliveries() and deliver each order to every device of its principal")
    public func drainPushOutbox() -> [SignedContainmentOrder] {
        drainPushDeliveries().map(\.order)
    }

    /// Orders waiting for silent-push delivery, each with the principal it
    /// belongs to.
    ///
    /// **Address pushes to the principal, not the session.** Deliver every
    /// order to all of the principal's devices. A device that relaunched
    /// while contained adopts whichever revoked session the edge named in
    /// the refused sign-in (`ContainmentController.applyRefusedSignIn(_:)`),
    /// which may be another device's session; only fan-out guarantees that
    /// session's release reaches it. Fan-out is safe: a controller rejects
    /// every order for a session it is not bound to (`.wrongSession`).
    public func drainPushDeliveries() -> [PushDelivery] {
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

    private func enqueuePush(_ order: SignedContainmentOrder, principal: String) {
        if pushOutbox.count >= Self.pushOutboxCapacity { pushOutbox.removeFirst() }
        pushOutbox.append(PushDelivery(principal: principal, order: order))
    }

    private func noteWrongKeyProof(sessionID: String) -> SignedContainmentOrder? {
        guard var session = sessions[sessionID] else { return nil }
        if session.wrongKeyProofs < configuration.stolenTokenThreshold { session.wrongKeyProofs += 1 }
        sessions[sessionID] = session
        guard session.wrongKeyProofs >= configuration.stolenTokenThreshold else { return nil }
        return revoke(sessionID: sessionID, reason: "stolen_token_use")
    }

    private func noteHighImpactRefusal(sessionID: String, now: Int64) -> SignedContainmentOrder? {
        guard var session = sessions[sessionID] else { return nil }
        let windowStart = Saturating.subtract(now, configuration.tripWindowMillis)
        session.highImpactRefusals.removeAll { $0 < windowStart }
        session.highImpactRefusals.append(now)
        // Bounded: the list never needs more entries than the threshold
        // (which `clamped` guarantees is at least 1, so this cannot trap).
        if session.highImpactRefusals.count > configuration.tripThreshold {
            session.highImpactRefusals.removeFirst(session.highImpactRefusals.count - configuration.tripThreshold)
        }
        sessions[sessionID] = session
        guard session.highImpactRefusals.count >= configuration.tripThreshold else { return nil }
        // The velocity budget is per principal, so the trip is too: every
        // live session of that principal is revoked, not just this one.
        for other in sessionsByPrincipal[session.principal] ?? [] where other != sessionID {
            revoke(sessionID: other, reason: "velocity_trip")
        }
        return revoke(sessionID: sessionID, reason: "velocity_trip")
    }

    /// The contain order of the principal's most recently issued session
    /// that is revoked and not released, or nil. Deterministic, but the edge
    /// cannot know which of those sessions the signing-in device held, so
    /// releases must reach all of the principal's devices (see
    /// `drainPushDeliveries()`).
    private func heldOrder(principal: String) -> SignedContainmentOrder? {
        let held = (sessionsByPrincipal[principal] ?? []).compactMap { sessions[$0] }.filter {
            $0.revocation != nil && $0.latestOrder?.order.action == .contain
        }
        guard let newest = held.max(by: { $0.issueNumber < $1.issueNumber }) else { return nil }
        return servedOrder(sessionID: newest.id)
    }

    /// The session's newest order, re-signed with a fresh `issuedAtMillis`
    /// (same sequence) once it is older than `orderRefreshAfterMillis`, so
    /// a device that comes back days later still accepts it. Re-signing
    /// happens at most once per interval per session, which bounds the
    /// signing work a revoked token can cause.
    private func servedOrder(sessionID: String) -> SignedContainmentOrder? {
        guard var session = sessions[sessionID], let stored = session.latestOrder else { return nil }
        let now = clock.nowMillis()
        guard now >= Saturating.add(stored.order.issuedAtMillis, configuration.orderRefreshAfterMillis) else {
            return stored
        }
        let refreshed = ContainmentOrder(action: stored.order.action, sessionID: stored.order.sessionID,
                                         sequence: stored.order.sequence, issuedAtMillis: now,
                                         reason: stored.order.reason)
        guard let signed = signer.sign(refreshed) else { return stored }
        session.latestOrder = signed
        sessions[sessionID] = session
        return signed
    }

    private func removeSession(_ id: String) {
        guard let session = sessions.removeValue(forKey: id) else { return }
        sessionByAccessToken[session.accessToken] = nil
        sessionByRefreshToken[session.refreshToken] = nil
        for retired in session.retiredRefreshTokens { sessionByRefreshToken[retired] = nil }
        sessionsByPrincipal[session.principal]?.remove(id)
        if sessionsByPrincipal[session.principal]?.isEmpty == true { sessionsByPrincipal[session.principal] = nil }
    }

    private func pruneDeadSessions(now: Int64) {
        // Revoked sessions are kept until the table fills, so their orders
        // can still be served on the pull path. Once pruned, the device sees
        // `.unknownToken` and signs in again, which is also safe.
        // O(n); runs only when a sign-in finds the table full.
        let dead = sessions.values.filter {
            $0.revocation != nil || now >= Saturating.add($0.accessExpiresAt, configuration.refreshWindowMillis)
        }
        for session in dead { removeSession(session.id) }
    }

    static func randomToken() -> String {
        let key = SymmetricKey(size: .bits256)
        return key.withUnsafeBytes { Base64URL.encode(Data($0)) }
    }
}
