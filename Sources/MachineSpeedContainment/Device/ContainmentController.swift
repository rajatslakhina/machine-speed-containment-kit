import Foundation

/// The one app-wide answer to "how much should this device be trusted right
/// now?". Every feature module observes it and degrades instead of crashing:
/// a payments screen shows "paused for review" rather than a spinner that
/// ends in a 401.
public enum ContainmentState: Sendable, Equatable {
    /// Full function.
    case normal
    /// The device itself saw something suspicious (an agent writing at
    /// machine speed). Agent writes stop; reads and the rest of the app go on.
    case restricted(reason: String)
    /// The server revoked the session. Credentials are wiped, every agent
    /// tool is quarantined, and network features are off until review.
    case contained(reason: String, sinceMillis: Int64)
    /// A human cleared the review. The old session stays dead: the user
    /// must sign in again, which issues a new session with new tokens.
    case awaitingSignIn

    public var allowsAgentReads: Bool {
        switch self {
        case .normal, .restricted: true
        case .contained, .awaitingSignIn: false
        }
    }

    public var allowsAgentWrites: Bool { self == .normal }

    public var allowsAuthenticatedRequests: Bool {
        switch self {
        case .normal, .restricted: true
        case .contained, .awaitingSignIn: false
        }
    }
}

/// The state plus a counter that moves on every transition, so a caller
/// that suspended can tell "nothing happened" from "something happened and
/// came back" (normal → contained → … → normal).
public struct ContainmentSnapshot: Sendable, Equatable {
    public let state: ContainmentState
    public let epoch: UInt64
}

/// Why `signIn` did or did not install the grant.
public enum SignInOutcome: Sendable, Equatable {
    case signedIn
    /// The device is contained; only a verified release lifts it.
    case refusedWhileContained
    /// Another sign-in was already running; this grant was not installed.
    case refusedSignInInProgress
    /// A contain order for the new session landed during the sign-in; the
    /// grant was installed and wiped again.
    case containedDuringSignIn
}

public enum OrderOutcome: Sendable, Equatable {
    case applied(ContainmentState)
    case rejected(OrderRejection)
}

/// Applies containment orders and owns `ContainmentState`.
///
/// **Ordering guarantee.** When this controller wipes credentials (on a
/// contain order, or a release that arrives without its contain), the
/// state changes *before* it awaits the wipe. Anything that checks state
/// during that suspension (the tool gate, a feature screen) already sees
/// the new state: every state check made after the flip sees containment.
/// (A tool call that passed its check just before the flip still runs, and
/// a handler already running is not interrupted; see the README's honest
/// limits.) Every wipe is scoped to the order's session, so a wipe the
/// vault actor runs late can never destroy a grant installed by a later
/// sign-in.
///
/// **Monotonic.** Only a verified release order leaves `.contained`, and
/// only a new sign-in (or a verified contain order) leaves `.awaitingSignIn`.
public actor ContainmentController {
    private let vault: any CredentialStore
    private let verifier: OrderVerifier
    private let clock: any ContainmentClock

    public private(set) var state: ContainmentState = .normal
    /// Kept separately from the vault so a release order for the old
    /// session still verifies after the vault has been wiped.
    public private(set) var boundSessionID: String?
    private var lastAppliedSequence: Int64 = 0
    private var signInInProgress = false
    /// Bumped on every state transition. Wrap-around after 2^64
    /// transitions is unreachable and harmless (only equality is compared).
    private var epoch: UInt64 = 0
    private var observers: [UUID: AsyncStream<ContainmentState>.Continuation] = [:]

    public init(vault: any CredentialStore, verifier: OrderVerifier, clock: any ContainmentClock) {
        self.vault = vault
        self.verifier = verifier
        self.clock = clock
    }

    deinit {
        // End every observer's `for await` loop when the controller goes away.
        for continuation in observers.values { continuation.finish() }
    }

    public var snapshot: ContainmentSnapshot { ContainmentSnapshot(state: state, epoch: epoch) }

    /// The one way to sign in. Installs the grant into the vault, binds the
    /// new session and moves to `.normal`, which also lifts a local
    /// `.restricted`. Returns false in three cases (use
    /// `signInWithOutcome(_:)` to tell them apart):
    /// - contained: nothing is installed; the way out of containment is
    ///   human review, not another login;
    /// - another sign-in is in progress: nothing is installed;
    /// - a contain order for the new session landed during the sign-in:
    ///   the grant was installed and has been wiped again.
    @discardableResult
    public func signIn(_ grant: TokenGrant) async -> Bool {
        await signInWithOutcome(grant) == .signedIn
    }

    /// `signIn(_:)` with the reason, so an app can tell "under review"
    /// from "another sign-in is running".
    public func signInWithOutcome(_ grant: TokenGrant) async -> SignInOutcome {
        // One sign-in at a time: two overlapping ones could install in
        // either order and leave the controller bound to one session while
        // the vault holds the other.
        guard !signInInProgress else { return .refusedSignInInProgress }
        signInInProgress = true
        defer { signInInProgress = false }
        if case .contained = state { return .refusedWhileContained }
        boundSessionID = grant.sessionID
        lastAppliedSequence = 0
        transition(to: .normal)
        await vault.install(grant)
        // Reentrancy: a contain order for the new session could have landed
        // during the await. Its wipe was queued on the vault, but actors do
        // not promise FIFO order, so it may have run *before* this install.
        // Wipe again so the device never ends up contained with live tokens.
        if case let .contained(reason, _) = state {
            await vault.revoke(sessionID: grant.sessionID, reason: reason)
            return .containedDuringSignIn
        }
        return .signedIn
    }

    /// Applies a signed order from a silent push or a refused response.
    public func apply(_ signed: SignedContainmentOrder) async -> OrderOutcome {
        if let rejection = verifier.check(signed, expectedSessionID: boundSessionID,
                                          lastAppliedSequence: lastAppliedSequence, nowMillis: clock.nowMillis()) {
            return .rejected(rejection)
        }
        lastAppliedSequence = signed.order.sequence
        switch signed.order.action {
        case .contain:
            if case .contained = state { return .applied(state) }
            transition(to: .contained(reason: signed.order.reason, sinceMillis: clock.nowMillis()))
            await vault.revoke(sessionID: signed.order.sessionID, reason: signed.order.reason)
            // Reentrancy: a release could in principle land during the await
            // above; whatever it set is newer and stays.
            return .applied(state)
        case .release:
            switch state {
            case .contained:
                transition(to: .awaitingSignIn)
            case .normal, .restricted:
                // The contain order never arrived (dropped push, device
                // offline), but a verified release proves the session was
                // revoked. Its tokens are dead: wipe and ask for sign-in.
                transition(to: .awaitingSignIn)
                await vault.revoke(sessionID: signed.order.sessionID, reason: signed.order.reason)
            case .awaitingSignIn:
                break
            }
            return .applied(state)
        }
    }

    /// Applies the contain order that the edge returned when it refused a
    /// sign-in (`EdgeError.revoked` from `EdgeGuard.issueSession`), for a
    /// device that has no session bound to it, typically after a relaunch.
    ///
    /// `apply(_:)` cannot take this order: it only accepts orders for the
    /// bound session, and a relaunched device has none. This method checks
    /// the signature, age and skew the same way, then binds the order's
    /// session, moves to `.contained` (agent tools quarantined, network
    /// features off) and wipes. The release push for that session then
    /// verifies and moves the device to `.awaitingSignIn`. The session the
    /// edge names may be another device's (it cannot tell which one this
    /// device held), so the push transport must deliver every order to all
    /// of the principal's devices (`EdgeGuard.drainPushDeliveries()`).
    ///
    /// Only a contain order is adopted; a release order goes to
    /// `apply(_:)`. Already contained: no change. If another session was
    /// bound (its tokens may still be live), its grant is wiped too, since
    /// the account is under review.
    public func applyRefusedSignIn(_ signed: SignedContainmentOrder) async -> OrderOutcome {
        guard signed.order.action == .contain else { return await apply(signed) }
        let sessionID = signed.order.sessionID
        let floor = sessionID == boundSessionID ? lastAppliedSequence : 0
        if let rejection = verifier.check(signed, expectedSessionID: sessionID,
                                          lastAppliedSequence: floor, nowMillis: clock.nowMillis()) {
            return .rejected(rejection)
        }
        if case .contained = state { return .applied(state) }
        let previous = boundSessionID
        boundSessionID = sessionID
        lastAppliedSequence = signed.order.sequence
        // State first, then the wipes (see the ordering guarantee above).
        transition(to: .contained(reason: signed.order.reason, sinceMillis: clock.nowMillis()))
        if let previous, previous != sessionID {
            await vault.revoke(sessionID: previous, reason: signed.order.reason)
        }
        await vault.revoke(sessionID: sessionID, reason: signed.order.reason)
        return .applied(state)
    }

    /// Local, device-detected suspicion. Only narrows: no effect unless normal.
    public func restrict(reason: String) {
        guard state == .normal else { return }
        transition(to: .restricted(reason: reason))
    }

    /// The user reviewed the local suspicion and resumes. No effect on
    /// server containment.
    public func liftRestriction() {
        guard case .restricted = state else { return }
        transition(to: .normal)
    }

    /// A stream that yields the current state at once and then every change.
    /// Buffers only the newest value: observers want where things are, not
    /// a backlog.
    public func states() -> AsyncStream<ContainmentState> {
        let (stream, continuation) = AsyncStream.makeStream(of: ContainmentState.self,
                                                             bufferingPolicy: .bufferingNewest(1))
        let id = UUID()
        observers[id] = continuation
        continuation.yield(state)
        continuation.onTermination = { [weak self] _ in
            Task { await self?.removeObserver(id) }
        }
        return stream
    }

    public var observerCount: Int { observers.count }

    private func removeObserver(_ id: UUID) {
        observers[id] = nil
    }

    private func transition(to newState: ContainmentState) {
        guard newState != state else { return }
        state = newState
        epoch &+= 1
        for continuation in observers.values { continuation.yield(newState) }
    }
}
