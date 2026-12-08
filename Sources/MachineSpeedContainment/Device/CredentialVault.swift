import Foundation

/// The device's way to reach the token endpoint. The app supplies a
/// network implementation; the drill and tests wire it straight to `EdgeGuard`.
public protocol TokenRefreshing: Sendable {
    func refresh(refreshToken: String, proof: String) async throws -> TokenGrant
}

/// Everything a request needs to be accepted: the bound token and a fresh
/// proof for this exact method and URL.
public struct AuthorizedRequest: Sendable, Equatable {
    public let accessToken: String
    public let proof: String
    public let sessionID: String
}

public enum VaultError: Error, Equatable, Sendable {
    case signedOut
    /// The session is revoked. With `order == nil` the vault's credentials
    /// were wiped (by containment); only a fresh sign-in recovers. With
    /// `order` set, the server refused a refresh with that signed order and
    /// the vault has **not** wiped yet: hand the order to
    /// `ContainmentController`, which changes state and then wipes.
    case revoked(reason: String, order: SignedContainmentOrder?)
    /// A transient refresh failure (network, server error). The grant is
    /// kept; try again.
    case refreshFailed
    case proofFailed
}

/// Internal: the grant changed under an in-flight refresh (a new sign-in);
/// `authorize` simply starts over with the new grant.
private struct GrantSuperseded: Error {}

/// What `ContainmentController` needs from the credential holder: put a
/// grant in, wipe everything. `CredentialVault` is the production one; the
/// tests use a spy to observe ordering.
public protocol CredentialStore: Sendable {
    func install(_ grant: TokenGrant) async
    func revoke(reason: String) async
    /// Wipes only if the store holds `sessionID`'s grant, or holds nothing.
    /// Containment wipes are scoped this way, so a wipe that the actor
    /// happens to run late can never destroy a newer session's grant.
    func revoke(sessionID: String, reason: String) async
}

extension CredentialStore {
    /// Default for stores that cannot tell sessions apart: wipe.
    public func revoke(sessionID: String, reason: String) async {
        await revoke(reason: reason)
    }
}

public enum VaultPhase: Sendable, Equatable {
    case signedOut
    case active(sessionID: String, expiresAtMillis: Int64)
    case revoked(reason: String)
}

/// Owns the session's credentials: the device-bound proof key, the access
/// token, the refresh token, single-flight refresh, and revocation.
///
/// **Reentrancy guarantee.** `authorize` suspends while a refresh is in
/// flight. Containment can run during that suspension. Every install, wipe
/// or forget bumps `generation`, and a refresh result is applied only if
/// the generation it started under is still current *and* the vault still
/// holds the grant the refresh started from. So a refresh that completes
/// after `revoke` can never resurrect wiped credentials, and a late waiter
/// can never write back a grant a newer refresh rotated away.
///
/// Tokens are held in memory only and never written to disk: they are
/// short-lived and bound to a key, so persisting them buys little and adds
/// a place to steal them from.
///
/// A refresh the server refuses with a containment order is **not** wiped
/// here: the order is surfaced as `VaultError.revoked(_, order:)` so that
/// `ContainmentController` can flip state first and then wipe (which is
/// what `ProtectedClient` does with it).
public actor CredentialVault: CredentialStore {
    public let key: any ProofKey
    private let refresher: any TokenRefreshing
    private let clock: any ContainmentClock
    private let tokenURL: String
    private let refreshLeewayMillis: Int64

    private var grant: TokenGrant?
    private var revokedReason: String?
    private var generation: UInt64 = 0
    private var refreshTask: Task<TokenGrant, any Error>?
    private var refreshTaskGeneration: UInt64 = 0
    /// Identifies the in-flight refresh, so a late waiter never clears a
    /// newer one. Wrap-around after 2^64 refreshes is unreachable and
    /// harmless (only equality is compared).
    private var refreshTaskID: UInt64 = 0
    /// The refresh token the in-flight refresh was started with.
    private var refreshTaskStartToken = ""
    /// Callers currently suspended on a refresh. Internal, for tests that
    /// must know every caller is waiting before letting the refresh finish.
    private(set) var refreshWaiters = 0

    public init(key: any ProofKey, refresher: any TokenRefreshing, clock: any ContainmentClock,
                tokenURL: String, refreshLeewayMillis: Int64 = 30_000) {
        self.key = key
        self.refresher = refresher
        self.clock = clock
        self.tokenURL = tokenURL
        self.refreshLeewayMillis = max(0, refreshLeewayMillis)
    }

    public var phase: VaultPhase {
        if let revokedReason { return .revoked(reason: revokedReason) }
        guard let grant else { return .signedOut }
        return .active(sessionID: grant.sessionID, expiresAtMillis: grant.accessExpiresAtMillis)
    }

    /// The current session, if any. Containment keeps its own copy, so it
    /// can still verify a release order after the vault is wiped.
    public var sessionID: String? { grant?.sessionID }

    /// A proof for the token endpoint, used at sign-in.
    public func signInProof() throws -> String {
        do {
            return try DPoPProofBuilder.make(key: key, method: "POST", url: tokenURL, accessToken: nil, clock: clock)
        } catch {
            throw VaultError.proofFailed
        }
    }

    /// Installs a fresh grant and clears any earlier revocation. Apps
    /// should call `ContainmentController.signIn(_:)` rather than this
    /// directly: the controller refuses a sign-in while the device is
    /// contained, and only then installs.
    public func install(_ newGrant: TokenGrant) {
        generation &+= 1  // wrap-around is harmless: only equality is compared
        refreshTask?.cancel()
        refreshTask = nil
        revokedReason = nil
        grant = newGrant
    }

    /// Returns a token and a proof for `method` and `url`, refreshing first
    /// when the token is within the leeway of expiry. Concurrent callers
    /// share one refresh.
    ///
    /// Throws `.signedOut` when there is no grant or the server no longer
    /// knows the refresh token (the grant is then dropped: sign in again).
    public func authorize(method: String, url: String) async throws -> AuthorizedRequest {
        var current: TokenGrant?
        // A new sign-in during a refresh supersedes it; retry with the new
        // grant (bounded: each retry needs another sign-in to land).
        for _ in 0..<3 where current == nil {
            do {
                current = try await validGrant()
            } catch is GrantSuperseded {
                continue
            }
        }
        guard let current else { throw VaultError.refreshFailed }
        do {
            let proof = try DPoPProofBuilder.make(key: key, method: method, url: url,
                                                  accessToken: current.accessToken, clock: clock)
            return AuthorizedRequest(accessToken: current.accessToken, proof: proof, sessionID: current.sessionID)
        } catch {
            throw VaultError.proofFailed
        }
    }

    /// Drops the grant without marking the vault revoked: the server no
    /// longer knows this session (expired, pruned, or ended by a newer
    /// sign-in), which is not containment. The next call needs a sign-in.
    public func forget() {
        generation &+= 1
        refreshTask?.cancel()
        refreshTask = nil
        grant = nil
    }

    /// `forget()`, but only if the vault still holds `accessToken`. A
    /// request that was in flight across a refresh or a new sign-in must
    /// not drop the newer grant. Returns whether it dropped anything.
    @discardableResult
    public func forget(ifAccessToken accessToken: String) -> Bool {
        guard grant?.accessToken == accessToken else { return false }
        forget()
        return true
    }

    /// Session-scoped wipe (see `CredentialStore`). A wipe for another
    /// session, arriving after a newer sign-in, is ignored. Declared
    /// `async` so that it, and not the protocol extension's unscoped
    /// default, is what callers and the protocol witness resolve to.
    public func revoke(sessionID: String, reason: String) async {
        if let current = grant, current.sessionID != sessionID { return }
        revoke(reason: reason)
    }

    /// Wipes every credential. Idempotent; the first reason wins.
    public func revoke(reason: String) {
        generation &+= 1
        refreshTask?.cancel()
        refreshTask = nil
        grant = nil
        if revokedReason == nil { revokedReason = reason }
    }

    // MARK: - Private

    private func validGrant() async throws -> TokenGrant {
        if let revokedReason { throw VaultError.revoked(reason: revokedReason, order: nil) }
        guard let current = grant else { throw VaultError.signedOut }
        let refreshAt = Saturating.subtract(current.accessExpiresAtMillis, refreshLeewayMillis)
        guard clock.nowMillis() >= refreshAt else { return current }

        let startedUnder = generation
        let task: Task<TokenGrant, any Error>
        let taskID: UInt64
        let startToken: String
        if let inFlight = refreshTask, refreshTaskGeneration == startedUnder {
            task = inFlight
            taskID = refreshTaskID
            startToken = refreshTaskStartToken
        } else {
            let proof: String
            do {
                proof = try DPoPProofBuilder.make(key: key, method: "POST", url: tokenURL, accessToken: nil, clock: clock)
            } catch {
                throw VaultError.proofFailed
            }
            let refresher = self.refresher
            let refreshToken = current.refreshToken
            task = Task { try await refresher.refresh(refreshToken: refreshToken, proof: proof) }
            refreshTaskID &+= 1
            taskID = refreshTaskID
            startToken = refreshToken
            refreshTaskStartToken = refreshToken
            refreshTask = task
            refreshTaskGeneration = startedUnder
        }

        let result: Result<TokenGrant, any Error>
        refreshWaiters += 1
        do {
            result = .success(try await task.value)
        } catch {
            result = .failure(error)
        }
        refreshWaiters -= 1

        // Suspension point above: re-check everything.
        guard generation == startedUnder else {
            if let revokedReason { throw VaultError.revoked(reason: revokedReason, order: nil) }
            if grant != nil { throw GrantSuperseded() }
            throw VaultError.signedOut
        }
        if refreshTaskID == taskID { refreshTask = nil }
        switch result {
        case let .success(newGrant):
            // Apply only if the vault still holds the grant this refresh
            // started from. A late waiter must never write back a grant
            // that a newer refresh already rotated away.
            guard grant?.refreshToken == startToken else {
                if let held = grant { return held }
                throw VaultError.signedOut
            }
            grant = newGrant
            return newGrant
        case let .failure(error):
            if case let EdgeError.revoked(order) = error {
                // Not wiped here; see the type's doc comment.
                throw VaultError.revoked(reason: order.order.reason, order: order)
            }
            if case EdgeError.unknownRefreshToken = error {
                // The server has forgotten this session (expired or pruned).
                // Not containment, just over: drop the grant.
                generation &+= 1
                grant = nil
                throw VaultError.signedOut
            }
            throw VaultError.refreshFailed
        }
    }
}
