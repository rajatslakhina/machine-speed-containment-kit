import CryptoKit
import Foundation
import XCTest
@testable import MachineSpeedContainment

/// Builds a compact JWS from arbitrary header and claims JSON, so tests can
/// craft proofs the builder would never produce (alg "none", a private key
/// in the header, hostile iat values).
func craftProof(header: [String: Any], claims: [String: Any], key: SoftwareProofKey) throws -> String {
    let headerData = try JSONSerialization.data(withJSONObject: header, options: [.sortedKeys])
    let claimsData = try JSONSerialization.data(withJSONObject: claims, options: [.sortedKeys])
    let input = "\(Base64URL.encode(headerData)).\(Base64URL.encode(claimsData))"
    let signature = try key.sign(Data(input.utf8))
    return "\(input).\(Base64URL.encode(signature))"
}

func jwkDictionary(_ jwk: PublicJWK) -> [String: Any] {
    ["kty": jwk.kty, "crv": jwk.crv, "x": jwk.x, "y": jwk.y]
}

let profileURL = MachineSpeedDrill.profile.url
let transferURL = MachineSpeedDrill.transfer.url

/// Counts refreshes and can hold them open until released, so tests can
/// interleave containment with an in-flight refresh deterministically.
actor GatedRefresher: TokenRefreshing {
    private(set) var calls = 0
    private var waiters: [CheckedContinuation<Void, Never>] = []
    private var released = false
    private var result: Result<TokenGrant, EdgeError>

    init(result: Result<TokenGrant, EdgeError>) {
        self.result = result
    }

    func refresh(refreshToken: String, proof: String) async throws -> TokenGrant {
        calls += 1
        if !released {
            await withCheckedContinuation { waiters.append($0) }
        }
        return try result.get()
    }

    func release() {
        released = true
        for waiter in waiters { waiter.resume() }
        waiters.removeAll()
    }

    /// Waits (up to ~5 s) for `count` refresh calls; fails instead of hanging.
    func waitForCalls(_ count: Int, file: StaticString = #filePath, line: UInt = #line) async {
        for _ in 0..<500 {
            if calls >= count { return }
            try? await Task.sleep(nanoseconds: 10_000_000)
        }
        XCTFail("expected \(count) refresh call(s), saw \(calls)", file: file, line: line)
    }

    func setResult(_ newResult: Result<TokenGrant, EdgeError>) { result = newResult }
}

/// An approver that runs an action (e.g. containing the device) while the
/// "sheet" is open, then answers.
actor ScriptedApprover: ApprovalProviding {
    private(set) var requests: [ApprovalRequest] = []
    private let answer: Bool
    private let duringDecision: @Sendable () async -> Void

    init(answer: Bool, duringDecision: @escaping @Sendable () async -> Void = {}) {
        self.answer = answer
        self.duringDecision = duringDecision
    }

    func decide(_ request: ApprovalRequest) async -> Bool {
        requests.append(request)
        await duringDecision()
        return answer
    }
}

func makeGrant(sessionID: String = "s-test", expiresAt: Int64, access: String = "A", refresh: String = "R") -> TokenGrant {
    TokenGrant(sessionID: sessionID, accessToken: access, refreshToken: refresh,
               accessExpiresAtMillis: expiresAt, scopes: ["profile:read"])
}

/// A credential store that records what `ContainmentController.state` was
/// at the moment it was asked to wipe, and never actually holds anything.
actor SpyStore: CredentialStore {
    private weak var controller: ContainmentController?
    private(set) var statesSeenDuringWipe: [ContainmentState] = []
    private(set) var installs: [TokenGrant] = []
    private var duringInstall: (@Sendable () async -> Void)?
    private var duringRevoke: (@Sendable () async -> Void)?

    func observe(_ controller: ContainmentController) { self.controller = controller }

    /// Runs once, inside the next `install`, to land an order mid-await.
    func onNextInstall(_ action: @escaping @Sendable () async -> Void) { duringInstall = action }
    /// Runs once, inside the next `revoke`.
    func onNextRevoke(_ action: @escaping @Sendable () async -> Void) { duringRevoke = action }

    func install(_ grant: TokenGrant) async {
        installs.append(grant)
        if let action = duringInstall {
            duringInstall = nil
            await action()
        }
    }

    func revoke(reason: String) async {
        if let controller { statesSeenDuringWipe.append(await controller.state) }
        if let action = duringRevoke {
            duringRevoke = nil
            await action()
        }
    }
}

/// Counts how many requests actually reached the wire.
actor CountingTransport: EdgeTransport {
    private(set) var sent = 0
    func send(_ endpoint: EdgeEndpoint, authorization: AuthorizedRequest) async -> EdgeResponse {
        sent += 1
        return .ok
    }
}

/// Wraps a real vault and, inside `install`, runs an action *before*
/// forwarding: this reproduces an actor scheduling a queued `revoke` ahead
/// of the `install` it was queued behind.
actor ReorderingStore: CredentialStore {
    let vault: CredentialVault
    private var beforeInstall: (@Sendable () async -> Void)?

    init(vault: CredentialVault) { self.vault = vault }

    func onNextInstall(_ action: @escaping @Sendable () async -> Void) { beforeInstall = action }

    func install(_ grant: TokenGrant) async {
        if let action = beforeInstall {
            beforeInstall = nil
            await action()
        }
        await vault.install(grant)
    }

    private var beforeRevoke: (@Sendable () async -> Void)?

    func onNextRevoke(_ action: @escaping @Sendable () async -> Void) { beforeRevoke = action }

    func revoke(reason: String) async { await vault.revoke(reason: reason) }

    func revoke(sessionID: String, reason: String) async {
        if let action = beforeRevoke {
            beforeRevoke = nil
            await action()
        }
        await vault.revoke(sessionID: sessionID, reason: reason)
    }
}

/// Forwards to an in-process edge, running an action once before the
/// first request is forwarded (to land a refresh while it is "in flight").
actor HookTransport: EdgeTransport {
    let edge: EdgeGuard
    private var beforeFirstSend: (@Sendable () async -> Void)?
    private(set) var sent = 0

    init(edge: EdgeGuard) { self.edge = edge }

    func onFirstSend(_ action: @escaping @Sendable () async -> Void) { beforeFirstSend = action }

    func send(_ endpoint: EdgeEndpoint, authorization: AuthorizedRequest) async -> EdgeResponse {
        sent += 1
        if let action = beforeFirstSend {
            beforeFirstSend = nil
            await action()
        }
        return await edge.handle(endpoint: endpoint, accessToken: authorization.accessToken, proof: authorization.proof)
    }
}

actor OutcomeBox {
    private(set) var value: Bool?
    func set(_ newValue: Bool) { value = newValue }
}

actor OutcomeEnumBox {
    private(set) var value: SignInOutcome?
    func set(_ newValue: SignInOutcome) { value = newValue }
}
