import Foundation
import XCTest
@testable import MachineSpeedContainment

final class EdgeGuardTests: XCTestCase {
    private var clock: ManualClock!
    private var key: SoftwareProofKey!

    override func setUpWithError() throws {
        clock = ManualClock()
        key = try SoftwareProofKey()
    }

    private func makeEdge(_ configuration: EdgeGuard.Configuration = .init()) -> EdgeGuard {
        EdgeGuard(configuration: configuration, clock: clock)
    }

    private func signIn(_ edge: EdgeGuard, scopes: Set<Scope> = ["profile:read", "payments:write"]) async throws -> TokenGrant {
        let proof = try DPoPProofBuilder.make(key: key, method: "POST", url: MachineSpeedDrill.tokenURL,
                                              accessToken: nil, clock: clock)
        return try await edge.issueSession(principal: "user-1", scopes: scopes, proof: proof)
    }

    private func call(_ edge: EdgeGuard, _ endpoint: EdgeEndpoint, _ grant: TokenGrant,
                      signer: SoftwareProofKey? = nil) async throws -> EdgeResponse {
        let proof = try DPoPProofBuilder.make(key: signer ?? key, method: endpoint.method, url: endpoint.url,
                                              accessToken: grant.accessToken, clock: clock)
        return await edge.handle(endpoint: endpoint, accessToken: grant.accessToken, proof: proof)
    }

    private func refreshProof(_ signer: SoftwareProofKey? = nil) throws -> String {
        try DPoPProofBuilder.make(key: signer ?? key, method: "POST", url: MachineSpeedDrill.tokenURL,
                                  accessToken: nil, clock: clock)
    }

    func testBoundCallerIsServed() async throws {
        let edge = makeEdge()
        let grant = try await signIn(edge)
        let response = try await call(edge, MachineSpeedDrill.profile, grant)
        XCTAssertEqual(response, .ok)
    }

    func testMissingScopeIsForbidden() async throws {
        let edge = makeEdge()
        let grant = try await signIn(edge, scopes: ["profile:read"])
        let response = try await call(edge, MachineSpeedDrill.transfer, grant)
        XCTAssertEqual(response, .forbidden)
    }

    func testExpiredTokenIsRefused() async throws {
        let edge = makeEdge()
        let grant = try await signIn(edge)
        clock.advance(byMillis: 300_000)
        let response = try await call(edge, MachineSpeedDrill.profile, grant)
        XCTAssertEqual(response, .unauthorized(.expiredToken))
    }

    func testStolenTokenRevokesSessionAtThresholdAndQueuesPush() async throws {
        let edge = makeEdge(.init(stolenTokenThreshold: 3))
        let grant = try await signIn(edge)
        let thief = try SoftwareProofKey()
        let first = try await call(edge, MachineSpeedDrill.profile, grant, signer: thief)
        let second = try await call(edge, MachineSpeedDrill.profile, grant, signer: thief)
        XCTAssertEqual(first, .unauthorized(.invalidProof(.keyNotBound)))
        XCTAssertEqual(second, .unauthorized(.invalidProof(.keyNotBound)))
        let third = try await call(edge, MachineSpeedDrill.profile, grant, signer: thief)
        guard case let .revoked(order) = third else { return XCTFail("expected revocation, got \(third)") }
        XCTAssertEqual(order.order.reason, "stolen_token_use")
        XCTAssertEqual(order.order.action, .contain)
        let pushes = await edge.drainPushOutbox()
        XCTAssertEqual(pushes, [order])
        // The real device now gets the same order on the pull path.
        let device = try await call(edge, MachineSpeedDrill.profile, grant)
        XCTAssertEqual(device, .revoked(order))
    }

    /// The ordering property: a thief with the token but no key must not be
    /// able to spend the victim's velocity budget or trip containment.
    func testUnsignedNoiseDoesNotDrainVelocityBudget() async throws {
        let edge = makeEdge(.init(highImpactPolicy: .init(capacity: 2, refillPerSecond: 0), tripThreshold: 1))
        let grant = try await signIn(edge)
        for _ in 0..<100 {
            let response = await edge.handle(endpoint: MachineSpeedDrill.transfer, accessToken: grant.accessToken, proof: "not.a.proof")
            XCTAssertEqual(response, .unauthorized(.invalidProof(.malformed)))
        }
        let legitimate = try await call(edge, MachineSpeedDrill.transfer, grant)
        XCTAssertEqual(legitimate, .ok)
        let revoked = await edge.isRevoked(sessionID: grant.sessionID)
        XCTAssertFalse(revoked)
    }

    func testHighImpactBurstTripsContainment() async throws {
        let edge = makeEdge(.init(highImpactPolicy: .init(capacity: 3, refillPerSecond: 0), tripThreshold: 4))
        let grant = try await signIn(edge)
        var outcomes: [EdgeResponse] = []
        for _ in 0..<10 {
            clock.advance(byMillis: 10)
            outcomes.append(try await call(edge, MachineSpeedDrill.transfer, grant))
        }
        XCTAssertEqual(outcomes.filter { $0 == .ok }.count, 3)
        XCTAssertEqual(outcomes.filter { $0 == .tooManyRequests }.count, 3)
        guard outcomes.count == 10, case let .revoked(order) = outcomes[6] else {
            return XCTFail("the 4th refusal should revoke: \(outcomes)")
        }
        XCTAssertEqual(order.order.reason, "velocity_trip")
    }

    func testRefusalsOutsideTheTripWindowDoNotAccumulate() async throws {
        let edge = makeEdge(.init(highImpactPolicy: .init(capacity: 1, refillPerSecond: 0),
                                  tripThreshold: 3, tripWindowMillis: 1_000))
        let grant = try await signIn(edge)
        _ = try await call(edge, MachineSpeedDrill.transfer, grant)
        for _ in 0..<6 {
            clock.advance(byMillis: 600)
            let response = try await call(edge, MachineSpeedDrill.transfer, grant)
            XCTAssertEqual(response, .tooManyRequests)
        }
    }

    func testStandardEndpointsNeverTripContainment() async throws {
        let edge = makeEdge(.init(standardPolicy: .init(capacity: 1, refillPerSecond: 0), tripThreshold: 1))
        let grant = try await signIn(edge)
        _ = try await call(edge, MachineSpeedDrill.profile, grant)
        for _ in 0..<5 {
            let response = try await call(edge, MachineSpeedDrill.profile, grant)
            XCTAssertEqual(response, .tooManyRequests)
        }
    }

    func testRefreshRotatesTokensAndOldAccessTokenStopsWorking() async throws {
        let edge = makeEdge()
        let grant = try await signIn(edge)
        let next = try await edge.refresh(refreshToken: grant.refreshToken, proof: try refreshProof())
        XCTAssertNotEqual(next.accessToken, grant.accessToken)
        XCTAssertNotEqual(next.refreshToken, grant.refreshToken)
        let old = try await call(edge, MachineSpeedDrill.profile, grant)
        XCTAssertEqual(old, .unauthorized(.unknownToken))
        let fresh = try await call(edge, MachineSpeedDrill.profile, next)
        XCTAssertEqual(fresh, .ok)
    }

    func testRefreshWithWrongKeyIsRefused() async throws {
        let edge = makeEdge()
        let grant = try await signIn(edge)
        do {
            _ = try await edge.refresh(refreshToken: grant.refreshToken, proof: try refreshProof(try SoftwareProofKey()))
            XCTFail("a refresh signed by another key must fail")
        } catch {
            XCTAssertEqual(error as? EdgeError, .invalidProof(.keyNotBound))
        }
    }

    func testRetiredRefreshTokenRevokesTheSession() async throws {
        let edge = makeEdge()
        let grant = try await signIn(edge)
        _ = try await edge.refresh(refreshToken: grant.refreshToken, proof: try refreshProof())
        do {
            _ = try await edge.refresh(refreshToken: grant.refreshToken, proof: try refreshProof())
            XCTFail("reuse must revoke")
        } catch let EdgeError.revoked(order) {
            XCTAssertEqual(order.order.reason, "refresh_token_reuse")
        }
        let revoked = await edge.isRevoked(sessionID: grant.sessionID)
        XCTAssertTrue(revoked)
    }

    func testRefreshAfterTheWindowIsRefused() async throws {
        let edge = makeEdge(.init(accessTokenTTLMillis: 1_000, refreshWindowMillis: 1_000))
        let grant = try await signIn(edge)
        clock.advance(byMillis: 2_000)
        do {
            _ = try await edge.refresh(refreshToken: grant.refreshToken, proof: try refreshProof())
            XCTFail("expired refresh must fail")
        } catch {
            XCTAssertEqual(error as? EdgeError, .unknownRefreshToken)
        }
    }

    /// Sign-in accepts keys nobody has seen, so it is rate-limited and has
    /// its own replay cache: a flood of fresh-key sign-ins cannot lock an
    /// existing session out.
    func testSignInFloodCannotLockOutAnExistingSession() async throws {
        let edge = makeEdge()
        let grant = try await signIn(edge)
        var issued = 0
        var limited = 0
        for _ in 0..<500 {
            let floodKey = try SoftwareProofKey()
            let proof = try DPoPProofBuilder.make(key: floodKey, method: "POST", url: MachineSpeedDrill.tokenURL,
                                                  accessToken: nil, clock: clock)
            do {
                _ = try await edge.issueSession(principal: "flood", scopes: [], proof: proof)
                issued += 1
            } catch {
                if error == .rateLimited { limited += 1 }
            }
        }
        XCTAssertEqual(issued, 19, "the default sign-in burst is 20, one used by the real session")
        XCTAssertEqual(limited, 481)
        let response = try await call(edge, MachineSpeedDrill.profile, grant)
        XCTAssertEqual(response, .ok)
    }

    /// Even with a generous sign-in budget, sign-in proofs live in their own
    /// replay cache: filling it cannot touch existing sessions' requests.
    func testSignInProofsUseTheirOwnReplayCache() async throws {
        let edge = makeEdge(.init(signInPolicy: .init(capacity: 10_000, refillPerSecond: 0),
                                  verifier: .init(replayCacheCapacity: 50, maxEntriesPerKey: 50)))
        let grant = try await signIn(edge)
        var refused = 0
        for _ in 0..<200 {
            let proof = try DPoPProofBuilder.make(key: try SoftwareProofKey(), method: "POST",
                                                  url: MachineSpeedDrill.tokenURL, accessToken: nil, clock: clock)
            do { _ = try await edge.issueSession(principal: "flood", scopes: [], proof: proof) } catch { refused += 1 }
        }
        XCTAssertEqual(refused, 151, "the sign-in cache holds 50 proofs; the flood fills it")
        let response = try await call(edge, MachineSpeedDrill.profile, grant)
        XCTAssertEqual(response, .ok)
    }

    func testPullPathServesTheNewestOrder() async throws {
        let edge = makeEdge()
        let grant = try await signIn(edge)
        let contain = await edge.revoke(sessionID: grant.sessionID, reason: "manual")
        let afterContain = try await call(edge, MachineSpeedDrill.profile, grant)
        XCTAssertEqual(afterContain, contain.map { .revoked($0) })
        let release = await edge.release(sessionID: grant.sessionID)
        let afterRelease = try await call(edge, MachineSpeedDrill.profile, grant)
        XCTAssertEqual(afterRelease, release.map { .revoked($0) })
    }

    /// Configuration fields set to hostile values *after* init must be
    /// clamped again by `EdgeGuard.init`, not trap later.
    func testOutOfRangeConfigurationSetAfterInitDoesNotTrap() async throws {
        var configuration = EdgeGuard.Configuration()
        configuration.tripThreshold = Int.min
        configuration.stolenTokenThreshold = Int.max
        configuration.tripWindowMillis = Int64.min
        configuration.maxSessions = -1
        configuration.highImpactPolicy.capacity = -5
        configuration.highImpactPolicy.refillPerSecond = -5
        configuration.highImpactPolicy.maxTrackedKeys = 0
        configuration.signInPolicy.capacity = 0
        configuration.verifier.maxSkewMillis = Int64.min
        configuration.accessTokenTTLMillis = Int64.max
        let edge = makeEdge(configuration)
        let grant = try await signIn(edge)
        // Capacity clamps to 1 and the trip threshold to 1: one call, one refusal, revoked.
        let first = try await call(edge, MachineSpeedDrill.transfer, grant)
        XCTAssertEqual(first, .ok)
        clock.advance(byMillis: 1)
        let second = try await call(edge, MachineSpeedDrill.transfer, grant)
        guard case .revoked = second else { return XCTFail("expected revocation, got \(second)") }
        for _ in 0..<5 {
            _ = try await call(edge, MachineSpeedDrill.profile, grant, signer: try SoftwareProofKey())
        }
    }

    func testRevokeIsIdempotentAndReleaseHasAHigherSequence() async throws {
        let edge = makeEdge()
        let grant = try await signIn(edge)
        let first = await edge.revoke(sessionID: grant.sessionID, reason: "manual")
        let second = await edge.revoke(sessionID: grant.sessionID, reason: "other")
        XCTAssertNotNil(first)
        XCTAssertEqual(first, second)
        let release = await edge.release(sessionID: grant.sessionID)
        XCTAssertEqual(release?.order.action, .release)
        XCTAssertGreaterThan(release?.order.sequence ?? 0, first?.order.sequence ?? Int64.max)
        let unknown = await edge.release(sessionID: "s-nope")
        XCTAssertNil(unknown)
    }

    func testSessionTableFailsClosedWhenFullOfLiveSessions() async throws {
        let edge = makeEdge(.init(maxSessions: 2))
        _ = try await signIn(edge)
        _ = try await signIn(edge)
        do {
            _ = try await signIn(edge)
            XCTFail("third session must be refused")
        } catch {
            XCTAssertEqual(error as? EdgeError, .sessionTableFull)
        }
    }

    func testRevokedSessionsAreReclaimedWhenTheTableFills() async throws {
        let edge = makeEdge(.init(maxSessions: 1))
        let first = try await signIn(edge)
        await edge.revoke(sessionID: first.sessionID, reason: "manual")
        _ = try await signIn(edge)
        let count = await edge.sessionCount
        XCTAssertEqual(count, 1)
    }

    func testPushOutboxIsBounded() async throws {
        let edge = makeEdge(.init(maxSessions: 2_000, signInPolicy: .init(capacity: 5_000, refillPerSecond: 0),
                                  verifier: .init(maxEntriesPerKey: 5_000)))
        for _ in 0..<(EdgeGuard.pushOutboxCapacity + 5) {
            let grant = try await signIn(edge)
            await edge.revoke(sessionID: grant.sessionID, reason: "r")
        }
        let drained = await edge.drainPushOutbox()
        XCTAssertEqual(drained.count, EdgeGuard.pushOutboxCapacity)
    }
}
