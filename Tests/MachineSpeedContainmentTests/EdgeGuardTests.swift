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

    private func signIn(_ edge: EdgeGuard, principal: String = "user-1",
                        scopes: Set<Scope> = ["profile:read", "payments:write"]) async throws -> TokenGrant {
        let proof = try DPoPProofBuilder.make(key: key, method: "POST", url: MachineSpeedDrill.tokenURL,
                                              accessToken: nil, clock: clock)
        return try await edge.issueSession(principal: principal, scopes: scopes, proof: proof)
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
        let pushes = await edge.drainPushDeliveries()
        XCTAssertEqual(pushes, [PushDelivery(principal: "user-1", order: order)])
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

    /// Once the rotated grant has been used and the grace window is over,
    /// the previous token is retired for good: presenting it revokes.
    func testPreviousTokenAfterTheRotationWasUsedAndGraceEndedRevokes() async throws {
        let edge = makeEdge()
        let grant = try await signIn(edge)
        let rotated = try await edge.refresh(refreshToken: grant.refreshToken, proof: try refreshProof())
        let used = try await call(edge, MachineSpeedDrill.profile, rotated)
        XCTAssertEqual(used, .ok)
        clock.advance(byMillis: 30_001)
        do {
            _ = try await edge.refresh(refreshToken: grant.refreshToken, proof: try refreshProof())
            XCTFail("reuse must revoke")
        } catch let EdgeError.revoked(order) {
            XCTAssertEqual(order.order.reason, "refresh_token_reuse")
        }
        let revoked = await edge.isRevoked(sessionID: grant.sessionID)
        XCTAssertTrue(revoked)
    }

    /// A refresh token two rotations old is reuse, and revokes before any
    /// proof is looked at (here the proof is not even a JWT).
    func testOlderRetiredRefreshTokenRevokesBeforeAnyProofCheck() async throws {
        let edge = makeEdge()
        let grant = try await signIn(edge)
        let first = try await edge.refresh(refreshToken: grant.refreshToken, proof: try refreshProof())
        _ = try await edge.refresh(refreshToken: first.refreshToken, proof: try refreshProof())
        // Collected as a Result: a typed `catch let EdgeError.revoked` here
        // crashes the Swift 6.3 compiler used by CI.
        let outcome: Result<TokenGrant, EdgeError>
        do {
            outcome = .success(try await edge.refresh(refreshToken: grant.refreshToken, proof: "not.a.proof"))
        } catch {
            outcome = .failure(error)
        }
        guard case let .failure(.revoked(order)) = outcome else {
            return XCTFail("an older retired token must revoke, got \(outcome)")
        }
        XCTAssertEqual(order.order.reason, "refresh_token_reuse")
    }

    /// Once its retry window has closed, the previous refresh token revokes
    /// before any proof is looked at, too.
    func testPreviousTokenAfterTheRetryWindowRevokesBeforeAnyProofCheck() async throws {
        let edge = makeEdge()
        let grant = try await signIn(edge)
        let rotated = try await edge.refresh(refreshToken: grant.refreshToken, proof: try refreshProof())
        let used = try await call(edge, MachineSpeedDrill.profile, rotated)
        XCTAssertEqual(used, .ok)
        clock.advance(byMillis: 30_001)
        // Collected as a Result: a typed `catch let EdgeError.revoked` here
        // crashes the Swift 6.3 compiler used by CI.
        let outcome: Result<TokenGrant, EdgeError>
        do {
            outcome = .success(try await edge.refresh(refreshToken: grant.refreshToken, proof: "not.a.proof"))
        } catch {
            outcome = .failure(error)
        }
        guard case let .failure(.revoked(order)) = outcome else {
            return XCTFail("reuse after the retry window must revoke, got \(outcome)")
        }
        XCTAssertEqual(order.order.reason, "refresh_token_reuse")
    }

    /// A lost response followed by a retry with the same key is not theft:
    /// within the grace window it gets the same rotated grant back.
    func testRetryWithThePreviousTokenInsideTheGraceWindowIsIdempotent() async throws {
        let edge = makeEdge()
        let grant = try await signIn(edge)
        let rotated = try await edge.refresh(refreshToken: grant.refreshToken, proof: try refreshProof())
        clock.advance(byMillis: 5_000)
        let retried = try await edge.refresh(refreshToken: grant.refreshToken, proof: try refreshProof())
        XCTAssertEqual(retried, rotated)
        let revoked = await edge.isRevoked(sessionID: grant.sessionID)
        XCTAssertFalse(revoked)
        let response = try await call(edge, MachineSpeedDrill.profile, rotated)
        XCTAssertEqual(response, .ok)
    }

    /// A phone that lost the response and came back online minutes later:
    /// the rotated grant was never used, so the bound-key retry is honest.
    func testBoundKeyRetryMinutesLaterBeforeTheRotationIsUsedIsIdempotent() async throws {
        let edge = makeEdge()
        let grant = try await signIn(edge)
        let rotated = try await edge.refresh(refreshToken: grant.refreshToken, proof: try refreshProof())
        clock.advance(byMillis: 290_000)  // ~5 minutes, still inside the access TTL of the rotated grant
        let retried = try await edge.refresh(refreshToken: grant.refreshToken, proof: try refreshProof())
        XCTAssertEqual(retried, rotated)
        let revoked = await edge.isRevoked(sessionID: grant.sessionID)
        XCTAssertFalse(revoked)
    }

    /// On the retry path only a wrong-key proof is evidence of theft; a
    /// skewed clock is just an invalid proof.
    func testRetryWithAStaleProofIsRefusedNotRevoked() async throws {
        let edge = makeEdge()
        let grant = try await signIn(edge)
        _ = try await edge.refresh(refreshToken: grant.refreshToken, proof: try refreshProof())
        let stale = try refreshProof()
        clock.advance(byMillis: 120_000)
        do {
            _ = try await edge.refresh(refreshToken: grant.refreshToken, proof: stale)
            XCTFail("a stale proof must be refused")
        } catch {
            XCTAssertEqual(error, .invalidProof(.outsideTimeWindow))
        }
        let revoked = await edge.isRevoked(sessionID: grant.sessionID)
        XCTAssertFalse(revoked)
    }

    func testWrongKeyRefreshesCountTowardTheStolenTokenThreshold() async throws {
        let edge = makeEdge(.init(stolenTokenThreshold: 3))
        let grant = try await signIn(edge)
        var outcomes: [EdgeError] = []
        for _ in 0..<3 {
            let thiefProof = try refreshProof(try SoftwareProofKey())
            do {
                _ = try await edge.refresh(refreshToken: grant.refreshToken, proof: thiefProof)
            } catch {
                outcomes.append(error)
            }
        }
        XCTAssertEqual(outcomes.count, 3)
        XCTAssertEqual(outcomes.first, .invalidProof(.keyNotBound))
        guard outcomes.count == 3, case .revoked = outcomes[2] else { return XCTFail("\(outcomes)") }
    }

    func testPreviousTokenFromAnotherKeyInsideTheGraceWindowRevokes() async throws {
        let edge = makeEdge()
        let grant = try await signIn(edge)
        _ = try await edge.refresh(refreshToken: grant.refreshToken, proof: try refreshProof())
        do {
            _ = try await edge.refresh(refreshToken: grant.refreshToken, proof: try refreshProof(try SoftwareProofKey()))
            XCTFail("a thief's retry must revoke")
        } catch let EdgeError.revoked(order) {
            XCTAssertEqual(order.order.reason, "refresh_token_reuse")
        }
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

    /// Sign-in accepts keys nobody has seen, so it is rate-limited: a flood
    /// is refused after the burst and the existing session keeps working.
    /// (Key-table sizing for sign-in churn: `testKeyTableCountsSignInChurn`.)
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

    /// The key table is sized for live sessions *plus* one proof window
    /// of sign-ins: keys of sessions that were just replaced keep their
    /// entries until they expire, and must not crowd out an idle victim.
    func testKeyTableCountsSignInChurn() async throws {
        let edge = makeEdge(.init(maxSessions: 10, maxSessionsPerPrincipal: 1,
                                  signInPolicy: .init(capacity: 30, refillPerSecond: 0),
                                  verifier: .init(maxTrackedKeys: 1)))
        let victim = try await signIn(edge)
        let first = try await call(edge, MachineSpeedDrill.profile, victim)
        XCTAssertEqual(first, .ok)
        clock.advance(byMillis: 62_000)  // past iat + maxAge + 1: the victim's entries have expired
        var issued = 0
        for _ in 0..<29 {
            let proof = try DPoPProofBuilder.make(key: try SoftwareProofKey(), method: "POST",
                                                  url: MachineSpeedDrill.tokenURL, accessToken: nil, clock: clock)
            if (try? await edge.issueSession(principal: "churn", scopes: [], proof: proof)) != nil { issued += 1 }
        }
        XCTAssertEqual(issued, 29)
        // The assertion that matters: the idle victim, whose key is now
        // "new" to the table, is not crowded out by the churned keys.
        let response = try await call(edge, MachineSpeedDrill.profile, victim)
        XCTAssertEqual(response, .ok)
    }

    /// EdgeGuard raises the per-key quota to cover everything the velocity
    /// budget allows within the proof window.
    func testPerKeyQuotaIsRaisedToFitTheVelocityBudget() async {
        let edge = makeEdge(.init(verifier: .init(maxEntriesPerKey: 1)))
        let configuration = await edge.configuration
        // (20 + 1 refills/s) × 66 s (60 s age + 5 s skew + 1) + (60 + 5) burst = 1,451
        XCTAssertEqual(configuration.verifier.maxEntriesPerKey, 1_451)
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
    }

    /// `stolenTokenThreshold = Int.max` set after init: wrong-key proofs
    /// are counted without overflow and never revoke.
    func testHugeStolenTokenThresholdCountsWithoutTrapping() async throws {
        var configuration = EdgeGuard.Configuration()
        configuration.stolenTokenThreshold = Int.max
        let edge = makeEdge(configuration)
        let grant = try await signIn(edge)
        for _ in 0..<5 {
            let response = try await call(edge, MachineSpeedDrill.profile, grant, signer: try SoftwareProofKey())
            XCTAssertEqual(response, .unauthorized(.invalidProof(.keyNotBound)))
        }
        let revoked = await edge.isRevoked(sessionID: grant.sessionID)
        XCTAssertFalse(revoked)
    }

    /// Many signed-in keys flooding valid proofs each fill only their own
    /// replay quota; a victim session is unaffected.
    func testManyKeysFloodingCannotLockOutAVictim() async throws {
        let edge = makeEdge(.init(standardPolicy: .init(capacity: 1, refillPerSecond: 0),
                                  highImpactPolicy: .init(capacity: 1, refillPerSecond: 0),
                                  maxSessions: 30, maxSessionsPerPrincipal: 30,
                                  verifier: .init(maxEntriesPerKey: 2)))
        let victim = try await signIn(edge)
        for index in 0..<19 {
            let attackerKey = try SoftwareProofKey()
            let proof = try DPoPProofBuilder.make(key: attackerKey, method: "POST", url: MachineSpeedDrill.tokenURL,
                                                  accessToken: nil, clock: clock)
            let grant = try await edge.issueSession(principal: "attacker-\(index)", scopes: ["profile:read"], proof: proof)
            for _ in 0..<10 { _ = try await call(edge, MachineSpeedDrill.profile, grant, signer: attackerKey) }
        }
        let response = try await call(edge, MachineSpeedDrill.profile, victim)
        XCTAssertEqual(response, .ok)
    }

    /// After more than a day, the stored order is re-signed with a fresh
    /// issuedAt and the same sequence, so the device will still accept it.
    func testAnOldOrderIsReSignedBeforeItIsServed() async throws {
        let edge = makeEdge(.init(accessTokenTTLMillis: 200_000_000, refreshWindowMillis: 200_000_000))
        let grant = try await signIn(edge)
        let originalValue = await edge.revoke(sessionID: grant.sessionID, reason: "manual")
        let original = try XCTUnwrap(originalValue)
        clock.advance(byMillis: 90_000_000)  // 25 h
        let response = try await call(edge, MachineSpeedDrill.profile, grant)
        guard case let .revoked(served) = response else { return XCTFail("\(response)") }
        XCTAssertEqual(served.order.sequence, original.order.sequence)
        XCTAssertEqual(served.order.issuedAtMillis, clock.nowMillis())
        let verifier = try XCTUnwrap(OrderVerifier(pinnedPublicKey: edge.orderVerificationKey))
        XCTAssertNil(verifier.check(served, expectedSessionID: grant.sessionID, lastAppliedSequence: 0,
                                    nowMillis: clock.nowMillis()))
        XCTAssertEqual(verifier.check(original, expectedSessionID: grant.sessionID, lastAppliedSequence: 0,
                                      nowMillis: clock.nowMillis()), .tooOld)
    }

    func testVelocityTripRevokesEverySessionOfThePrincipal() async throws {
        let edge = makeEdge(.init(highImpactPolicy: .init(capacity: 1, refillPerSecond: 0), tripThreshold: 1))
        let first = try await signIn(edge)
        let second = try await signIn(edge)
        _ = try await call(edge, MachineSpeedDrill.transfer, first)
        let tripped = try await call(edge, MachineSpeedDrill.transfer, first)
        guard case .revoked = tripped else { return XCTFail("\(tripped)") }
        let secondRevoked = await edge.isRevoked(sessionID: second.sessionID)
        XCTAssertTrue(secondRevoked)
    }

    func testSigningInBeyondThePerPrincipalCapEndsTheOldestSession() async throws {
        let edge = makeEdge(.init(maxSessionsPerPrincipal: 2))
        let oldest = try await signIn(edge)
        let middle = try await signIn(edge)
        let newest = try await signIn(edge)
        let oldResponse = try await call(edge, MachineSpeedDrill.profile, oldest)
        XCTAssertEqual(oldResponse, .unauthorized(.unknownToken))
        let middleResponse = try await call(edge, MachineSpeedDrill.profile, middle)
        XCTAssertEqual(middleResponse, .ok)
        let newestResponse = try await call(edge, MachineSpeedDrill.profile, newest)
        XCTAssertEqual(newestResponse, .ok)
        let count = await edge.sessionCount
        XCTAssertEqual(count, 2)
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

    /// The device's containment state is in memory, so a relaunch would
    /// start "normal". The edge refuses sign-in for a principal with an
    /// unreleased revocation, answering with the session's order.
    func testSignInIsRefusedWhileThePrincipalIsContainedUntilRelease() async throws {
        let edge = makeEdge()
        let grant = try await signIn(edge)
        let containValue = await edge.revoke(sessionID: grant.sessionID, reason: "manual")
        let contain = try XCTUnwrap(containValue)
        do {
            _ = try await signIn(edge)
            XCTFail("sign-in must be refused while contained")
        } catch let EdgeError.revoked(order) {
            XCTAssertEqual(order.order.sequence, contain.order.sequence)
            XCTAssertEqual(order.order.action, .contain)
        }
        let other = try await signIn(edge, principal: "someone-else")
        XCTAssertFalse(other.sessionID.isEmpty, "other principals are unaffected")
        _ = await edge.release(sessionID: grant.sessionID)
        let again = try await signIn(edge)
        XCTAssertNotEqual(again.sessionID, grant.sessionID)
    }

    /// Review clears the account: a trip revokes every session of the
    /// principal, and releasing the one under review lifts the hold for all
    /// of them (each gets its own release order). Other principals keep theirs.
    func testReleaseOfOneSessionLiftsTheHoldForThePrincipal() async throws {
        let edge = makeEdge()
        let first = try await signIn(edge)
        let second = try await signIn(edge)
        let bystander = try await signIn(edge, principal: "someone-else")
        _ = await edge.revoke(sessionID: first.sessionID, reason: "velocity_trip")
        _ = await edge.revoke(sessionID: second.sessionID, reason: "velocity_trip")
        _ = await edge.revoke(sessionID: bystander.sessionID, reason: "manual")
        _ = await edge.drainPushDeliveries()
        let releaseValue = await edge.release(sessionID: first.sessionID)
        let release = try XCTUnwrap(releaseValue)
        XCTAssertEqual(release.order.sessionID, first.sessionID)
        let pushed = await edge.drainPushDeliveries()
        XCTAssertEqual(Set(pushed.map(\.order.order.sessionID)), [first.sessionID, second.sessionID])
        XCTAssertTrue(pushed.allSatisfy { $0.order.order.action == .release && $0.principal == "user-1" })
        let again = try await signIn(edge)
        XCTAssertFalse([first.sessionID, second.sessionID].contains(again.sessionID))
        do {
            _ = try await signIn(edge, principal: "someone-else")
            XCTFail("another principal's hold must stay")
        } catch let EdgeError.revoked(order) {
            XCTAssertEqual(order.order.sessionID, bystander.sessionID)
        }
    }

    /// The refresh window applies to the retry path too: an old token
    /// retried after the window is unknown, not answered with a stale grant.
    func testRetryWithThePreviousTokenAfterTheRefreshWindowIsRefused() async throws {
        let edge = makeEdge(.init(accessTokenTTLMillis: 1_000, refreshWindowMillis: 1_000))
        let grant = try await signIn(edge)
        _ = try await edge.refresh(refreshToken: grant.refreshToken, proof: try refreshProof())
        clock.advance(byMillis: 2_500)  // past the rotated grant's expiry + window, rotation never used
        let retryProof = try refreshProof()
        do {
            _ = try await edge.refresh(refreshToken: grant.refreshToken, proof: retryProof)
            XCTFail("a retry after the window must be refused")
        } catch {
            XCTAssertEqual(error, .unknownRefreshToken)
        }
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
        _ = try await signIn(edge, principal: "user-2")
        let count = await edge.sessionCount
        XCTAssertEqual(count, 1)
    }

    func testPushOutboxIsBounded() async throws {
        let edge = makeEdge(.init(maxSessions: 2_000, signInPolicy: .init(capacity: 5_000, refillPerSecond: 0),
                                  verifier: .init(maxEntriesPerKey: 5_000)))
        for index in 0..<(EdgeGuard.pushOutboxCapacity + 5) {
            let grant = try await signIn(edge, principal: "user-\(index)")
            await edge.revoke(sessionID: grant.sessionID, reason: "r")
        }
        let drained = await edge.drainPushDeliveries()
        XCTAssertEqual(drained.count, EdgeGuard.pushOutboxCapacity)
    }
}
