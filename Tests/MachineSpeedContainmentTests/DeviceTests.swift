import Foundation
import XCTest
@testable import MachineSpeedContainment

final class ContainmentControllerTests: XCTestCase {
    func testVerifiedContainOrderFlipsStateAndWipesTheVault() async throws {
        let world = try await DrillWorld.make(.hardened)
        let orderValue = await world.edge.revoke(sessionID: world.grant.sessionID, reason: "manual")
        let order = try XCTUnwrap(orderValue)
        let outcome = await world.controller.apply(order)
        guard case .applied(.contained(reason: "manual", _)) = outcome else { return XCTFail("\(outcome)") }
        let phase = await world.vault.phase
        XCTAssertEqual(phase, .revoked(reason: "manual"))
        let call = await world.client.call(MachineSpeedDrill.profile)
        XCTAssertEqual(call, .blockedLocally("contained"))
    }

    func testOrderSignedByAnotherKeyIsRejected() async throws {
        let world = try await DrillWorld.make(.hardened)
        let forged = try XCTUnwrap(OrderSigner().sign(ContainmentOrder(
            action: .contain, sessionID: world.grant.sessionID, sequence: 1,
            issuedAtMillis: world.clock.nowMillis(), reason: "forged")))
        let outcome = await world.controller.apply(forged)
        XCTAssertEqual(outcome, .rejected(.badSignature))
        let state = await world.controller.state
        XCTAssertEqual(state, .normal)
    }

    func testTamperedOrderFailsSignature() async throws {
        let world = try await DrillWorld.make(.hardened)
        let realValue = await world.edge.revoke(sessionID: world.grant.sessionID, reason: "manual")
        let real = try XCTUnwrap(realValue)
        let tampered = SignedContainmentOrder(
            order: ContainmentOrder(action: .release, sessionID: real.order.sessionID, sequence: real.order.sequence,
                                    issuedAtMillis: real.order.issuedAtMillis, reason: real.order.reason),
            signature: real.signature)
        let outcome = await world.controller.apply(tampered)
        XCTAssertEqual(outcome, .rejected(.badSignature))
    }

    func testOrderForAnotherSessionIsRejected() async throws {
        let world = try await DrillWorld.make(.hardened)
        let other = try await DrillWorld.make(.hardened)
        // Same edge key is required for a meaningful wrong-session test.
        let proof = try await world.vault.signInProof()
        let secondGrant = try await world.edge.issueSession(principal: "user-99", scopes: [], proof: proof)
        let orderValue = await world.edge.revoke(sessionID: secondGrant.sessionID, reason: "manual")
        let order = try XCTUnwrap(orderValue)
        let outcome = await world.controller.apply(order)
        XCTAssertEqual(outcome, .rejected(.wrongSession))
        let otherOutcome = await other.controller.apply(order)
        XCTAssertEqual(otherOutcome, .rejected(.badSignature), "a different edge's key does not verify")
    }

    func testReplayedOrderIsRejectedAsStale() async throws {
        let world = try await DrillWorld.make(.hardened)
        let containValue = await world.edge.revoke(sessionID: world.grant.sessionID, reason: "manual")
        let contain = try XCTUnwrap(containValue)
        let releaseValue = await world.edge.release(sessionID: world.grant.sessionID)
        let release = try XCTUnwrap(releaseValue)
        _ = await world.controller.apply(contain)
        let released = await world.controller.apply(release)
        XCTAssertEqual(released, .applied(.awaitingSignIn))
        let replay = await world.controller.apply(contain)
        XCTAssertEqual(replay, .rejected(.staleSequence))
        let state = await world.controller.state
        XCTAssertEqual(state, .awaitingSignIn)
    }

    func testOldAndFutureOrdersAreRejected() async throws {
        let world = try await DrillWorld.make(.hardened)
        let orderValue = await world.edge.revoke(sessionID: world.grant.sessionID, reason: "manual")
        let order = try XCTUnwrap(orderValue)
        world.clock.advance(byMillis: 86_400_001)
        let old = await world.controller.apply(order)
        XCTAssertEqual(old, .rejected(.tooOld))
        world.clock.advance(byMillis: -86_400_001 - 300_001)
        let future = await world.controller.apply(order)
        XCTAssertEqual(future, .rejected(.fromTheFuture))
    }

    func testSignInIsRefusedWhileContainedAndAllowedAfterRelease() async throws {
        let world = try await DrillWorld.make(.hardened)
        let containValue = await world.edge.revoke(sessionID: world.grant.sessionID, reason: "manual")
        let contain = try XCTUnwrap(containValue)
        _ = await world.controller.apply(contain)
        let refused = await world.controller.bind(sessionID: "s-new")
        XCTAssertFalse(refused)
        let releaseValue = await world.edge.release(sessionID: world.grant.sessionID)
        let release = try XCTUnwrap(releaseValue)
        _ = await world.controller.apply(release)
        let accepted = await world.controller.bind(sessionID: "s-new")
        XCTAssertTrue(accepted)
        let state = await world.controller.state
        XCTAssertEqual(state, .normal)
    }

    func testRestrictOnlyNarrowsAndNeverOverridesContainment() async throws {
        let world = try await DrillWorld.make(.hardened)
        await world.controller.restrict(reason: "local")
        var state = await world.controller.state
        XCTAssertEqual(state, .restricted(reason: "local"))
        await world.controller.liftRestriction()
        state = await world.controller.state
        XCTAssertEqual(state, .normal)
        let containValue = await world.edge.revoke(sessionID: world.grant.sessionID, reason: "manual")
        let contain = try XCTUnwrap(containValue)
        _ = await world.controller.apply(contain)
        await world.controller.restrict(reason: "local")
        await world.controller.liftRestriction()
        state = await world.controller.state
        guard case .contained = state else { return XCTFail("restriction calls must not leave containment: \(state)") }
    }

    func testStateStreamYieldsCurrentStateThenChanges() async throws {
        let world = try await DrillWorld.make(.hardened)
        let stream = await world.controller.states()
        var iterator = stream.makeAsyncIterator()
        let initial = await iterator.next()
        XCTAssertEqual(initial, .normal)
        await world.controller.restrict(reason: "local")
        let next = await iterator.next()
        XCTAssertEqual(next, .restricted(reason: "local"))
    }

    func testCancelledObserverIsRemoved() async throws {
        let world = try await DrillWorld.make(.hardened)
        let task = Task {
            for await _ in await world.controller.states() {}
        }
        var count = 0
        for _ in 0..<1_000 {
            count = await world.controller.observerCount
            if count == 1 { break }
            await Task.yield()
        }
        XCTAssertEqual(count, 1)
        task.cancel()
        for _ in 0..<1_000 {
            count = await world.controller.observerCount
            if count == 0 { break }
            await Task.yield()
        }
        XCTAssertEqual(count, 0)
    }
}

final class CredentialVaultTests: XCTestCase {
    func testConcurrentCallersShareOneRefresh() async throws {
        let clock = ManualClock(startMillis: 1_000_000)
        let refresher = GatedRefresher(result: .success(makeGrant(expiresAt: 10_000_000, access: "A2", refresh: "R2")))
        let vault = CredentialVault(key: try SoftwareProofKey(), refresher: refresher, clock: clock,
                                    tokenURL: MachineSpeedDrill.tokenURL)
        await vault.install(makeGrant(expiresAt: 1_010_000))  // inside the 30 s leeway
        let tasks = (0..<10).map { _ in
            Task { try await vault.authorize(method: "GET", url: profileURL) }
        }
        await refresher.waitForCalls(1)
        for _ in 0..<200 { await Task.yield() }
        await refresher.release()
        for task in tasks {
            let auth = try await task.value
            XCTAssertEqual(auth.accessToken, "A2")
        }
        let calls = await refresher.calls
        XCTAssertEqual(calls, 1)
    }

    /// The reentrancy guarantee: a refresh that completes after revocation
    /// must not bring the credentials back.
    func testRevocationDuringRefreshIsNotUndoneByTheRefreshResult() async throws {
        let clock = ManualClock(startMillis: 1_000_000)
        let refresher = GatedRefresher(result: .success(makeGrant(expiresAt: 10_000_000, access: "A2", refresh: "R2")))
        let vault = CredentialVault(key: try SoftwareProofKey(), refresher: refresher, clock: clock,
                                    tokenURL: MachineSpeedDrill.tokenURL)
        await vault.install(makeGrant(expiresAt: 1_010_000))
        let task = Task { try await vault.authorize(method: "GET", url: profileURL) }
        await refresher.waitForCalls(1)
        await vault.revoke(reason: "contained")
        await refresher.release()
        do {
            _ = try await task.value
            XCTFail("authorize must fail after revocation")
        } catch {
            XCTAssertEqual(error as? VaultError, .revoked(reason: "contained", order: nil))
        }
        let phase = await vault.phase
        XCTAssertEqual(phase, .revoked(reason: "contained"))
    }

    func testServerRevocationOnRefreshSurfacesTheOrder() async throws {
        let world = try await DrillWorld.make(.hardened)
        let orderValue = await world.edge.revoke(sessionID: world.grant.sessionID, reason: "manual")
        let order = try XCTUnwrap(orderValue)
        world.clock.advance(byMillis: 290_000)  // into the refresh leeway
        do {
            _ = try await world.vault.authorize(method: "GET", url: profileURL)
            XCTFail("refresh of a revoked session must fail")
        } catch {
            XCTAssertEqual(error as? VaultError, .revoked(reason: "manual", order: order))
        }
    }

    func testFreshTokenIsUsedWithoutRefreshing() async throws {
        let clock = ManualClock(startMillis: 0)
        let refresher = GatedRefresher(result: .failure(.unknownRefreshToken))
        let vault = CredentialVault(key: try SoftwareProofKey(), refresher: refresher, clock: clock,
                                    tokenURL: MachineSpeedDrill.tokenURL)
        await vault.install(makeGrant(expiresAt: 300_000))
        let auth = try await vault.authorize(method: "GET", url: profileURL)
        XCTAssertEqual(auth.accessToken, "A")
        let calls = await refresher.calls
        XCTAssertEqual(calls, 0)
    }

    func testSignedOutVaultRefusesToAuthorize() async throws {
        let vault = CredentialVault(key: try SoftwareProofKey(),
                                    refresher: GatedRefresher(result: .failure(.unknownRefreshToken)),
                                    clock: ManualClock(), tokenURL: MachineSpeedDrill.tokenURL)
        do {
            _ = try await vault.authorize(method: "GET", url: profileURL)
            XCTFail("no grant installed")
        } catch {
            XCTAssertEqual(error as? VaultError, .signedOut)
        }
    }

    func testProtectedClientContainsOnTheRefusedResponsePath() async throws {
        let world = try await DrillWorld.make(.hardened)
        await world.edge.revoke(sessionID: world.grant.sessionID, reason: "manual")
        // No push delivered: only the response can tell the device.
        let result = await world.client.call(MachineSpeedDrill.profile)
        guard case .refused(.revoked) = result else { return XCTFail("\(result)") }
        let state = await world.controller.state
        guard case .contained(reason: "manual", _) = state else { return XCTFail("\(state)") }
    }
}
