import CryptoKit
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
        let refused = await world.controller.signIn(makeGrant(sessionID: "s-new", expiresAt: .max))
        XCTAssertFalse(refused)
        let stillWiped = await world.vault.phase
        XCTAssertEqual(stillWiped, .revoked(reason: "manual"), "a refused sign-in must not install credentials")
        let releaseValue = await world.edge.release(sessionID: world.grant.sessionID)
        let release = try XCTUnwrap(releaseValue)
        _ = await world.controller.apply(release)
        let accepted = await world.controller.signIn(makeGrant(sessionID: "s-new", expiresAt: .max))
        XCTAssertTrue(accepted)
        let state = await world.controller.state
        XCTAssertEqual(state, .normal)
        let phase = await world.vault.phase
        XCTAssertEqual(phase, .active(sessionID: "s-new", expiresAtMillis: .max))
    }

    /// After a relaunch nothing is bound, so `apply` cannot take the order
    /// the edge returns on a refused sign-in; `applyRefusedSignIn` adopts it,
    /// quarantines the device, and the release push for that session lands.
    func testRelaunchedDeviceAdoptsTheOrderFromARefusedSignIn() async throws {
        let world = try await DrillWorld.make(.hardened)
        _ = await world.edge.revoke(sessionID: world.grant.sessionID, reason: "velocity_trip")
        // The relaunched app: a fresh vault and controller, nothing bound.
        let vault = CredentialVault(key: try SoftwareProofKey(), refresher: InProcessTokenRefresher(edge: world.edge),
                                    clock: world.clock, tokenURL: MachineSpeedDrill.tokenURL)
        let verifier = try XCTUnwrap(OrderVerifier(pinnedPublicKey: world.edge.orderVerificationKey))
        let controller = ContainmentController(vault: vault, verifier: verifier, clock: world.clock)
        let held: SignedContainmentOrder
        do {
            _ = try await world.edge.issueSession(principal: "user-42", scopes: ["profile:read"],
                                                  proof: try await vault.signInProof())
            return XCTFail("sign-in must be refused while the principal is contained")
        } catch let EdgeError.revoked(order) {
            held = order
        }
        let plain = await controller.apply(held)
        XCTAssertEqual(plain, .rejected(.wrongSession), "apply needs a bound session")
        let adopted = await controller.applyRefusedSignIn(held)
        guard case .applied(.contained(reason: "velocity_trip", _)) = adopted else { return XCTFail("\(adopted)") }
        let state = await controller.state
        XCTAssertFalse(state.allowsAgentReads, "agent tools are quarantined again")
        let releaseValue = await world.edge.release(sessionID: world.grant.sessionID)
        let release = try XCTUnwrap(releaseValue)
        let released = await controller.apply(release)
        XCTAssertEqual(released, .applied(.awaitingSignIn))
        let grant = try await world.edge.issueSession(principal: "user-42", scopes: ["profile:read"],
                                                      proof: try await vault.signInProof())
        let outcome = await controller.signInWithOutcome(grant)
        XCTAssertEqual(outcome, .signedIn)
    }

    /// Two revoked sessions: the edge names the newest, which here is the
    /// other device's. The relaunched phone adopts it, rejects the release
    /// for its own old session, and leaves containment only because the
    /// pushes fan out to every device of the principal.
    func testAdoptedOtherDeviceSessionIsReleasedThroughPrincipalFanOut() async throws {
        let world = try await DrillWorld.make(.hardened)  // the phone's original session: world.grant
        let otherKey = try SoftwareProofKey()
        let otherProof = try DPoPProofBuilder.make(key: otherKey, method: "POST", url: MachineSpeedDrill.tokenURL,
                                                   accessToken: nil, clock: world.clock)
        let other = try await world.edge.issueSession(principal: "user-42", scopes: ["profile:read"], proof: otherProof)
        _ = await world.edge.revoke(sessionID: world.grant.sessionID, reason: "velocity_trip")
        _ = await world.edge.revoke(sessionID: other.sessionID, reason: "velocity_trip")
        _ = await world.edge.drainPushDeliveries()
        // The relaunched phone: a fresh vault and controller, nothing bound.
        let vault = CredentialVault(key: try SoftwareProofKey(), refresher: InProcessTokenRefresher(edge: world.edge),
                                    clock: world.clock, tokenURL: MachineSpeedDrill.tokenURL)
        let verifier = try XCTUnwrap(OrderVerifier(pinnedPublicKey: world.edge.orderVerificationKey))
        let controller = ContainmentController(vault: vault, verifier: verifier, clock: world.clock)
        let held: SignedContainmentOrder
        do {
            _ = try await world.edge.issueSession(principal: "user-42", scopes: ["profile:read"],
                                                  proof: try await vault.signInProof())
            return XCTFail("sign-in must be refused while the principal is contained")
        } catch let EdgeError.revoked(order) {
            held = order
        }
        XCTAssertEqual(held.order.sessionID, other.sessionID, "the edge names the newest held session")
        let adopted = await controller.applyRefusedSignIn(held)
        guard case .applied(.contained) = adopted else { return XCTFail("\(adopted)") }

        _ = await world.edge.release(sessionID: world.grant.sessionID)  // review of the phone's own session
        let deliveries = await world.edge.drainPushDeliveries()
        XCTAssertEqual(Set(deliveries.map(\.principal)), ["user-42"])
        XCTAssertEqual(Set(deliveries.map(\.order.order.sessionID)), [world.grant.sessionID, other.sessionID])
        let own = try XCTUnwrap(deliveries.first { $0.order.order.sessionID == world.grant.sessionID })
        let ownOutcome = await controller.apply(own.order)
        XCTAssertEqual(ownOutcome, .rejected(.wrongSession), "its own old session's release alone does not help")
        for delivery in deliveries where delivery.principal == "user-42" { _ = await controller.apply(delivery.order) }
        let state = await controller.state
        XCTAssertEqual(state, .awaitingSignIn)
        let grant = try await world.edge.issueSession(principal: "user-42", scopes: ["profile:read"],
                                                      proof: try await vault.signInProof())
        let outcome = await controller.signInWithOutcome(grant)
        XCTAssertEqual(outcome, .signedIn)
    }

    func testRefusedSignInOrderMustVerify() async throws {
        let world = try await DrillWorld.make(.hardened)
        let orderValue = await world.edge.revoke(sessionID: world.grant.sessionID, reason: "manual")
        let order = try XCTUnwrap(orderValue)
        let otherEdge = EdgeGuard(clock: world.clock)
        let verifier = try XCTUnwrap(OrderVerifier(pinnedPublicKey: otherEdge.orderVerificationKey))
        let controller = ContainmentController(vault: world.vault, verifier: verifier, clock: world.clock)
        let outcome = await controller.applyRefusedSignIn(order)
        XCTAssertEqual(outcome, .rejected(.badSignature))
        let state = await controller.state
        XCTAssertEqual(state, .normal)
    }

    /// A refused sign-in means the account is under review: adopting the
    /// order also wipes a session this device still had bound.
    func testAdoptingARefusedSignInOrderAlsoWipesTheBoundSession() async throws {
        let world = try await DrillWorld.make(.hardened)
        let second = try await world.edge.issueSession(principal: "user-42", scopes: ["profile:read"],
                                                       proof: try await world.vault.signInProof())
        let orderValue = await world.edge.revoke(sessionID: second.sessionID, reason: "stolen_token_use")
        let order = try XCTUnwrap(orderValue)
        let outcome = await world.controller.applyRefusedSignIn(order)
        guard case .applied(.contained) = outcome else { return XCTFail("\(outcome)") }
        let phase = await world.vault.phase
        XCTAssertEqual(phase, .revoked(reason: "stolen_token_use"))
    }

    func testSignInLiftsALocalRestriction() async throws {
        let world = try await DrillWorld.make(.hardened)
        await world.controller.restrict(reason: "agent_write_velocity")
        let accepted = await world.controller.signIn(makeGrant(sessionID: "s-new", expiresAt: .max))
        XCTAssertTrue(accepted)
        let state = await world.controller.state
        XCTAssertEqual(state, .normal)
    }

    /// The contain push was dropped; only the release arrives. The device
    /// must still end up wiped and asking for sign-in, not "normal" with
    /// dead tokens.
    func testReleaseArrivingBeforeContainWipesAndAsksForSignIn() async throws {
        let world = try await DrillWorld.make(.hardened)
        let containValue = await world.edge.revoke(sessionID: world.grant.sessionID, reason: "manual")
        let contain = try XCTUnwrap(containValue)
        let releaseValue = await world.edge.release(sessionID: world.grant.sessionID)
        let release = try XCTUnwrap(releaseValue)
        let outcome = await world.controller.apply(release)
        XCTAssertEqual(outcome, .applied(.awaitingSignIn))
        let phase = await world.vault.phase
        XCTAssertEqual(phase, .revoked(reason: "human_review_cleared"))
        let late = await world.controller.apply(contain)
        XCTAssertEqual(late, .rejected(.staleSequence))
    }

    /// The same convergence through the pull path: the edge serves the
    /// newest order, so a device that missed both pushes still converges.
    func testPullPathAfterReleaseConvergesToAwaitingSignIn() async throws {
        let world = try await DrillWorld.make(.hardened)
        await world.edge.revoke(sessionID: world.grant.sessionID, reason: "manual")
        let releaseValue = await world.edge.release(sessionID: world.grant.sessionID)
        let release = try XCTUnwrap(releaseValue)
        let result = await world.client.call(MachineSpeedDrill.profile)
        XCTAssertEqual(result, .refused(.revoked(release)))
        let state = await world.controller.state
        XCTAssertEqual(state, .awaitingSignIn)
    }

    /// A contain order for the new session lands while `signIn` awaits the
    /// install: containment wins and `signIn` reports false.
    func testContainOrderDuringSignInWins() async throws {
        let clock = ManualClock()
        let edge = EdgeGuard(clock: clock)
        let proof = try DPoPProofBuilder.make(key: try SoftwareProofKey(), method: "POST",
                                              url: MachineSpeedDrill.tokenURL, accessToken: nil, clock: clock)
        let grant = try await edge.issueSession(principal: "p", scopes: [], proof: proof)
        let orderValue = await edge.revoke(sessionID: grant.sessionID, reason: "manual")
        let order = try XCTUnwrap(orderValue)
        let spy = SpyStore()
        let verifier = try XCTUnwrap(OrderVerifier(pinnedPublicKey: edge.orderVerificationKey))
        let controller = ContainmentController(vault: spy, verifier: verifier, clock: clock)
        await spy.onNextInstall { _ = await controller.apply(order) }
        let outcome = await controller.signInWithOutcome(grant)
        XCTAssertEqual(outcome, .containedDuringSignIn)
        let refusedNow = await controller.signInWithOutcome(grant)
        XCTAssertEqual(refusedNow, .refusedWhileContained)
        let state = await controller.state
        guard case .contained = state else { return XCTFail("\(state)") }
    }

    /// Same race against a real vault, with the wipe scheduled *before* the
    /// install: the device must still end up with no credentials.
    func testContainDuringSignInLeavesTheRealVaultWipedEvenIfTheWipeRunsFirst() async throws {
        let clock = ManualClock()
        let edge = EdgeGuard(clock: clock)
        let vault = CredentialVault(key: try SoftwareProofKey(), refresher: InProcessTokenRefresher(edge: edge),
                                    clock: clock, tokenURL: MachineSpeedDrill.tokenURL)
        let grant = try await edge.issueSession(principal: "p", scopes: [], proof: try await vault.signInProof())
        let orderValue = await edge.revoke(sessionID: grant.sessionID, reason: "manual")
        let order = try XCTUnwrap(orderValue)
        let store = ReorderingStore(vault: vault)
        let verifier = try XCTUnwrap(OrderVerifier(pinnedPublicKey: edge.orderVerificationKey))
        let controller = ContainmentController(vault: store, verifier: verifier, clock: clock)
        await store.onNextInstall { _ = await controller.apply(order) }
        let signedIn = await controller.signIn(grant)
        XCTAssertFalse(signedIn)
        let phase = await vault.phase
        XCTAssertEqual(phase, .revoked(reason: "manual"))
    }

    /// The server ended the session (here: a newer sign-in beyond the
    /// per-principal cap). The next call says "sign in" and drops the grant.
    func testSessionEndedByTheServerAsksForSignInAndDropsTheGrant() async throws {
        let world = try await DrillWorld.make(.hardened)
        for _ in 0..<5 {
            let proof = try DPoPProofBuilder.make(key: try SoftwareProofKey(), method: "POST",
                                                  url: MachineSpeedDrill.tokenURL, accessToken: nil, clock: world.clock)
            _ = try await world.edge.issueSession(principal: "user-42", scopes: [], proof: proof)
        }
        let result = await world.client.call(MachineSpeedDrill.profile)
        XCTAssertEqual(result, .needsSignIn)
        let phase = await world.vault.phase
        XCTAssertEqual(phase, .signedOut)
        let state = await world.controller.state
        XCTAssertEqual(state, .normal)
    }

    /// Release path under non-FIFO scheduling: the release's wipe (for the
    /// old session) runs *after* a sign-in that happened during it. The
    /// wipe is session-scoped, so the new grant survives.
    func testLateReleaseWipeDoesNotDestroyALaterSignIn() async throws {
        let clock = ManualClock()
        let edge = EdgeGuard(clock: clock)
        let vault = CredentialVault(key: try SoftwareProofKey(), refresher: InProcessTokenRefresher(edge: edge),
                                    clock: clock, tokenURL: MachineSpeedDrill.tokenURL)
        let first = try await edge.issueSession(principal: "p", scopes: [], proof: try await vault.signInProof())
        let second = try await edge.issueSession(principal: "p", scopes: [], proof: try await vault.signInProof())
        await edge.revoke(sessionID: first.sessionID, reason: "manual")
        let releaseValue = await edge.release(sessionID: first.sessionID)
        let release = try XCTUnwrap(releaseValue)
        let store = ReorderingStore(vault: vault)
        let verifier = try XCTUnwrap(OrderVerifier(pinnedPublicKey: edge.orderVerificationKey))
        let controller = ContainmentController(vault: store, verifier: verifier, clock: clock)
        let firstIn = await controller.signIn(first)
        XCTAssertTrue(firstIn)
        // The contain push was lost; only the release arrives. While its
        // wipe is pending, the user signs in again with the new session.
        let secondIn = OutcomeBox()
        await store.onNextRevoke { await secondIn.set(await controller.signIn(second)) }
        let outcome = await controller.apply(release)
        let secondResult = await secondIn.value
        XCTAssertEqual(secondResult, true, "outcome \(outcome)")
        let state = await controller.state
        XCTAssertEqual(state, .normal)
        let phase = await vault.phase
        XCTAssertEqual(phase, .active(sessionID: second.sessionID, expiresAtMillis: second.accessExpiresAtMillis))
    }

    /// Through the protocol, the vault's *scoped* wipe is what runs (not
    /// the extension's unscoped default): a wipe for another session is
    /// ignored.
    func testScopedWipeThroughTheProtocolIgnoresOtherSessions() async throws {
        let vault = CredentialVault(key: try SoftwareProofKey(),
                                    refresher: GatedRefresher(result: .failure(.unknownRefreshToken)),
                                    clock: ManualClock(), tokenURL: MachineSpeedDrill.tokenURL)
        await vault.install(makeGrant(sessionID: "s-current", expiresAt: .max))
        let store: any CredentialStore = vault
        await store.revoke(sessionID: "s-old", reason: "late")
        let kept = await vault.phase
        XCTAssertEqual(kept, .active(sessionID: "s-current", expiresAtMillis: .max))
        await store.revoke(sessionID: "s-current", reason: "now")
        let wiped = await vault.phase
        XCTAssertEqual(wiped, .revoked(reason: "now"))
    }

    func testOverlappingSignInsAreRefused() async throws {
        let clock = ManualClock()
        let key = P256.Signing.PrivateKey().publicKey.rawRepresentation
        let verifier = try XCTUnwrap(OrderVerifier(pinnedPublicKey: key))
        let spy = SpyStore()
        let controller = ContainmentController(vault: spy, verifier: verifier, clock: clock)
        let overlapping = OutcomeBox()
        await spy.onNextInstall {
            await overlapping.set(await controller.signIn(makeGrant(sessionID: "s-3", expiresAt: .max)))
        }
        let first = await controller.signIn(makeGrant(sessionID: "s-2", expiresAt: .max))
        XCTAssertTrue(first)
        let second = await overlapping.value
        XCTAssertEqual(second, false)
        // The outcome API tells the app why.
        let overlappingOutcome = OutcomeEnumBox()
        await spy.onNextInstall {
            await overlappingOutcome.set(await controller.signInWithOutcome(makeGrant(sessionID: "s-4", expiresAt: .max)))
        }
        _ = await controller.signInWithOutcome(makeGrant(sessionID: "s-5", expiresAt: .max))
        let why = await overlappingOutcome.value
        XCTAssertEqual(why, .refusedSignInInProgress)
        let bound = await controller.boundSessionID
        XCTAssertEqual(bound, "s-5", "only the sign-ins that were not overlapped took effect")
        let installs = await spy.installs.map(\.sessionID)
        XCTAssertEqual(installs, ["s-2", "s-5"], "the overlapping s-3 and s-4 were never installed")
    }

    /// A request in flight while a refresh replaced its token gets
    /// `.unknownToken`. That is not a forgotten session: the client keeps
    /// the new grant and retries once with it.
    func testRequestInFlightAcrossARefreshRetriesInsteadOfSigningOut() async throws {
        let world = try await DrillWorld.make(.hardened)
        let transport = HookTransport(edge: world.edge)
        let vault = world.vault
        let clock = world.clock
        await transport.onFirstSend {
            clock.advance(byMillis: 290_000)  // into the refresh leeway
            _ = try? await vault.authorize(method: "GET", url: profileURL)  // rotates; old access token dropped
        }
        let client = ProtectedClient(vault: world.vault, controller: world.controller, transport: transport)
        let result = await client.call(MachineSpeedDrill.profile)
        XCTAssertEqual(result, .ok)
        let sent = await transport.sent
        XCTAssertEqual(sent, 2, "the first send was refused, the retry went through")
        let phase = await world.vault.phase
        guard case .active = phase else { return XCTFail("the new grant must survive: \(phase)") }
    }

    /// A release lands while the contain path awaits the wipe: the newer
    /// order wins and the contain call reports the final state.
    func testReleaseDuringTheContainWipeWins() async throws {
        let clock = ManualClock()
        let edge = EdgeGuard(clock: clock)
        let proof = try DPoPProofBuilder.make(key: try SoftwareProofKey(), method: "POST",
                                              url: MachineSpeedDrill.tokenURL, accessToken: nil, clock: clock)
        let grant = try await edge.issueSession(principal: "p", scopes: [], proof: proof)
        let containValue = await edge.revoke(sessionID: grant.sessionID, reason: "manual")
        let contain = try XCTUnwrap(containValue)
        let releaseValue = await edge.release(sessionID: grant.sessionID)
        let release = try XCTUnwrap(releaseValue)
        let spy = SpyStore()
        let verifier = try XCTUnwrap(OrderVerifier(pinnedPublicKey: edge.orderVerificationKey))
        let controller = ContainmentController(vault: spy, verifier: verifier, clock: clock)
        let signedIn = await controller.signIn(grant)
        XCTAssertTrue(signedIn)
        await spy.onNextRevoke { _ = await controller.apply(release) }
        let outcome = await controller.apply(contain)
        XCTAssertEqual(outcome, .applied(.awaitingSignIn))
    }

    /// A device offline for more than a day, whose contain push was lost,
    /// still contains on its next call: the edge re-signs the old order.
    func testDeviceBackAfterTwentyFiveHoursStillContains() async throws {
        let world = try await DrillWorld.make(.hardened)
        await world.edge.revoke(sessionID: world.grant.sessionID, reason: "manual")
        world.clock.advance(byMillis: 90_000_000)
        let result = await world.client.call(MachineSpeedDrill.profile)
        XCTAssertEqual(result, .blockedLocally("revoked: manual"))
        let state = await world.controller.state
        guard case .contained = state else { return XCTFail("\(state)") }
    }

    func testAnyPinnedKeyVerifiesSoTheServerCanRotate() async throws {
        let world = try await DrillWorld.make(.hardened)
        let nextKey = P256.Signing.PrivateKey().publicKey.rawRepresentation
        let verifier = try XCTUnwrap(OrderVerifier(pinnedPublicKeys: [nextKey, world.edge.orderVerificationKey]))
        let orderValue = await world.edge.revoke(sessionID: world.grant.sessionID, reason: "manual")
        let order = try XCTUnwrap(orderValue)
        XCTAssertNil(verifier.check(order, expectedSessionID: world.grant.sessionID, lastAppliedSequence: 0,
                                    nowMillis: world.clock.nowMillis()))
        XCTAssertNil(OrderVerifier(pinnedPublicKeys: []))
        XCTAssertNil(OrderVerifier(pinnedPublicKeys: [Data([1, 2, 3])]))
    }

    func testObserversFinishWhenTheControllerGoesAway() async throws {
        let stream = try await Self.streamFromAShortLivedController()
        // Race the stream's end against a 3 s timer, so a stream that never
        // finishes fails the test instead of hanging the run.
        let finished = await withTaskGroup(of: Bool.self) { group in
            group.addTask {
                var iterator = stream.makeAsyncIterator()
                guard await iterator.next() == .normal else { return false }
                return await iterator.next() == nil && !Task.isCancelled
            }
            group.addTask {
                try? await Task.sleep(nanoseconds: 3_000_000_000)
                return false
            }
            let first = await group.next() ?? false
            group.cancelAll()
            return first
        }
        XCTAssertTrue(finished, "the stream must finish once the controller is deallocated")
    }

    private static func streamFromAShortLivedController() async throws -> AsyncStream<ContainmentState> {
        let key = P256.Signing.PrivateKey().publicKey.rawRepresentation
        let verifier = try XCTUnwrap(OrderVerifier(pinnedPublicKey: key))
        let controller = ContainmentController(vault: SpyStore(), verifier: verifier, clock: ManualClock())
        return await controller.states()
    }

    /// The ordering guarantee: state flips before the wipe is awaited.
    func testStateFlipsBeforeCredentialsAreWiped() async throws {
        let edge = EdgeGuard(clock: ManualClock())
        let key = try SoftwareProofKey()
        let proof = try DPoPProofBuilder.make(key: key, method: "POST", url: MachineSpeedDrill.tokenURL,
                                              accessToken: nil, clock: ManualClock())
        let grant = try await edge.issueSession(principal: "p", scopes: [], proof: proof)
        let spy = SpyStore()
        let verifier = try XCTUnwrap(OrderVerifier(pinnedPublicKey: edge.orderVerificationKey))
        let controller = ContainmentController(vault: spy, verifier: verifier, clock: ManualClock())
        await spy.observe(controller)
        let signedIn = await controller.signIn(grant)
        XCTAssertTrue(signedIn)
        let orderValue = await edge.revoke(sessionID: grant.sessionID, reason: "manual")
        let order = try XCTUnwrap(orderValue)
        _ = await controller.apply(order)
        let seen = await spy.statesSeenDuringWipe
        XCTAssertEqual(seen.count, 1)
        guard seen.count == 1, case .contained = seen[0] else {
            return XCTFail("during the wipe the state must already be contained: \(seen)")
        }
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
        let registered = await waitFor { await world.controller.observerCount == 1 }
        XCTAssertTrue(registered)
        task.cancel()
        let removed = await waitFor { await world.controller.observerCount == 0 }
        XCTAssertTrue(removed)
    }

    /// Polls with real sleeps (up to ~5 s) instead of a fixed number of
    /// yields, so the test does not depend on scheduler timing.
    private func waitFor(_ condition: @Sendable () async -> Bool) async -> Bool {
        for _ in 0..<500 {
            if await condition() { return true }
            try? await Task.sleep(nanoseconds: 10_000_000)
        }
        return await condition()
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
        // Hold the refresh open until all ten callers are suspended on it,
        // so a broken single-flight would have started ten refreshes.
        await refresher.waitForCalls(1)
        var waiting = 0
        for _ in 0..<500 where waiting < 10 {
            waiting = await vault.refreshWaiters
            if waiting < 10 { try? await Task.sleep(nanoseconds: 10_000_000) }
        }
        XCTAssertEqual(waiting, 10, "all ten callers must be suspended on the one refresh")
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

    /// A sign-in that lands while a refresh is in flight supersedes it:
    /// the waiting caller gets the new grant, not `.signedOut`.
    func testSignInDuringARefreshGivesWaitersTheNewGrant() async throws {
        let clock = ManualClock(startMillis: 1_000_000)
        let refresher = GatedRefresher(result: .success(makeGrant(expiresAt: 10_000_000, access: "A2", refresh: "R2")))
        let vault = CredentialVault(key: try SoftwareProofKey(), refresher: refresher, clock: clock,
                                    tokenURL: MachineSpeedDrill.tokenURL)
        await vault.install(makeGrant(expiresAt: 1_010_000))
        let task = Task { try await vault.authorize(method: "GET", url: profileURL) }
        await refresher.waitForCalls(1)
        await vault.install(makeGrant(sessionID: "s-new", expiresAt: 10_000_000, access: "A-new", refresh: "R-new"))
        await refresher.release()
        let auth = try await task.value
        XCTAssertEqual(auth.accessToken, "A-new")
    }

    /// The server forgot the session (expired or pruned): the vault drops
    /// the grant and the client says "sign in", not "contained".
    func testForgottenSessionAsksForSignInWithoutContaining() async throws {
        let world = try await DrillWorld.make(.hardened)
        let clock = world.clock
        let refresher = GatedRefresher(result: .failure(.unknownRefreshToken))
        await refresher.release()
        let vault = CredentialVault(key: try SoftwareProofKey(), refresher: refresher, clock: clock,
                                    tokenURL: MachineSpeedDrill.tokenURL)
        await vault.install(makeGrant(sessionID: world.grant.sessionID, expiresAt: clock.nowMillis()))
        let client = ProtectedClient(vault: vault, controller: world.controller, transport: CountingTransport())
        let result = await client.call(MachineSpeedDrill.profile)
        XCTAssertEqual(result, .needsSignIn)
        let phase = await vault.phase
        XCTAssertEqual(phase, .signedOut)
        let state = await world.controller.state
        XCTAssertEqual(state, .normal)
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

    /// `ProtectedClient` re-checks containment after the vault's refresh
    /// suspension. The store here does not wipe the vault, so the re-check
    /// is the only thing that can stop the request.
    func testProtectedClientRechecksContainmentAfterRefresh() async throws {
        let clock = ManualClock(startMillis: 1_000_000)
        let edge = EdgeGuard(clock: clock)
        let signInKey = try SoftwareProofKey()
        let proof = try DPoPProofBuilder.make(key: signInKey, method: "POST", url: MachineSpeedDrill.tokenURL,
                                              accessToken: nil, clock: clock)
        let edgeGrant = try await edge.issueSession(principal: "p", scopes: [], proof: proof)
        let refresher = GatedRefresher(result: .success(makeGrant(sessionID: edgeGrant.sessionID, expiresAt: 10_000_000)))
        let vault = CredentialVault(key: try SoftwareProofKey(), refresher: refresher, clock: clock,
                                    tokenURL: MachineSpeedDrill.tokenURL)
        await vault.install(makeGrant(sessionID: edgeGrant.sessionID, expiresAt: 1_010_000))  // needs refresh
        let verifier = try XCTUnwrap(OrderVerifier(pinnedPublicKey: edge.orderVerificationKey))
        let controller = ContainmentController(vault: SpyStore(), verifier: verifier, clock: clock)
        let signedIn = await controller.signIn(edgeGrant)
        XCTAssertTrue(signedIn)
        let transport = CountingTransport()
        let client = ProtectedClient(vault: vault, controller: controller, transport: transport)

        let call = Task { await client.call(MachineSpeedDrill.profile) }
        await refresher.waitForCalls(1)
        let orderValue = await edge.revoke(sessionID: edgeGrant.sessionID, reason: "manual")
        let order = try XCTUnwrap(orderValue)
        _ = await controller.apply(order)
        await refresher.release()
        let result = await call.value
        XCTAssertEqual(result, .blockedLocally("contained"))
        let sent = await transport.sent
        XCTAssertEqual(sent, 0)
    }

    /// A refresh refused with an order: the vault surfaces it without
    /// wiping, the client hands it to the controller, which flips state and
    /// then wipes.
    func testRefusedRefreshContainsThroughTheController() async throws {
        let world = try await DrillWorld.make(.hardened)
        await world.edge.revoke(sessionID: world.grant.sessionID, reason: "manual")
        world.clock.advance(byMillis: 290_000)  // into the refresh leeway
        let result = await world.client.call(MachineSpeedDrill.profile)
        XCTAssertEqual(result, .blockedLocally("revoked: manual"))
        let state = await world.controller.state
        guard case .contained(reason: "manual", _) = state else { return XCTFail("\(state)") }
        let phase = await world.vault.phase
        XCTAssertEqual(phase, .revoked(reason: "manual"))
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
