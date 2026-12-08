import Foundation
import XCTest
@testable import MachineSpeedContainment

final class ProvenancePolicyTests: XCTestCase {
    private let policy = ProvenancePolicy()
    private let read = ToolSpec(name: "r", effect: .read, outputProvenance: .untrusted(.web))
    private let write = ToolSpec(name: "w", effect: .write(.standard), outputProvenance: .app)
    private let pay = ToolSpec(name: "p", effect: .write(.high), outputProvenance: .app)

    func testEveryStateEffectAndTaintCombination() {
        let tainted: Set<UntrustedSource> = [.email]
        XCTAssertEqual(policy.decide(read, taint: tainted, state: .normal), .allow)
        XCTAssertEqual(policy.decide(write, taint: [], state: .normal), .allow)
        XCTAssertEqual(policy.decide(write, taint: tainted, state: .normal),
                       .requireApproval([.writeAfterUntrustedInput(tainted)]))
        XCTAssertEqual(policy.decide(pay, taint: [], state: .normal), .requireApproval([.highImpactWrite]))
        XCTAssertEqual(policy.decide(pay, taint: tainted, state: .normal),
                       .requireApproval([.highImpactWrite, .writeAfterUntrustedInput(tainted)]))

        let restricted = ContainmentState.restricted(reason: "x")
        XCTAssertEqual(policy.decide(read, taint: [], state: restricted), .allow)
        XCTAssertEqual(policy.decide(write, taint: [], state: restricted), .deny(.restricted))
        XCTAssertEqual(policy.decide(pay, taint: [], state: restricted), .deny(.restricted))

        XCTAssertEqual(policy.decide(read, taint: tainted, state: restricted), .allow)
        XCTAssertEqual(policy.decide(write, taint: tainted, state: restricted), .deny(.restricted))
        XCTAssertEqual(policy.decide(pay, taint: tainted, state: restricted), .deny(.restricted))

        for spec in [read, write, pay] {
            for taint in [Set<UntrustedSource>(), tainted] {
                XCTAssertEqual(policy.decide(spec, taint: taint, state: .contained(reason: "x", sinceMillis: 0)),
                               .deny(.contained))
                XCTAssertEqual(policy.decide(spec, taint: taint, state: .awaitingSignIn), .deny(.notSignedIn))
            }
        }
    }
}

final class ToolGateTests: XCTestCase {
    private func makeGate(_ world: DrillWorld, approver: any ApprovalProviding,
                          configuration: ToolGate.Configuration = .init()) async -> ToolGate {
        let gate = ToolGate(controller: world.controller, approver: approver, clock: world.clock,
                            configuration: configuration)
        await gate.register(ToolSpec(name: "read_email", effect: .read, outputProvenance: .untrusted(.email))) { _ in "mail" }
        await gate.register(ToolSpec(name: "read_settings", effect: .read, outputProvenance: .app)) { _ in "settings" }
        await gate.register(ToolSpec(name: "add_note", effect: .write(.standard), outputProvenance: .app)) { _ in "noted" }
        await gate.register(ToolSpec(name: "transfer", effect: .write(.high), outputProvenance: .app)) { _ in "sent" }
        await gate.register(ToolSpec(name: "broken", effect: .read, outputProvenance: .app)) { _ in
            throw CancellationError()
        }
        return gate
    }

    private func call(_ name: String) -> ToolCall { ToolCall(id: UUID().uuidString, name: name, arguments: [:]) }

    func testUntaintedStandardWriteRunsWithoutApproval() async throws {
        let world = try await DrillWorld.make(.hardened)
        let approver = ScriptedApprover(answer: false)
        let gate = await makeGate(world, approver: approver)
        let turn = await gate.beginTurn()
        let outcome = await gate.run(call("add_note"), in: turn)
        XCTAssertEqual(outcome, .executed(output: "noted", approved: false))
        let asked = await approver.requests.count
        XCTAssertEqual(asked, 0)
    }

    func testReadingUntrustedContentTaintsTheTurnAndLaterWritesAsk() async throws {
        let world = try await DrillWorld.make(.hardened)
        let approver = ScriptedApprover(answer: true)
        let gate = await makeGate(world, approver: approver)
        let turn = await gate.beginTurn()
        _ = await gate.run(call("read_email"), in: turn)
        let taint = await gate.taint(of: turn)
        XCTAssertEqual(taint, [.email])
        let outcome = await gate.run(call("add_note"), in: turn)
        XCTAssertEqual(outcome, .executed(output: "noted", approved: true))
        let requests = await approver.requests
        XCTAssertEqual(requests.count, 1)
        XCTAssertEqual(requests.first?.reasons, [.writeAfterUntrustedInput([.email])])
    }

    func testTaintIsScopedToItsTurn() async throws {
        let world = try await DrillWorld.make(.hardened)
        let gate = await makeGate(world, approver: ScriptedApprover(answer: false))
        let dirty = await gate.beginTurn()
        let clean = await gate.beginTurn()
        await gate.ingest(.untrusted(.web), into: dirty)
        let dirtyOutcome = await gate.run(call("add_note"), in: dirty)
        let cleanOutcome = await gate.run(call("add_note"), in: clean)
        XCTAssertEqual(dirtyOutcome, .denied(.approvalDenied))
        XCTAssertEqual(cleanOutcome, .executed(output: "noted", approved: false))
    }

    /// A read of untrusted content that throws still taints the turn: its
    /// error message may quote what it read.
    func testFailedUntrustedReadStillTaintsTheTurn() async throws {
        let world = try await DrillWorld.make(.hardened)
        let gate = await makeGate(world, approver: ScriptedApprover(answer: false))
        await gate.register(ToolSpec(name: "read_web", effect: .read, outputProvenance: .untrusted(.web))) { _ in
            throw CancellationError()
        }
        let turn = await gate.beginTurn()
        let read = await gate.run(call("read_web"), in: turn)
        guard case .failed = read else { return XCTFail("\(read)") }
        let taint = await gate.taint(of: turn)
        XCTAssertEqual(taint, [.web])
        let write = await gate.run(call("add_note"), in: turn)
        XCTAssertEqual(write, .denied(.approvalDenied), "the write after it must ask")
    }

    func testTrustedReadDoesNotTaint() async throws {
        let world = try await DrillWorld.make(.hardened)
        let gate = await makeGate(world, approver: ScriptedApprover(answer: false))
        let turn = await gate.beginTurn()
        _ = await gate.run(call("read_settings"), in: turn)
        await gate.ingest(.user, into: turn)
        let taint = await gate.taint(of: turn)
        XCTAssertEqual(taint, [])
    }

    func testDeclinedApprovalDoesNotExecute() async throws {
        let world = try await DrillWorld.make(.hardened)
        let gate = await makeGate(world, approver: ScriptedApprover(answer: false))
        let turn = await gate.beginTurn()
        let outcome = await gate.run(call("transfer"), in: turn)
        XCTAssertEqual(outcome, .denied(.approvalDenied))
    }

    /// Reentrancy across the approval await: the device is contained while
    /// the sheet is open. The user's "yes" must not carry over.
    func testContainmentDuringApprovalVoidsTheApproval() async throws {
        let world = try await DrillWorld.make(.hardened)
        let edge = world.edge
        let controller = world.controller
        let sessionID = world.grant.sessionID
        let approver = ScriptedApprover(answer: true) {
            if let order = await edge.revoke(sessionID: sessionID, reason: "velocity_trip") {
                _ = await controller.apply(order)
            }
        }
        let gate = await makeGate(world, approver: approver)
        let turn = await gate.beginTurn()
        let outcome = await gate.run(call("transfer"), in: turn)
        XCTAssertEqual(outcome, .denied(.contextChangedDuringApproval))
    }

    /// A→B→A: the device is contained, released and signed in again while
    /// the sheet is open. The state is "normal" again, but the approval
    /// was given in a different world and must not carry over.
    func testContainAndRecoverDuringApprovalStillVoidsTheApproval() async throws {
        let world = try await DrillWorld.make(.hardened)
        let edge = world.edge
        let controller = world.controller
        let vault = world.vault
        let sessionID = world.grant.sessionID
        let approver = ScriptedApprover(answer: true) {
            if let contain = await edge.revoke(sessionID: sessionID, reason: "manual") { _ = await controller.apply(contain) }
            if let release = await edge.release(sessionID: sessionID) { _ = await controller.apply(release) }
            if let proof = try? await vault.signInProof(),
               let grant = try? await edge.issueSession(principal: "user-42", scopes: [], proof: proof) {
                _ = await controller.signIn(grant)
            }
        }
        let gate = await makeGate(world, approver: approver)
        let turn = await gate.beginTurn()
        let outcome = await gate.run(call("transfer"), in: turn)
        let state = await world.controller.state
        XCTAssertEqual(state, .normal, "precondition: the state really did come back")
        XCTAssertEqual(outcome, .denied(.contextChangedDuringApproval))
    }

    func testNewUntrustedInputDuringApprovalVoidsTheApproval() async throws {
        let world = try await DrillWorld.make(.hardened)
        let holder = GateHolder()
        let approver = ScriptedApprover(answer: true) {
            if let gate = await holder.gate, let turn = await holder.turn {
                await gate.ingest(.untrusted(.document), into: turn)
            }
        }
        let gate = await makeGate(world, approver: approver)
        let turn = await gate.beginTurn()
        await holder.set(gate, turn)
        let outcome = await gate.run(call("transfer"), in: turn)
        XCTAssertEqual(outcome, .denied(.contextChangedDuringApproval))
    }

    /// More content from a source that already tainted the turn does not
    /// change the policy's decision, but the approval is still voided.
    func testMoreContentFromAnAlreadyTaintingSourceVoidsTheApproval() async throws {
        let world = try await DrillWorld.make(.hardened)
        let holder = GateHolder()
        let approver = ScriptedApprover(answer: true) {
            if let gate = await holder.gate, let turn = await holder.turn {
                await gate.ingest(.untrusted(.email), into: turn)
            }
        }
        let gate = await makeGate(world, approver: approver)
        let turn = await gate.beginTurn()
        await gate.ingest(.untrusted(.email), into: turn)
        await holder.set(gate, turn)
        let outcome = await gate.run(call("add_note"), in: turn)
        XCTAssertEqual(outcome, .denied(.contextChangedDuringApproval))
    }

    func testContainedDeviceRunsNoToolAtAll() async throws {
        let world = try await DrillWorld.make(.hardened)
        let orderValue = await world.edge.revoke(sessionID: world.grant.sessionID, reason: "manual")
        let order = try XCTUnwrap(orderValue)
        _ = await world.controller.apply(order)
        let gate = await makeGate(world, approver: ScriptedApprover(answer: true))
        let turn = await gate.beginTurn()
        for name in ["read_settings", "add_note", "transfer"] {
            let outcome = await gate.run(call(name), in: turn)
            XCTAssertEqual(outcome, .denied(.contained), name)
        }
    }

    func testWriteVelocityRestrictsTheDevice() async throws {
        let world = try await DrillWorld.make(.hardened)
        let gate = await makeGate(world, approver: ScriptedApprover(answer: true),
                                  configuration: .init(writeVelocity: .init(capacity: 2, refillPerSecond: 0)))
        let turn = await gate.beginTurn()
        let first = await gate.run(call("add_note"), in: turn)
        let second = await gate.run(call("add_note"), in: turn)
        let third = await gate.run(call("add_note"), in: turn)
        XCTAssertTrue(first.didExecute)
        XCTAssertTrue(second.didExecute)
        XCTAssertEqual(third, .denied(.writeVelocity))
        let state = await world.controller.state
        XCTAssertEqual(state, .restricted(reason: "agent_write_velocity"))
        let read = await gate.run(call("read_settings"), in: turn)
        XCTAssertTrue(read.didExecute, "reads continue while restricted")
        let write = await gate.run(call("add_note"), in: turn)
        XCTAssertEqual(write, .denied(.restricted))
    }

    func testUnknownToolTurnAndFailingHandler() async throws {
        let world = try await DrillWorld.make(.hardened)
        let gate = await makeGate(world, approver: ScriptedApprover(answer: true))
        let turn = await gate.beginTurn()
        let unknownTool = await gate.run(call("rm_rf"), in: turn)
        XCTAssertEqual(unknownTool, .denied(.unknownTool))
        let unknownTurn = await gate.run(call("add_note"), in: 9_999)
        XCTAssertEqual(unknownTurn, .denied(.unknownTurn))
        let failing = await gate.run(call("broken"), in: turn)
        XCTAssertEqual(failing, .failed(String(describing: CancellationError())))
        await gate.endTurn(turn)
        let ended = await gate.run(call("add_note"), in: turn)
        XCTAssertEqual(ended, .denied(.unknownTurn))
    }

    func testOpenTurnsAreBoundedAndTheOldestIsClosed() async throws {
        let world = try await DrillWorld.make(.hardened)
        let gate = await makeGate(world, approver: ScriptedApprover(answer: true), configuration: .init(maxOpenTurns: 2))
        let first = await gate.beginTurn()
        let second = await gate.beginTurn()
        let third = await gate.beginTurn()
        let firstTaint = await gate.taint(of: first)
        let secondTaint = await gate.taint(of: second)
        let thirdTaint = await gate.taint(of: third)
        XCTAssertNil(firstTaint)
        XCTAssertNotNil(secondTaint)
        XCTAssertNotNil(thirdTaint)
    }
}

actor GateHolder {
    private(set) var gate: ToolGate?
    private(set) var turn: UInt64?
    func set(_ gate: ToolGate, _ turn: UInt64) {
        self.gate = gate
        self.turn = turn
    }
}
