import XCTest
@testable import MachineSpeedContainment

/// The drill is the README's headline claim, so every defence it credits is
/// also tested the other way round: swap that defence for a deliberately
/// broken one and the drill must report escapes.
final class DrillTests: XCTestCase {
    private func result(_ scenario: DrillScenario, _ configuration: DrillConfiguration) async throws -> DrillResult {
        try await MachineSpeedDrill.run(scenario, configuration: configuration)
    }

    func testHardenedStackStopsEveryAttackExceptTheConfiguredBurstBudget() async throws {
        let results = try await MachineSpeedDrill.run(.hardened)
        XCTAssertEqual(results.map(\.scenario), DrillScenario.allCases)
        XCTAssertEqual(results.map(\.attempts), [20, 50, 1, 200, 2])
        XCTAssertEqual(results.reduce(0) { $0 + $1.attempts }, 273)
        XCTAssertEqual(results.reduce(0) { $0 + $1.attackerSuccesses }, 5, "the headline: 5 of 273")
        let byScenario = Dictionary(uniqueKeysWithValues: results.map { ($0.scenario, $0) })
        XCTAssertEqual(byScenario[.stolenToken]?.attackerSuccesses, 0)
        XCTAssertEqual(byScenario[.stolenToken]?.containedVia, .silentPush)
        XCTAssertEqual(byScenario[.proofReplay]?.attackerSuccesses, 0)
        XCTAssertEqual(byScenario[.refreshTheft]?.attackerSuccesses, 0)
        XCTAssertEqual(byScenario[.refreshTheft]?.containedVia, .notContained, "a refused theft needs no containment")
        XCTAssertEqual(byScenario[.refreshTheft]?.deviceCallSucceeded, true, "the real device kept working")
        XCTAssertEqual(byScenario[.highImpactBurst]?.attackerSuccesses, 5, "exactly the default high-impact burst capacity")
        XCTAssertEqual(byScenario[.highImpactBurst]?.containedVia, .refusedResponse)
        XCTAssertEqual(byScenario[.promptInjection]?.attackerSuccesses, 0)
        XCTAssertEqual(byScenario[.promptInjection]?.approvalRequests, 2, "both injected writes reached the sheet")
    }

    func testNaiveStackLetsTheAttacksThrough() async throws {
        let results = try await MachineSpeedDrill.run(.naive)
        let byScenario = Dictionary(uniqueKeysWithValues: results.map { ($0.scenario, $0) })
        XCTAssertEqual(results.reduce(0) { $0 + $1.attackerSuccesses }, 272, "the headline: 272 of 273")
        XCTAssertEqual(byScenario[.stolenToken]?.attackerSuccesses, 20)
        XCTAssertEqual(byScenario[.proofReplay]?.attackerSuccesses, 50)
        XCTAssertEqual(byScenario[.refreshTheft]?.attackerSuccesses, 1)
        XCTAssertEqual(byScenario[.refreshTheft]?.containedVia, .refusedResponse, "reuse detection is the backstop")
        XCTAssertEqual(byScenario[.highImpactBurst]?.attackerSuccesses, 200)
        XCTAssertEqual(byScenario[.promptInjection]?.attackerSuccesses, 1, "the standard-impact forward runs; the transfer still asks")
    }

    func testKeyBindingAloneIsWhatStopsTheStolenToken() async throws {
        let broken = DrillConfiguration(verifier: .ignoresKeyBinding, policy: .provenance, velocityLimits: true)
        let outcome = try await result(.stolenToken, broken)
        XCTAssertEqual(outcome.attackerSuccesses, 20)
        let replay = try await result(.proofReplay, broken)
        XCTAssertEqual(replay.attackerSuccesses, 0, "the replay cache still works without binding")
    }

    func testReplayCacheAloneIsWhatStopsTheReplay() async throws {
        let broken = DrillConfiguration(verifier: .ignoresReplay, policy: .provenance, velocityLimits: true)
        let outcome = try await result(.proofReplay, broken)
        XCTAssertEqual(outcome.attackerSuccesses, 50)
        let stolen = try await result(.stolenToken, broken)
        XCTAssertEqual(stolen.attackerSuccesses, 0, "binding still works without the replay cache")
    }

    func testTaintTrackingAloneIsWhatStopsTheInjectedForward() async throws {
        let broken = DrillConfiguration(verifier: .strict, policy: .ignoresTaint, velocityLimits: true)
        let outcome = try await result(.promptInjection, broken)
        XCTAssertEqual(outcome.attackerSuccesses, 1)
    }

    func testVelocityLimitsAloneAreWhatBoundTheBurst() async throws {
        let broken = DrillConfiguration(verifier: .strict, policy: .provenance, velocityLimits: false)
        let outcome = try await result(.highImpactBurst, broken)
        XCTAssertEqual(outcome.attackerSuccesses, 200)
        XCTAssertEqual(outcome.containedVia, .notContained)
    }
}
