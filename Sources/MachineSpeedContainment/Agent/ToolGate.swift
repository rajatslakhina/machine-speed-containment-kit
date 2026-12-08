/// What the user is shown before a gated call runs.
public struct ApprovalRequest: Sendable, Hashable {
    public let turnID: UInt64
    public let call: ToolCall
    public let spec: ToolSpec
    public let reasons: [ApprovalReason]
}

/// The app's approval UI. Return true only on an explicit user "yes".
public protocol ApprovalProviding: Sendable {
    func decide(_ request: ApprovalRequest) async -> Bool
}

public enum ToolOutcome: Sendable, Equatable {
    case executed(output: String, approved: Bool)
    case denied(DenialReason)
    /// The gate let the call run and the handler threw. Not a denial: a
    /// write may have partly happened, and the app should treat it as such.
    case failed(String)

    public var didExecute: Bool {
        if case .executed = self { return true }
        return false
    }
}

public typealias ToolHandler = @Sendable (ToolCall) async throws -> String

/// Runs an in-app agent's tool calls through containment, provenance and
/// velocity checks.
///
/// **Reentrancy.** `run` suspends while reading containment state and while
/// waiting for the user's approval (which can take minutes), and then
/// re-reads the state; nothing suspends between that last check and the
/// handler starting (the handler itself may suspend). After the approval
/// returns, the gate checks the controller's transition counter
/// and the turn's untrusted-ingest counter. If containment changed at all
/// while the sheet was open (even contained and back to normal), or the
/// turn took in any new untrusted content (even from a source that already
/// tainted it), the stale "yes" does not carry over. With both counters
/// unchanged, every input to the (pure) policy is unchanged, so deciding
/// again would give the same answer.
public actor ToolGate {
    public struct Configuration: Sendable {
        /// Agent writes that may *execute* (after any approval): burst and rate.
        public var writeVelocity: VelocityLimiter<String>.Policy
        /// Upper bound on concurrently open turns.
        public var maxOpenTurns: Int

        public init(writeVelocity: VelocityLimiter<String>.Policy = .init(capacity: 5, refillPerSecond: 1),
                    maxOpenTurns: Int = 32) {
            self.writeVelocity = writeVelocity
            self.maxOpenTurns = max(1, maxOpenTurns)
        }

        var clamped: Configuration {
            Configuration(writeVelocity: writeVelocity.clamped, maxOpenTurns: maxOpenTurns)
        }
    }

    private struct Registered {
        let spec: ToolSpec
        let handler: ToolHandler
    }

    private let controller: ContainmentController
    private let approver: any ApprovalProviding
    private let policy: any ToolPolicy
    private let clock: any ContainmentClock
    private let configuration: Configuration
    private var tools: [String: Registered] = [:]
    private struct Turn {
        var taint: Set<UntrustedSource> = []
        /// Counts every untrusted ingest, so an approval can tell "more
        /// email arrived" even when the taint set did not grow.
        var untrustedIngests: UInt64 = 0
    }
    private var turns: [UInt64: Turn] = [:]
    private var nextTurnID: UInt64 = 1
    private var writeLimiter: VelocityLimiter<String>
    private static let writeKey = "agent-writes"

    public init(controller: ContainmentController, approver: any ApprovalProviding,
                policy: any ToolPolicy = ProvenancePolicy(), clock: any ContainmentClock,
                configuration: Configuration = Configuration()) {
        self.controller = controller
        self.approver = approver
        self.policy = policy
        self.clock = clock
        let configuration = configuration.clamped
        self.configuration = configuration
        writeLimiter = VelocityLimiter(policy: configuration.writeVelocity)
    }

    public func register(_ spec: ToolSpec, handler: @escaping ToolHandler) {
        tools[spec.name] = Registered(spec: spec, handler: handler)
    }

    /// Opens a turn with no taint. When the table is full the oldest turn
    /// is closed; its later calls are denied as `.unknownTurn` (fail closed).
    public func beginTurn() -> UInt64 {
        if turns.count >= configuration.maxOpenTurns, let oldest = turns.keys.min() {
            turns[oldest] = nil
        }
        let id = nextTurnID
        nextTurnID &+= 1  // 2^64 turns is unreachable; wrap is harmless
        turns[id] = Turn()
        return id
    }

    public func endTurn(_ id: UInt64) {
        turns[id] = nil
    }

    /// Records that content of `provenance` entered the turn, e.g. the user
    /// pasted an email. Taint only grows within a turn.
    public func ingest(_ provenance: Provenance, into turnID: UInt64) {
        guard case let .untrusted(source) = provenance, turns[turnID] != nil else { return }
        turns[turnID]?.taint.insert(source)
        turns[turnID]?.untrustedIngests &+= 1  // only equality is compared
    }

    public func taint(of turnID: UInt64) -> Set<UntrustedSource>? { turns[turnID]?.taint }

    public func run(_ call: ToolCall, in turnID: UInt64) async -> ToolOutcome {
        guard let tool = tools[call.name] else { return .denied(.unknownTool) }
        guard turns[turnID] != nil else { return .denied(.unknownTurn) }

        let before = await controller.snapshot
        // Suspension above: read taint only now.
        guard let turnBefore = turns[turnID] else { return .denied(.unknownTurn) }
        let first = policy.decide(tool.spec, taint: turnBefore.taint, state: before.state)

        var approved = false
        switch first {
        case let .deny(reason):
            return .denied(reason)
        case .allow:
            break
        case let .requireApproval(reasons):
            let request = ApprovalRequest(turnID: turnID, call: call, spec: tool.spec, reasons: reasons)
            guard await approver.decide(request) else { return .denied(.approvalDenied) }
            approved = true
            // The approval was for the world as it was: if anything the
            // policy reads has moved since, the "yes" is void.
            let after = await controller.snapshot
            guard after.epoch == before.epoch else { return .denied(.contextChangedDuringApproval) }
            guard let turnAfter = turns[turnID] else { return .denied(.unknownTurn) }
            guard turnAfter.untrustedIngests == turnBefore.untrustedIngests else {
                return .denied(.contextChangedDuringApproval)
            }
        }

        if tool.spec.effect.isWrite {
            guard writeLimiter.consume(Self.writeKey, now: clock.nowMillis()) else {
                await controller.restrict(reason: "agent_write_velocity")
                return .denied(.writeVelocity)
            }
        }

        // Taint on attempt, before the handler runs: its output, *or an
        // error message quoting what it read*, may carry someone else's
        // words to the model.
        ingest(tool.spec.outputProvenance, into: turnID)
        let output: String
        do {
            output = try await tool.handler(call)
        } catch {
            return .failed(String(describing: error))
        }
        return .executed(output: output, approved: approved)
    }
}
