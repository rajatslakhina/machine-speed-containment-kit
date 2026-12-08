/// Where content in an agent turn came from. Only `untrusted` taints.
public enum Provenance: Hashable, Sendable {
    /// Typed by the signed-in user in this turn.
    case user
    /// Produced by the app itself (its own database, settings).
    case app
    /// Written by someone else: anything an attacker can put in front of the model.
    case untrusted(UntrustedSource)
}

public enum UntrustedSource: String, Hashable, Sendable, CaseIterable, Comparable {
    case email
    case document
    case web
    case message

    public static func < (lhs: Self, rhs: Self) -> Bool { lhs.rawValue < rhs.rawValue }
}

/// What a tool does to the world.
public enum ToolEffect: Hashable, Sendable {
    case read
    case write(Impact)

    public var isWrite: Bool {
        if case .write = self { return true }
        return false
    }
}

/// A tool as the gate knows it. `outputProvenance` is declared by the app
/// when it registers the tool, never by the model: a `read_email` tool
/// declares `.untrusted(.email)`, so every result it returns taints the turn.
public struct ToolSpec: Sendable, Hashable {
    public let name: String
    public let effect: ToolEffect
    public let outputProvenance: Provenance

    public init(name: String, effect: ToolEffect, outputProvenance: Provenance) {
        self.name = name
        self.effect = effect
        self.outputProvenance = outputProvenance
    }
}

/// One tool call proposed by the model. Immutable: the value the user
/// approves is the value that runs.
public struct ToolCall: Sendable, Hashable {
    public let id: String
    public let name: String
    public let arguments: [String: String]

    public init(id: String, name: String, arguments: [String: String]) {
        self.id = id
        self.name = name
        self.arguments = arguments
    }
}

public enum ApprovalReason: Hashable, Sendable {
    /// Writes with real-world consequences always ask.
    case highImpactWrite
    /// Untrusted content entered this turn before the write was proposed,
    /// so the model's choice may have been steered by whoever wrote it.
    case writeAfterUntrustedInput(Set<UntrustedSource>)
}

public enum DenialReason: Hashable, Sendable {
    case unknownTool
    case unknownTurn
    case contained
    /// Review cleared, but the device has not signed in again yet.
    case notSignedIn
    case restricted
    case approvalDenied
    /// The approval was given, but the containment state changed (even if
    /// it changed back) or new untrusted input arrived while the user was
    /// deciding.
    case contextChangedDuringApproval
    case writeVelocity
}

public enum GateDecision: Hashable, Sendable {
    case allow
    case requireApproval([ApprovalReason])
    case deny(DenialReason)
}

/// Decides one call from the tool's declared effect, the turn's taint and
/// the containment state.
///
/// **Requirement: `decide` must be a pure function of its arguments** (no
/// clock, no stored state). `ToolGate` relies on this: after an approval it
/// voids the "yes" when the containment state or the turn's untrusted input
/// moved, and otherwise does not ask the policy again, because the answer
/// could not differ. Purity also lets a policy be tested exhaustively and
/// swapped for a deliberately broken one to prove the drill would notice.
public protocol ToolPolicy: Sendable {
    func decide(_ spec: ToolSpec, taint: Set<UntrustedSource>, state: ContainmentState) -> GateDecision
}

/// The default policy:
/// - contained (or awaiting sign-in): deny everything;
/// - restricted: deny writes, allow reads;
/// - reads: allow (reading is how untrusted content gets in, but reading
///   alone changes nothing). **Register a tool as a write if the model
///   chooses where it sends data** (fetch this URL, search for this
///   string): such a "read" can carry private data out after an
///   injection, so it must go through the same approval as a write;
/// - high-impact writes: always ask, and say why;
/// - standard writes: ask only when the turn is tainted.
///
/// Taint is deliberately coarse: once any untrusted content is in the
/// turn, every later write is treated as possibly steered. Tracing which
/// tokens influenced which tool argument is not possible with an LLM in
/// the loop, and a policy that pretends otherwise is the one an injected
/// instruction walks around.
public struct ProvenancePolicy: ToolPolicy {
    public init() {}

    public func decide(_ spec: ToolSpec, taint: Set<UntrustedSource>, state: ContainmentState) -> GateDecision {
        switch state {
        case .contained: return .deny(.contained)
        case .awaitingSignIn: return .deny(.notSignedIn)
        case .normal, .restricted: break
        }
        switch spec.effect {
        case .read:
            return .allow
        case let .write(impact):
            guard state.allowsAgentWrites else { return .deny(.restricted) }
            var reasons: [ApprovalReason] = []
            if impact == .high { reasons.append(.highImpactWrite) }
            if !taint.isEmpty { reasons.append(.writeAfterUntrustedInput(taint)) }
            return reasons.isEmpty ? .allow : .requireApproval(reasons)
        }
    }
}
