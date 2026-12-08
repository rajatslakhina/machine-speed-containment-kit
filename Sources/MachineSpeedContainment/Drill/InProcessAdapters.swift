/// Wires the device straight to an in-process `EdgeGuard`, for the drill,
/// the tests and the demo app. A real app replaces these with URLSession.
public struct InProcessEdgeTransport: EdgeTransport {
    public let edge: EdgeGuard
    public init(edge: EdgeGuard) { self.edge = edge }

    public func send(_ endpoint: EdgeEndpoint, authorization: AuthorizedRequest) async -> EdgeResponse {
        await edge.handle(endpoint: endpoint, accessToken: authorization.accessToken, proof: authorization.proof)
    }
}

public struct InProcessTokenRefresher: TokenRefreshing {
    public let edge: EdgeGuard
    public init(edge: EdgeGuard) { self.edge = edge }

    public func refresh(refreshToken: String, proof: String) async throws -> TokenGrant {
        try await edge.refresh(refreshToken: refreshToken, proof: proof)
    }
}

/// Deliberately broken parts, shipped so the drill (and anyone reading the
/// tests) can see that each defence is load-bearing: swap one in and the
/// drill's escape count goes up. Never use these outside a drill.
public enum NegativeControl {
    /// A verifier that checks signatures but forgets one thing.
    public struct BrokenVerifier: ProofVerifying {
        public let ignoresKeyBinding: Bool
        public let ignoresReplay: Bool
        private var inner: DPoPVerifier

        public init(ignoresKeyBinding: Bool, ignoresReplay: Bool,
                    configuration: DPoPVerifier.Configuration = .init()) {
            self.ignoresKeyBinding = ignoresKeyBinding
            self.ignoresReplay = ignoresReplay
            inner = DPoPVerifier(configuration: configuration)
        }

        public mutating func verify(_ proof: String, method: String, url: String, accessToken: String?,
                                    boundThumbprint: String?, nowMillis: Int64) -> ProofVerdict {
            if ignoresReplay { inner = DPoPVerifier(configuration: inner.configuration) }
            return inner.verify(proof, method: method, url: url, accessToken: accessToken,
                                boundThumbprint: ignoresKeyBinding ? nil : boundThumbprint, nowMillis: nowMillis)
        }
    }

    /// A policy that only asks for approval on high-impact writes and
    /// ignores where the turn's content came from.
    public struct TaintBlindPolicy: ToolPolicy {
        public init() {}
        public func decide(_ spec: ToolSpec, taint: Set<UntrustedSource>, state: ContainmentState) -> GateDecision {
            ProvenancePolicy().decide(spec, taint: [], state: state)
        }
    }
}
