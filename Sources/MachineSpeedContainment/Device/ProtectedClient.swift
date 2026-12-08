import Foundation

/// The wire. The app supplies a URLSession implementation; the drill and
/// the tests wire it straight to `EdgeGuard`.
public protocol EdgeTransport: Sendable {
    func send(_ endpoint: EdgeEndpoint, authorization: AuthorizedRequest) async -> EdgeResponse
}

public enum ProtectedCallResult: Sendable, Equatable {
    case ok
    case refused(EdgeResponse)
    /// The session is gone without containment (never signed in, expired,
    /// or forgotten by the server): show sign-in.
    case needsSignIn
    /// Not sent. The string says why, and not every reason is containment:
    /// - `"contained"` or `"awaiting sign-in"`: the controller's state;
    /// - `"revoked: <reason>"`: the session is revoked (credentials already
    ///   wiped, or the server refused a refresh with an order, which was
    ///   handed to the controller; the controller wipes if it accepts it);
    /// - `"refresh failed; try again"`: a transient refresh failure (network,
    ///   clock skew, rate limit), not containment: retry;
    /// - `"the device key could not sign a proof"`: the proof key failed.
    /// Read `ContainmentController.state` to decide whether to show "under
    /// review". (`.restricted` does not block requests; it only stops agent
    /// writes. No credentials at all is `.needsSignIn`.)
    case blockedLocally(String)
}

/// Sends authenticated requests and closes the loop on containment: a
/// `.revoked` response carries a signed order, which goes straight to the
/// controller. This is the pull path that makes containment reliable even
/// when the silent push never arrives.
public actor ProtectedClient {
    private let vault: CredentialVault
    private let controller: ContainmentController
    private let transport: any EdgeTransport

    public init(vault: CredentialVault, controller: ContainmentController, transport: any EdgeTransport) {
        self.vault = vault
        self.controller = controller
        self.transport = transport
    }

    public func call(_ endpoint: EdgeEndpoint) async -> ProtectedCallResult {
        await call(endpoint, retryOnce: true)
    }

    /// `retryOnce`: a request whose token was replaced while it was in
    /// flight is sent once more with the current token.
    private func call(_ endpoint: EdgeEndpoint, retryOnce: Bool) async -> ProtectedCallResult {
        if let reason = Self.blockReason(await controller.state) { return .blockedLocally(reason) }
        let authorization: AuthorizedRequest
        do {
            authorization = try await vault.authorize(method: endpoint.method, url: endpoint.url)
        } catch let VaultError.revoked(reason, order) {
            if let order { _ = await controller.apply(order) }
            return .blockedLocally("revoked: \(reason)")
        } catch VaultError.signedOut {
            return .needsSignIn
        } catch VaultError.proofFailed {
            return .blockedLocally("the device key could not sign a proof")
        } catch {
            return .blockedLocally("refresh failed; try again")
        }
        // Re-check after the suspension: containment may have landed while
        // the vault was refreshing.
        if let reason = Self.blockReason(await controller.state) { return .blockedLocally(reason) }
        let response = await transport.send(endpoint, authorization: authorization)
        if case let .revoked(order) = response {
            _ = await controller.apply(order)
        }
        if case .unauthorized(.unknownToken) = response {
            // Either the server has forgotten this session, or this request
            // was in flight while a refresh or a new sign-in replaced its
            // token. Only in the first case is the grant dropped.
            if await vault.forget(ifAccessToken: authorization.accessToken) { return .needsSignIn }
            return retryOnce ? await call(endpoint, retryOnce: false) : .refused(response)
        }
        return response.isOK ? .ok : .refused(response)
    }

    static func blockReason(_ state: ContainmentState) -> String? {
        switch state {
        case .normal, .restricted: nil
        case .contained: "contained"
        case .awaitingSignIn: "awaiting sign-in"
        }
    }
}
