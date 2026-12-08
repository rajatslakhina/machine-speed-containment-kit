import Foundation

/// The wire. The app supplies a URLSession implementation; the drill and
/// the tests wire it straight to `EdgeGuard`.
public protocol EdgeTransport: Sendable {
    func send(_ endpoint: EdgeEndpoint, authorization: AuthorizedRequest) async -> EdgeResponse
}

public enum ProtectedCallResult: Sendable, Equatable {
    case ok
    case refused(EdgeResponse)
    /// Not sent: the device is contained, restricted from this call, or has
    /// no credentials.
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
        guard await controller.state.allowsAuthenticatedRequests else {
            return .blockedLocally("contained")
        }
        let authorization: AuthorizedRequest
        do {
            authorization = try await vault.authorize(method: endpoint.method, url: endpoint.url)
        } catch let VaultError.revoked(reason, order) {
            if let order { _ = await controller.apply(order) }
            return .blockedLocally("revoked: \(reason)")
        } catch {
            return .blockedLocally("no credentials")
        }
        // Re-check after the suspension: containment may have landed while
        // the vault was refreshing.
        guard await controller.state.allowsAuthenticatedRequests else {
            return .blockedLocally("contained")
        }
        let response = await transport.send(endpoint, authorization: authorization)
        if case let .revoked(order) = response {
            _ = await controller.apply(order)
        }
        return response.isOK ? .ok : .refused(response)
    }
}
