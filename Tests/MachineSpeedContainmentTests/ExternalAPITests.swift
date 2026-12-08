import Foundation
import XCTest
// Deliberately NOT @testable: this file only sees the public API, so it
// proves an app can write its own token client against the library.
import MachineSpeedContainment

/// An app-side refresher: decodes a grant from "its server" and reports a
/// server-side revocation the way the vault expects.
struct AppTokenClient: TokenRefreshing {
    let revokedOrder: SignedContainmentOrder?

    func refresh(refreshToken: String, proof: String) async throws -> TokenGrant {
        if let revokedOrder { throw EdgeError.revoked(revokedOrder) }
        let json = #"{"sessionID":"s-app","accessToken":"A2","refreshToken":"R2","accessExpiresAtMillis":9000000,"scopes":["profile:read"]}"#
        return try JSONDecoder().decode(TokenGrant.self, from: Data(json.utf8))
    }
}

final class ExternalAPITests: XCTestCase {
    func testAppCanBuildGrantsAndRefreshThroughItsOwnClient() async throws {
        let clock = ManualClock(startMillis: 1_000_000)
        let vault = CredentialVault(key: try SoftwareProofKey(), refresher: AppTokenClient(revokedOrder: nil),
                                    clock: clock, tokenURL: "https://api.example.com/oauth/token")
        await vault.install(TokenGrant(sessionID: "s-app", accessToken: "A1", refreshToken: "R1",
                                       accessExpiresAtMillis: 1_010_000, scopes: ["profile:read"]))
        let auth = try await vault.authorize(method: "GET", url: "https://api.example.com/v1/profile")
        XCTAssertEqual(auth.accessToken, "A2")
    }

    func testAppClientCanSurfaceAServerRevocation() async throws {
        let clock = ManualClock(startMillis: 1_000_000)
        let order = SignedContainmentOrder(
            order: ContainmentOrder(action: .contain, sessionID: "s-app", sequence: 1,
                                    issuedAtMillis: 1_000_000, reason: "manual"),
            signature: Data(repeating: 0, count: 64))
        let vault = CredentialVault(key: try SoftwareProofKey(), refresher: AppTokenClient(revokedOrder: order),
                                    clock: clock, tokenURL: "https://api.example.com/oauth/token")
        await vault.install(TokenGrant(sessionID: "s-app", accessToken: "A1", refreshToken: "R1",
                                       accessExpiresAtMillis: 1_010_000, scopes: []))
        do {
            _ = try await vault.authorize(method: "GET", url: "https://api.example.com/v1/profile")
            XCTFail("expected revocation")
        } catch let VaultError.revoked(reason, surfaced) {
            XCTAssertEqual(reason, "manual")
            XCTAssertEqual(surfaced, order)
        }
    }

    func testGrantAndOrderRoundTripThroughJSON() throws {
        let grant = TokenGrant(sessionID: "s", accessToken: "a", refreshToken: "r", accessExpiresAtMillis: 1, scopes: ["x"])
        XCTAssertEqual(try JSONDecoder().decode(TokenGrant.self, from: JSONEncoder().encode(grant)), grant)
        let order = SignedContainmentOrder(
            order: ContainmentOrder(action: .release, sessionID: "s", sequence: 2, issuedAtMillis: 5, reason: "ok"),
            signature: Data(repeating: 1, count: 64))
        XCTAssertEqual(try JSONDecoder().decode(SignedContainmentOrder.self, from: JSONEncoder().encode(order)), order)
        XCTAssertEqual(String(decoding: order.order.canonicalBytes, as: UTF8.self), "msc-order-v1|release|s|2|5|ok")
        XCTAssertEqual(String(decoding: try JSONEncoder().encode(Scope("payments:write")), as: UTF8.self),
                       #""payments:write""#)
    }

    /// The wire shape a gateway in another language must produce. The
    /// signature is standard padded base64 (Foundation's `Data` default),
    /// not base64url.
    func testOrderWireFormatIsPinned() throws {
        let json = #"{"order":{"action":"contain","issuedAtMillis":1765000000000,"reason":"velocity_trip","sequence":1,"sessionID":"s-1"},"signature":"AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8gISIjJCUmJygpKissLS4vMDEyMzQ1Njc4OTo7PD0+Pw=="}"#
        let decoded = try JSONDecoder().decode(SignedContainmentOrder.self, from: Data(json.utf8))
        XCTAssertEqual(decoded.order, ContainmentOrder(action: .contain, sessionID: "s-1", sequence: 1,
                                                       issuedAtMillis: 1_765_000_000_000, reason: "velocity_trip"))
        XCTAssertEqual(decoded.signature, Data(0..<64))
        let encoder = JSONEncoder()
        encoder.outputFormatting = [.sortedKeys]
        XCTAssertEqual(String(decoding: try encoder.encode(decoded), as: UTF8.self), json)
        XCTAssertEqual(String(decoding: decoded.order.canonicalBytes, as: UTF8.self),
                       "msc-order-v1|contain|s-1|1|1765000000000|velocity_trip")
    }
}
