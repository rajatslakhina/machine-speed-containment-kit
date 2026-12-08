import CryptoKit
import Foundation
import XCTest
@testable import MachineSpeedContainment

final class DPoPTests: XCTestCase {
    private var clock: ManualClock!
    private var key: SoftwareProofKey!

    override func setUpWithError() throws {
        clock = ManualClock()
        key = try SoftwareProofKey()
    }

    private func proof(method: String = "GET", url: String = profileURL, token: String? = "tok",
                       jti: String = UUID().uuidString, signer: SoftwareProofKey? = nil) throws -> String {
        try DPoPProofBuilder.make(key: signer ?? key, method: method, url: url, accessToken: token, clock: clock, jti: jti)
    }

    private func verify(_ proof: String, _ verifier: inout DPoPVerifier, method: String = "GET",
                        url: String = profileURL, token: String? = "tok", bound: String? = nil) -> ProofVerdict {
        verifier.verify(proof, method: method, url: url, accessToken: token,
                        boundThumbprint: bound ?? key.publicJWK.thumbprint, nowMillis: clock.nowMillis())
    }

    func testValidProofReturnsTheSignersThumbprint() throws {
        var verifier = DPoPVerifier()
        XCTAssertEqual(verify(try proof(), &verifier), .valid(thumbprint: key.publicJWK.thumbprint))
    }

    func testThumbprintMatchesRFC7638CanonicalForm() throws {
        let jwk = key.publicJWK
        let canonical = #"{"crv":"P-256","kty":"EC","x":"\#(jwk.x)","y":"\#(jwk.y)"}"#
        XCTAssertEqual(jwk.thumbprint, Base64URL.encode(Data(SHA256.hash(data: Data(canonical.utf8)))))
        XCTAssertNotEqual(jwk.thumbprint, try SoftwareProofKey().publicJWK.thumbprint)
    }

    func testProofFromAnotherKeyIsRejectedAsNotBound() throws {
        var verifier = DPoPVerifier()
        let thief = try SoftwareProofKey()
        XCTAssertEqual(verify(try proof(signer: thief), &verifier), .rejected(.keyNotBound))
    }

    func testReplayIsRejectedWithinTheWindow() throws {
        var verifier = DPoPVerifier()
        let captured = try proof()
        XCTAssertEqual(verify(captured, &verifier), .valid(thumbprint: key.publicJWK.thumbprint))
        clock.advance(byMillis: 30_000)
        XCTAssertEqual(verify(captured, &verifier), .rejected(.replayed))
    }

    func testReplayAfterTheWindowIsRejectedAsStaleNotAccepted() throws {
        var verifier = DPoPVerifier()
        let captured = try proof()
        _ = verify(captured, &verifier)
        clock.advance(byMillis: 61_000)
        XCTAssertEqual(verify(captured, &verifier), .rejected(.outsideTimeWindow))
    }

    func testFutureProofBeyondSkewIsRejected() throws {
        var verifier = DPoPVerifier()
        let early = try proof()
        clock.advance(byMillis: -10_000)
        XCTAssertEqual(verify(early, &verifier), .rejected(.outsideTimeWindow))
    }

    func testMethodURLAndTokenHashAreBound() throws {
        var verifier = DPoPVerifier()
        XCTAssertEqual(verify(try proof(method: "POST"), &verifier), .rejected(.methodMismatch))
        XCTAssertEqual(verify(try proof(url: transferURL), &verifier), .rejected(.urlMismatch))
        XCTAssertEqual(verify(try proof(token: "other"), &verifier), .rejected(.tokenHashMismatch))
    }

    func testMissingTokenHashIsRejectedWhenATokenIsPresented() throws {
        var verifier = DPoPVerifier()
        XCTAssertEqual(verify(try proof(token: nil), &verifier, token: "tok"), .rejected(.tokenHashMismatch))
    }

    /// One key flooding its own valid proofs fills its own quota, not the
    /// cache everyone shares.
    func testOneKeyCannotFillTheSharedReplayCache() throws {
        var verifier = DPoPVerifier(configuration: .init(replayCacheCapacity: 100, maxEntriesPerKey: 10))
        for _ in 0..<10 { XCTAssertEqual(verify(try proof(), &verifier), .valid(thumbprint: key.publicJWK.thumbprint)) }
        XCTAssertEqual(verify(try proof(), &verifier), .rejected(.replayCacheFull))
        let other = try SoftwareProofKey()
        XCTAssertEqual(verify(try proof(signer: other), &verifier, bound: other.publicJWK.thumbprint),
                       .valid(thumbprint: other.publicJWK.thumbprint))
        clock.advance(byMillis: 62_000)
        XCTAssertEqual(verify(try proof(), &verifier), .valid(thumbprint: key.publicJWK.thumbprint),
                       "the quota frees up once the key's entries expire")
    }

    func testOutOfRangeConfigurationSetAfterInitIsClamped() throws {
        var configuration = DPoPVerifier.Configuration()
        configuration.replayCacheCapacity = -1
        configuration.maxEntriesPerKey = 0
        configuration.maxProofBytes = Int.min
        configuration.maxAgeMillis = Int64.max
        configuration.maxSkewMillis = Int64.max
        var verifier = DPoPVerifier(configuration: configuration)
        XCTAssertEqual(verifier.configuration.replayCacheCapacity, 1)
        XCTAssertEqual(verifier.configuration.maxEntriesPerKey, 1)
        XCTAssertEqual(verifier.configuration.maxProofBytes, 1_024)
        XCTAssertEqual(verify(try proof(), &verifier), .valid(thumbprint: key.publicJWK.thumbprint))
        XCTAssertEqual(verify(try proof(), &verifier), .rejected(.replayCacheFull))
    }

    func testHTUIgnoresQueryFragmentCaseAndDefaultPort() throws {
        var verifier = DPoPVerifier()
        let built = try proof(url: "HTTPS://API.example.com:443/v1/profile?x=1#frag")
        XCTAssertEqual(verify(built, &verifier), .valid(thumbprint: key.publicJWK.thumbprint))
        XCTAssertNil(normalizedHTU("ftp://api.example.com/x"))
        XCTAssertNil(normalizedHTU("/relative/path"))
    }

    func testTamperedClaimsFailSignature() throws {
        var verifier = DPoPVerifier()
        let parts = try proof().split(separator: ".").map(String.init)
        XCTAssertEqual(parts.count, 3)
        guard parts.count == 3 else { return }
        let other = try proof(method: "POST").split(separator: ".").map(String.init)
        guard other.count == 3 else { return XCTFail("bad proof") }
        let spliced = "\(parts[0]).\(other[1]).\(parts[2])"
        XCTAssertEqual(verify(spliced, &verifier, method: "POST"), .rejected(.badSignature))
    }

    func testAlgNoneAndWrongTypeAreRejected() throws {
        var verifier = DPoPVerifier()
        let claims: [String: Any] = ["jti": "j", "htm": "GET", "htu": profileURL, "iat": clock.nowMillis() / 1_000,
                                     "ath": accessTokenHash("tok")]
        let none = try craftProof(header: ["typ": "dpop+jwt", "alg": "none", "jwk": jwkDictionary(key.publicJWK)],
                                  claims: claims, key: key)
        XCTAssertEqual(verify(none, &verifier), .rejected(.unsupportedAlgorithm))
        let jwt = try craftProof(header: ["typ": "JWT", "alg": "ES256", "jwk": jwkDictionary(key.publicJWK)],
                                 claims: claims, key: key)
        XCTAssertEqual(verify(jwt, &verifier), .rejected(.wrongType))
    }

    func testPrivateKeyMemberInHeaderIsRejected() throws {
        var verifier = DPoPVerifier()
        var jwk = jwkDictionary(key.publicJWK)
        jwk["d"] = "c2VjcmV0"
        let claims: [String: Any] = ["jti": "j", "htm": "GET", "htu": profileURL, "iat": clock.nowMillis() / 1_000]
        let hostile = try craftProof(header: ["typ": "dpop+jwt", "alg": "ES256", "jwk": jwk], claims: claims, key: key)
        XCTAssertEqual(verify(hostile, &verifier, token: nil), .rejected(.privateKeyInHeader))
    }

    func testHostileIatValuesDoNotTrap() throws {
        var verifier = DPoPVerifier()
        for iat in [Int64.max, Int64.min, 0] {
            let claims: [String: Any] = ["jti": "j\(iat)", "htm": "GET", "htu": profileURL, "iat": iat]
            let crafted = try craftProof(header: ["typ": "dpop+jwt", "alg": "ES256", "jwk": jwkDictionary(key.publicJWK)],
                                         claims: claims, key: key)
            XCTAssertEqual(verify(crafted, &verifier, token: nil), .rejected(.outsideTimeWindow))
        }
    }

    func testMalformedInputsAreRejected() throws {
        var verifier = DPoPVerifier()
        for garbage in ["", "a.b", "a.b.c.d", "!!.??.**", String(repeating: "a", count: 9_000)] {
            XCTAssertEqual(verify(garbage, &verifier), .rejected(.malformed), garbage.prefix(20).description)
        }
    }

    func testEmptyOrOversizedJTIIsRejected() throws {
        var verifier = DPoPVerifier()
        XCTAssertEqual(verify(try proof(jti: ""), &verifier), .rejected(.missingJTI))
        XCTAssertEqual(verify(try proof(jti: String(repeating: "j", count: 129)), &verifier), .rejected(.missingJTI))
    }

    func testFullReplayCacheFailsClosedThenRecoversAfterExpiry() throws {
        var verifier = DPoPVerifier(configuration: .init(replayCacheCapacity: 3))
        for _ in 0..<3 { XCTAssertEqual(verify(try proof(), &verifier), .valid(thumbprint: key.publicJWK.thumbprint)) }
        XCTAssertEqual(verify(try proof(), &verifier), .rejected(.replayCacheFull))
        XCTAssertEqual(verifier.replayCacheCount, 3)
        clock.advance(byMillis: 62_000)
        XCTAssertEqual(verify(try proof(), &verifier), .valid(thumbprint: key.publicJWK.thumbprint))
        XCTAssertEqual(verifier.replayCacheCount, 1, "expired entries were reclaimed")
    }

    func testRejectedProofsAreNotRecorded() throws {
        var verifier = DPoPVerifier()
        let thief = try SoftwareProofKey()
        for _ in 0..<20 { _ = verify(try proof(signer: thief), &verifier) }
        XCTAssertEqual(verifier.replayCacheCount, 0)
    }

    func testSoftwareKeyIsNotHardwareBacked() {
        XCTAssertFalse(key.isHardwareBacked)
    }

    /// Where the machine can make a Secure Enclave key, proofs it signs
    /// must verify like any other; where it can't, `.requireHardware` must
    /// throw rather than silently fall back.
    func testSecureEnclaveKeySignsVerifiableProofsOrRequireHardwareThrows() throws {
        guard SecureEnclave.isAvailable, let enclaveKey = try? SecureEnclaveProofKey() else {
            XCTAssertThrowsError(try ProofKeyFactory.makeDeviceKey(policy: .requireHardware))
            let fallback = try ProofKeyFactory.makeDeviceKey(policy: .allowSoftwareFallback)
            XCTAssertFalse(fallback.isHardwareBacked)
            return
        }
        XCTAssertTrue(enclaveKey.isHardwareBacked)
        var verifier = DPoPVerifier()
        let built = try DPoPProofBuilder.make(key: enclaveKey, method: "GET", url: profileURL, accessToken: "tok", clock: clock)
        XCTAssertEqual(verifier.verify(built, method: "GET", url: profileURL, accessToken: "tok",
                                       boundThumbprint: enclaveKey.publicJWK.thumbprint, nowMillis: clock.nowMillis()),
                       .valid(thumbprint: enclaveKey.publicJWK.thumbprint))
    }
}
