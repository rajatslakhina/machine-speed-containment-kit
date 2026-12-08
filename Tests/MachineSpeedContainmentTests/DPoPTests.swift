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

    /// Published test vector: the P-256 JWK used in RFC 9449's examples
    /// and the `jkt` value RFC 9449 gives for it.
    func testThumbprintMatchesThePublishedRFC9449Vector() {
        let jwk = PublicJWK(x: "l8tFrhx-34tV3hRICRDY9zCkDlpBhF42UQUfWVAWBFs",
                            y: "9VE4jf_Ok_o64zbTTlcuNJajHmt6v9TDVrU0CdvGRDA")
        XCTAssertEqual(jwk.thumbprint, "0ZcOCORZNYy-DWpqq30jZyJGHTN0d2HglBV3uiguA4I")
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

    /// Each key has its own cache: one key exhausting its quota leaves
    /// every other key untouched.
    func testOneKeyExhaustsOnlyItsOwnQuota() throws {
        var verifier = DPoPVerifier(configuration: .init(maxEntriesPerKey: 10))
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
        configuration.maxTrackedKeys = -1
        configuration.maxEntriesPerKey = 0
        configuration.maxProofBytes = Int.min
        configuration.maxAgeMillis = Int64.max
        configuration.maxSkewMillis = Int64.max
        var verifier = DPoPVerifier(configuration: configuration)
        XCTAssertEqual(verifier.configuration.maxTrackedKeys, 1)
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

    /// RFC 9449 §4.3: the *presented* htu is normalised too, so a client
    /// that writes the host in capitals with the default port is accepted.
    func testPresentedHTUIsNormalisedBeforeComparison() throws {
        var verifier = DPoPVerifier()
        let claims: [String: Any] = ["jti": "j1", "htm": "GET", "htu": "https://API.example.com:443/v1/profile",
                                     "iat": clock.nowMillis() / 1_000, "ath": accessTokenHash("tok")]
        let crafted = try craftProof(header: ["typ": "dpop+jwt", "alg": "ES256", "jwk": jwkDictionary(key.publicJWK)],
                                     claims: claims, key: key)
        XCTAssertEqual(verify(crafted, &verifier), .valid(thumbprint: key.publicJWK.thumbprint))
    }

    /// A second spelling of the same key (spare base64url bits set) must
    /// never count as a different key: it must map to the canonical
    /// thumbprint (Foundation decodes the respelling to the same key, and
    /// the verifier re-encodes it canonically).
    func testNonCanonicalKeySpellingMapsToTheCanonicalThumbprint() throws {
        var verifier = DPoPVerifier()
        let jwk = key.publicJWK
        let alphabet = Array("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_")
        guard let last = jwk.x.last, let index = alphabet.firstIndex(of: last) else { return XCTFail("bad x") }
        let respelled = String(jwk.x.dropLast()) + String(alphabet[index ^ 1])  // flips a spare bit
        var header = jwkDictionary(jwk)
        header["x"] = respelled
        let claims: [String: Any] = ["jti": "j2", "htm": "GET", "htu": profileURL,
                                     "iat": clock.nowMillis() / 1_000, "ath": accessTokenHash("tok")]
        let crafted = try craftProof(header: ["typ": "dpop+jwt", "alg": "ES256", "jwk": header], claims: claims, key: key)
        let verdict = verifier.verify(crafted, method: "GET", url: profileURL, accessToken: "tok",
                                      boundThumbprint: nil, nowMillis: clock.nowMillis())
        // Foundation decodes the respelling to the same key on this
        // toolchain; the verifier must then report the canonical thumbprint.
        XCTAssertEqual(verdict, .valid(thumbprint: jwk.thumbprint))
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

    func testFullKeyTableRefusesOnlyNewKeysThenRecoversAfterExpiry() throws {
        var verifier = DPoPVerifier(configuration: .init(maxTrackedKeys: 2))
        let second = try SoftwareProofKey()
        let third = try SoftwareProofKey()
        XCTAssertEqual(verify(try proof(), &verifier), .valid(thumbprint: key.publicJWK.thumbprint))
        XCTAssertEqual(verify(try proof(signer: second), &verifier, bound: second.publicJWK.thumbprint),
                       .valid(thumbprint: second.publicJWK.thumbprint))
        XCTAssertEqual(verify(try proof(signer: third), &verifier, bound: third.publicJWK.thumbprint),
                       .rejected(.replayCacheFull), "a brand-new key is refused while the table is full")
        XCTAssertEqual(verify(try proof(), &verifier), .valid(thumbprint: key.publicJWK.thumbprint),
                       "a key already tracked keeps working")
        XCTAssertEqual(verifier.trackedKeyCount, 2)
        clock.advance(byMillis: 62_000)
        XCTAssertEqual(verify(try proof(signer: third), &verifier, bound: third.publicJWK.thumbprint),
                       .valid(thumbprint: third.publicJWK.thumbprint))
        XCTAssertEqual(verifier.trackedKeyCount, 1, "keys whose proofs all expired were dropped")
        XCTAssertEqual(verifier.replayCacheCount, 1)
    }

    func testRejectedProofsAreNotRecorded() throws {
        var verifier = DPoPVerifier()
        let thief = try SoftwareProofKey()
        for _ in 0..<20 { _ = verify(try proof(signer: thief), &verifier) }
        XCTAssertEqual(verifier.replayCacheCount, 0)
    }

    /// The software key's raw signature is the 64-byte r||s form JOSE
    /// needs, and it verifies against its own published JWK.
    func testSoftwareKeySignsRawSixtyFourByteSignaturesForItsJWK() throws {
        let message = Data("hello".utf8)
        let raw = try key.sign(message)
        XCTAssertEqual(raw.count, 64)
        let publicKey = try XCTUnwrap(key.publicJWK.cryptoKitKey())
        let signature = try P256.Signing.ECDSASignature(rawRepresentation: raw)
        XCTAssertTrue(publicKey.isValidSignature(signature, for: message))
        XCTAssertFalse(publicKey.isValidSignature(signature, for: Data("other".utf8)))
    }

    /// A Secure Enclave key restored from its persisted `dataRepresentation`
    /// is the same key (same public JWK); bytes that are not a key are refused.
    func testSecureEnclaveKeySurvivesARoundTripThroughItsDataRepresentation() throws {
        guard SecureEnclave.isAvailable, let original = try? SecureEnclaveProofKey() else {
            throw XCTSkip("no Secure Enclave key can be made on this machine")
        }
        let restored = try SecureEnclaveProofKey(dataRepresentation: original.dataRepresentation)
        XCTAssertEqual(restored.publicJWK, original.publicJWK)
        XCTAssertThrowsError(try SecureEnclaveProofKey(dataRepresentation: Data([1, 2, 3])))
    }

    func testPublicJWKFromACryptoKitKeyMatchesTheKeyBytes() throws {
        let cryptoKitKey = P256.Signing.PrivateKey().publicKey
        let jwk = try XCTUnwrap(PublicJWK(p256: cryptoKitKey))
        let x963 = cryptoKitKey.x963Representation
        XCTAssertEqual(x963.count, 65)
        guard x963.count == 65 else { return }
        XCTAssertEqual(jwk.kty, "EC")
        XCTAssertEqual(jwk.crv, "P-256")
        XCTAssertEqual(jwk.x, Base64URL.encode(x963.subdata(in: 1..<33)))
        XCTAssertEqual(jwk.y, Base64URL.encode(x963.subdata(in: 33..<65)))
        XCTAssertEqual(jwk.cryptoKitKey()?.rawRepresentation, cryptoKitKey.rawRepresentation)
    }

    /// The factory is exercised on every machine: with fallback allowed it
    /// never throws, and the flag says honestly which kind it made.
    func testFactoryReportsWhichKindOfKeyItMade() throws {
        let deviceKey = try ProofKeyFactory.makeDeviceKey(policy: .allowSoftwareFallback)
        let enclaveWorks = SecureEnclave.isAvailable && (try? SecureEnclaveProofKey()) != nil
        XCTAssertEqual(deviceKey.isHardwareBacked, enclaveWorks)
        XCTAssertEqual(deviceKey is SecureEnclaveProofKey, enclaveWorks)
        if enclaveWorks {
            XCTAssertNoThrow(try ProofKeyFactory.makeDeviceKey(policy: .requireHardware))
        } else {
            XCTAssertThrowsError(try ProofKeyFactory.makeDeviceKey(policy: .requireHardware))
        }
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
