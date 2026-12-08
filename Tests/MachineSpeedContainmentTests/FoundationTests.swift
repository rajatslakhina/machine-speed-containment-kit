import Foundation
import XCTest
@testable import MachineSpeedContainment

final class SaturatingTests: XCTestCase {
    func testAddSaturatesInBothDirections() {
        XCTAssertEqual(Saturating.add(.max, 1), .max)
        XCTAssertEqual(Saturating.add(.min, -1), .min)
        XCTAssertEqual(Saturating.add(2, 3), 5)
    }

    func testSubtractSaturatesInBothDirections() {
        XCTAssertEqual(Saturating.subtract(.min, 1), .min)
        XCTAssertEqual(Saturating.subtract(.max, -1), .max)
        XCTAssertEqual(Saturating.subtract(10, 4), 6)
    }

    func testMultiplySaturatesBySign() {
        XCTAssertEqual(Saturating.multiply(.max, 2), .max)
        XCTAssertEqual(Saturating.multiply(.max, -2), .min)
        XCTAssertEqual(Saturating.multiply(.min, -1), .max)
        XCTAssertEqual(Saturating.multiply(-3, 4), -12)
    }

    func testDivideByZeroAndMinOverMinusOneDoNotTrap() {
        XCTAssertEqual(Saturating.divide(5, 0), .max)
        XCTAssertEqual(Saturating.divide(-5, 0), .min)
        XCTAssertEqual(Saturating.divide(.min, -1), .max)
        XCTAssertEqual(Saturating.divide(9, 2), 4)
    }

    func testDoubleConversionHandlesNaNInfinityAndRange() {
        XCTAssertEqual(Saturating.int64(.nan), 0)
        XCTAssertEqual(Saturating.int64(.infinity), .max)
        XCTAssertEqual(Saturating.int64(-.infinity), .min)
        XCTAssertEqual(Saturating.int64(1e300), .max)
        XCTAssertEqual(Saturating.int64(-1e300), .min)
        XCTAssertEqual(Saturating.int64(9_223_372_036_854_775_808.0), .max)
        XCTAssertEqual(Saturating.int64(Double(Int64.min)), .min)
        XCTAssertEqual(Saturating.int64(1234.9), 1234)
    }
}

final class Base64URLTests: XCTestCase {
    func testRoundTripsEveryLengthWithoutPadding() {
        for length in 0..<40 {
            let data = Data((0..<length).map { UInt8(truncatingIfNeeded: $0 &* 37) })
            let encoded = Base64URL.encode(data)
            XCTAssertFalse(encoded.contains("="))
            XCTAssertFalse(encoded.contains("+"))
            XCTAssertFalse(encoded.contains("/"))
            XCTAssertEqual(Base64URL.decode(encoded), data, "length \(length)")
        }
    }

    func testRejectsPaddingStandardAlphabetAndImpossibleLength() {
        XCTAssertNil(Base64URL.decode("YQ=="))
        XCTAssertNil(Base64URL.decode("a+b/"))
        XCTAssertNil(Base64URL.decode("abcde"))
        XCTAssertNil(Base64URL.decode("ab cd"))
        XCTAssertNil(Base64URL.decode("ä"))
    }
}

final class VelocityLimiterTests: XCTestCase {
    func testAllowsBurstThenRefusesUntilRefill() {
        var limiter = VelocityLimiter<String>(policy: .init(capacity: 3, refillPerSecond: 1))
        XCTAssertTrue(limiter.consume("p", now: 0))
        XCTAssertTrue(limiter.consume("p", now: 0))
        XCTAssertTrue(limiter.consume("p", now: 0))
        XCTAssertFalse(limiter.consume("p", now: 0))
        XCTAssertFalse(limiter.consume("p", now: 999))
        XCTAssertTrue(limiter.consume("p", now: 1_000))
        XCTAssertFalse(limiter.consume("p", now: 1_000))
    }

    func testKeysAreIndependent() {
        var limiter = VelocityLimiter<String>(policy: .init(capacity: 1, refillPerSecond: 0))
        XCTAssertTrue(limiter.consume("a", now: 0))
        XCTAssertFalse(limiter.consume("a", now: 0))
        XCTAssertTrue(limiter.consume("b", now: 0))
    }

    func testClockGoingBackwardsAddsNothing() {
        var limiter = VelocityLimiter<String>(policy: .init(capacity: 1, refillPerSecond: 1))
        XCTAssertTrue(limiter.consume("p", now: 10_000))
        XCTAssertFalse(limiter.consume("p", now: 0))
        XCTAssertFalse(limiter.consume("p", now: 10_500))
        XCTAssertTrue(limiter.consume("p", now: 11_000))
    }

    func testRefusalTakesNothing() {
        var limiter = VelocityLimiter<String>(policy: .init(capacity: 2, refillPerSecond: 0))
        XCTAssertFalse(limiter.consume("p", cost: 3, now: 0))
        XCTAssertEqual(limiter.remaining("p", now: 0), 2)
    }

    func testTrackedKeysNeverExceedCap() {
        var limiter = VelocityLimiter<String>(policy: .init(capacity: 5, refillPerSecond: 0, maxTrackedKeys: 50))
        for index in 0..<1_000 { _ = limiter.consume("k\(index)", now: 0) }
        XCTAssertLessThanOrEqual(limiter.trackedKeyCount, 50)
    }

    /// Every refilled bucket is dropped at once (step 1), not just one
    /// victim (step 2): with two full buckets the table shrinks to 2.
    func testEvictionDropsEveryFullBucketBeforeAnyLimitedOne() {
        var limiter = VelocityLimiter<String>(policy: .init(capacity: 2, refillPerSecond: 1, maxTrackedKeys: 3))
        XCTAssertTrue(limiter.consume("limited", now: 0))
        XCTAssertTrue(limiter.consume("limited", now: 0))   // empty bucket
        XCTAssertTrue(limiter.consume("refillsA", now: 0))  // full again by t = 1 s
        XCTAssertTrue(limiter.consume("refillsB", now: 0))  // full again by t = 1 s
        XCTAssertTrue(limiter.consume("newcomer", now: 1_000))
        XCTAssertEqual(limiter.trackedKeyCount, 2, "both full buckets dropped; limited + newcomer remain")
        XCTAssertEqual(limiter.remaining("limited", now: 1_000), 1, "the limited principal's state survived eviction")
    }

    func testEvictionPicksBucketClosestToFullWhenNoneIsFull() {
        var limiter = VelocityLimiter<String>(policy: .init(capacity: 10, refillPerSecond: 0, maxTrackedKeys: 2))
        for _ in 0..<9 { XCTAssertTrue(limiter.consume("drained", now: 0)) }  // 1 left
        XCTAssertTrue(limiter.consume("light", now: 0))                       // 9 left
        XCTAssertTrue(limiter.consume("newcomer", now: 0))
        XCTAssertEqual(limiter.trackedKeyCount, 2, "exactly one key was evicted")
        XCTAssertEqual(limiter.remaining("drained", now: 0), 1, "the most-limited key must not be the victim")
        XCTAssertEqual(limiter.remaining("light", now: 0), 10, "the closest-to-full key was the victim and starts over")
    }

    func testExtremePolicyValuesDoNotTrap() {
        var limiter = VelocityLimiter<String>(policy: .init(capacity: .max, refillPerSecond: .max, maxTrackedKeys: 1))
        XCTAssertTrue(limiter.consume("p", cost: .max, now: .min))
        XCTAssertTrue(limiter.consume("p", now: .max))
        var zero = VelocityLimiter<String>(policy: .init(capacity: -5, refillPerSecond: -5, maxTrackedKeys: -5))
        XCTAssertTrue(zero.consume("p", now: 0))
        XCTAssertFalse(zero.consume("p", now: .max))
    }
}
