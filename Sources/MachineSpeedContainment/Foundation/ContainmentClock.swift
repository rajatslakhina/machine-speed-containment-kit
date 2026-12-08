import Foundation
import Synchronization

/// Wall-clock time in milliseconds since 1970. Injected everywhere so the
/// burst drill and every test run on a deterministic clock.
public protocol ContainmentClock: Sendable {
    func nowMillis() -> Int64
}

/// The real clock. Converts through `Saturating.int64`, so a pathological
/// `Date` can never trap.
public struct SystemClock: ContainmentClock {
    public init() {}
    public func nowMillis() -> Int64 {
        Saturating.int64(Date().timeIntervalSince1970 * 1_000)
    }
}

/// A clock that only moves when told to. Used by the drill and the tests.
public final class ManualClock: ContainmentClock {
    private let state: Mutex<Int64>

    public init(startMillis: Int64 = 1_765_000_000_000) {
        state = Mutex(startMillis)
    }

    public func nowMillis() -> Int64 { state.withLock { $0 } }

    public func advance(byMillis delta: Int64) {
        state.withLock { $0 = Saturating.add($0, delta) }
    }
}
