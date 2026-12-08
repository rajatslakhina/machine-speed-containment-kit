/// A per-key token bucket with a hard cap on how many keys it tracks.
///
/// Used twice: at the edge, per principal and endpoint class, to stop
/// machine-speed bursts against high-impact endpoints; and on the device,
/// per agent turn, to stop a hijacked agent loop from issuing writes faster
/// than a person could review them.
///
/// Integer milli-tokens and saturating arithmetic: no floating point, no
/// trapping on hostile clocks or configured extremes.
public struct VelocityLimiter<Key: Hashable & Sendable>: Sendable {
    public struct Policy: Sendable, Equatable {
        /// Burst size, in requests.
        public var capacity: Int64
        /// Sustained rate, in requests per second.
        public var refillPerSecond: Int64
        /// Upper bound on tracked keys, so a flood of distinct principals
        /// cannot grow memory without limit.
        public var maxTrackedKeys: Int

        public init(capacity: Int64, refillPerSecond: Int64, maxTrackedKeys: Int = 10_000) {
            self.capacity = max(1, capacity)
            self.refillPerSecond = max(0, refillPerSecond)
            self.maxTrackedKeys = max(1, maxTrackedKeys)
        }
    }

    private struct Bucket: Sendable {
        var milliTokens: Int64
        var updatedAt: Int64
    }

    public let policy: Policy
    private var buckets: [Key: Bucket] = [:]

    public init(policy: Policy) {
        self.policy = policy
    }

    public var trackedKeyCount: Int { buckets.count }

    private var fullMilli: Int64 { Saturating.multiply(policy.capacity, 1_000) }

    /// The bucket level at `now`, after refill. Time going backwards adds nothing.
    private func level(of bucket: Bucket, at now: Int64) -> Int64 {
        let elapsed = max(0, Saturating.subtract(now, bucket.updatedAt))
        // refillPerSecond tokens/s is exactly refillPerSecond milli-tokens/ms.
        let added = Saturating.multiply(elapsed, policy.refillPerSecond)
        return min(fullMilli, Saturating.add(bucket.milliTokens, added))
    }

    /// Requests remaining for `key` at `now`, rounded down.
    public func remaining(_ key: Key, now: Int64) -> Int64 {
        guard let bucket = buckets[key] else { return policy.capacity }
        return Saturating.divide(level(of: bucket, at: now), 1_000)
    }

    /// Takes `cost` requests from `key`'s bucket. Returns false, and takes
    /// nothing, when the bucket does not hold enough.
    public mutating func consume(_ key: Key, cost: Int64 = 1, now: Int64) -> Bool {
        let costMilli = Saturating.multiply(max(1, cost), 1_000)
        var bucket: Bucket
        if let existing = buckets[key] {
            bucket = existing
        } else {
            makeRoomForNewKey(now: now)
            bucket = Bucket(milliTokens: fullMilli, updatedAt: now)
        }
        let current = level(of: bucket, at: now)
        bucket.updatedAt = max(bucket.updatedAt, now)
        guard current >= costMilli else {
            bucket.milliTokens = current
            buckets[key] = bucket
            return false
        }
        bucket.milliTokens = current - costMilli  // cannot underflow: current >= costMilli >= 1000
        buckets[key] = bucket
        return true
    }

    public mutating func reset(_ key: Key) {
        buckets[key] = nil
    }

    /// Eviction policy when the table is full:
    /// 1. drop every bucket that has refilled completely; a full bucket is
    ///    indistinguishable from an absent one, so this loses nothing;
    /// 2. otherwise evict the single bucket closest to full, which loses
    ///    the least rate-limiting information. The evicted key starts over
    ///    with a full bucket, so under a sustained flood of distinct keys a
    ///    limited principal can regain at most one burst. That is the
    ///    documented price of bounded memory.
    private mutating func makeRoomForNewKey(now: Int64) {
        guard buckets.count >= policy.maxTrackedKeys else { return }
        let full = fullMilli
        buckets = buckets.filter { level(of: $0.value, at: now) < full }
        guard buckets.count >= policy.maxTrackedKeys else { return }
        var victim: Key?
        var victimLevel = Int64.min
        for (key, bucket) in buckets {
            let value = level(of: bucket, at: now)
            if value > victimLevel {
                victimLevel = value
                victim = key
            }
        }
        if let victim { buckets[victim] = nil }
    }
}
