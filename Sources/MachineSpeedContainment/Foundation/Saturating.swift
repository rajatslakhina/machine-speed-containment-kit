/// Non-trapping 64-bit arithmetic. Every time and budget computation in this
/// package goes through these helpers, so no value reachable through the
/// public API (a hostile `iat`, a huge configured window, a clock at
/// `Int64.max`) can trap the process.
enum Saturating {
    static func add(_ a: Int64, _ b: Int64) -> Int64 {
        let (result, overflow) = a.addingReportingOverflow(b)
        guard overflow else { return result }
        return b > 0 ? .max : .min
    }

    static func subtract(_ a: Int64, _ b: Int64) -> Int64 {
        let (result, overflow) = a.subtractingReportingOverflow(b)
        guard overflow else { return result }
        return b < 0 ? .max : .min
    }

    static func multiply(_ a: Int64, _ b: Int64) -> Int64 {
        let (result, overflow) = a.multipliedReportingOverflow(by: b)
        guard overflow else { return result }
        return (a < 0) == (b < 0) ? .max : .min
    }

    /// Division that never traps: `x / 0` and `Int64.min / -1` both saturate.
    static func divide(_ a: Int64, _ b: Int64) -> Int64 {
        guard b != 0 else { return a >= 0 ? .max : .min }
        let (result, overflow) = a.dividedReportingOverflow(by: b)
        return overflow ? .max : result
    }

    /// Converts a `Double` to `Int64` without trapping on NaN, infinity or
    /// out-of-range values (NaN maps to 0, the others clamp).
    static func int64(_ value: Double) -> Int64 {
        guard value.isFinite else { return value.isNaN ? 0 : (value > 0 ? .max : .min) }
        // 2^63 is exactly representable as a Double; anything at or above it
        // does not fit. Double(Int64.min) is exactly -2^63, which does fit.
        if value >= 9_223_372_036_854_775_808.0 { return .max }
        if value <= Double(Int64.min) { return .min }
        return Int64(value)
    }
}
