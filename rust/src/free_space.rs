//! Conservative logical free-space write policy. No direct flash access.
pub const MIB: i64 = 1024 * 1024;
pub const GIB: i64 = 1024 * MIB;
pub fn reserve(total: i64) -> i64 {
    (2 * GIB).max(total.max(0) / 20)
}
pub fn budget(total: i64, available: i64) -> i64 {
    available.clamp(0, total.max(0)).saturating_sub(reserve(total)).saturating_sub(64 * MIB).max(0)
}
pub fn chunk(total: i64, available: i64, remaining: i64) -> i32 {
    MIB.min(budget(total, available)).min(remaining.max(0)) as i32
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn reserve_and_dynamic_limits() {
        assert_eq!(budget(128*GIB, 3*GIB), 0);
        assert_eq!(chunk(64*GIB, 30*GIB, 123), 123);
        assert_eq!(chunk(64*GIB, 2*GIB, 123), 0);
        assert_eq!(chunk(64*GIB, 30*GIB, -1), 0);
        assert_eq!(budget(-1, i64::MAX), 0);
        assert_eq!(budget(10*GIB, i64::MAX), 8*GIB-64*MIB);
    }
}
