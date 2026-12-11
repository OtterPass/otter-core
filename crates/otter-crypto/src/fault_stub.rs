//! Zero-cost stub used when the `fault-injection` feature is disabled.

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum FaultPoint {
    Mmap,
    MprotectSetup,
    MprotectSeal,
    MprotectRead,
    Mlock,
}

#[inline(always)]
pub(crate) fn should_fail(_point: FaultPoint) -> bool {
    false
}
