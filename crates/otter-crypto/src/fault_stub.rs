//! Zero-cost stub used when the `fault-injection` feature is disabled.
//!
//! The items mirror the real module's API so the guarded-memory code compiles
//! unchanged; without the feature they are intentionally never called.
#![allow(dead_code)]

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
