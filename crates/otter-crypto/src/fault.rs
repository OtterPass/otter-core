//! Test-only syscall failure injection for audited unsafe paths.
//!
//! Enabled by the `fault-injection` feature. Injection is thread-local so parallel tests
//! cannot perturb each other, and each point fires at most once.

use std::cell::Cell;

/// Audited OS operations whose failure paths are exercised by the hardening suite.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FaultPoint {
    /// `mmap` of a guarded region or locked page.
    Mmap,
    /// `mprotect(PROT_READ | PROT_WRITE)` during guarded-secret setup.
    MprotectSetup,
    /// `mprotect(PROT_NONE)` when sealing a guarded secret after setup.
    MprotectSeal,
    /// `mprotect(PROT_READ)` when opening a guarded-secret read window.
    MprotectRead,
    /// `mlock` of a guarded region or locked page (best-effort; failure is ignored).
    Mlock,
}

thread_local! {
    static NEXT: Cell<Option<FaultPoint>> = const { Cell::new(None) };
}

/// Arranges for the next call to `point` on this thread to fail once.
pub fn fail_next(point: FaultPoint) {
    NEXT.with(|next| next.set(Some(point)));
}

/// Clears any pending injection on this thread.
pub fn clear() {
    NEXT.with(|next| next.set(None));
}

#[inline]
pub(crate) fn should_fail(point: FaultPoint) -> bool {
    NEXT.with(|next| {
        if next.get() == Some(point) {
            next.set(None);
            true
        } else {
            false
        }
    })
}
