//! Process and RAM hardening utilities (memory locking, core-dump suppression, constant-time equality).

use subtle::ConstantTimeEq;

/// Returns `true` if `a` and `b` are equal in constant time.
pub fn ct_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    a.ct_eq(b).into()
}

/// Best-effort advisory lock preventing sensitive pages from being paged to swap.
///
/// Failures (e.g. tight `RLIMIT_MEMLOCK` in unprivileged containers) do not crash
/// key derivation; memory is still zeroized on drop.
#[cfg(unix)]
pub fn lock_bytes(slice: &[u8]) {
    if slice.is_empty() {
        return;
    }
    // SAFETY: `slice.as_ptr()` is valid for `slice.len()` bytes for this synchronous OS call.
    unsafe {
        let _ = libc::mlock(slice.as_ptr().cast(), slice.len());
    }
}

#[cfg(not(unix))]
pub fn lock_bytes(_slice: &[u8]) {}

/// Unlocks previously mlocked memory pages. Caller should wipe contents before unlocking.
#[cfg(unix)]
pub fn unlock_bytes(slice: &[u8]) {
    if slice.is_empty() {
        return;
    }
    // SAFETY: `slice.as_ptr()` is valid for `slice.len()` bytes for this synchronous OS call.
    unsafe {
        let _ = libc::munlock(slice.as_ptr().cast(), slice.len());
    }
}

#[cfg(not(unix))]
pub fn unlock_bytes(_slice: &[u8]) {}

/// Disables OS core dumps and ptrace memory inspection where supported.
#[cfg(unix)]
pub fn harden_process_memory() {
    // SAFETY: Setting `RLIMIT_CORE` to 0 disables core dump generation cleanly.
    unsafe {
        let limit = libc::rlimit {
            rlim_cur: 0,
            rlim_max: 0,
        };
        let _ = libc::setrlimit(libc::RLIMIT_CORE, &limit);
    }

    #[cfg(target_os = "linux")]
    // SAFETY: Setting `PR_SET_DUMPABLE` to 0 blocks non-root ptrace and core dumps on Linux.
    unsafe {
        let _ = libc::prctl(libc::PR_SET_DUMPABLE, 0, 0, 0, 0);
    }
}

#[cfg(not(unix))]
pub fn harden_process_memory() {}
