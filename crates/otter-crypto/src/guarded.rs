//! `libsodium`-style guard-paged, mlocked, core-dump-excluded secret container (`GuardedSecret`).

#[cfg(all(unix, not(miri)))]
use std::sync::OnceLock;
use std::{
    fmt,
    sync::{Mutex, MutexGuard, PoisonError},
};
#[cfg(all(unix, not(miri)))]
use std::{
    ptr::{self, NonNull},
    sync::atomic::{compiler_fence, Ordering},
};

use zeroize::Zeroize;

use crate::error::CryptoError;
#[cfg(all(unix, not(miri)))]
use crate::fault::{self, FaultPoint};

/// Locks `mutex`, recovering the guard if a previous holder panicked while touching the
/// protected page. `GuardedSecret` reseals the page through an RAII guard before unwinding,
/// so the invariant protected by the mutex still holds and poisoning must not brick the
/// secret for the rest of the process lifetime.
pub(crate) fn lock_ignore_poison<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}

#[cfg(all(unix, not(miri)))]
pub(crate) fn os_page_size() -> Result<usize, CryptoError> {
    static PAGE_SIZE: OnceLock<usize> = OnceLock::new();
    if let Some(&ps) = PAGE_SIZE.get() {
        return Ok(ps);
    }
    // SAFETY: Querying system page size has no memory safety preconditions.
    let raw_ps = unsafe { libc::sysconf(libc::_SC_PAGESIZE) };
    if raw_ps <= 0 {
        return Err(CryptoError::OperationFailed);
    }
    let page_size = raw_ps as usize;
    let _ = PAGE_SIZE.set(page_size);
    Ok(page_size)
}

/// Secret bytes held in an OS-protected memory page flanked by `PROT_NONE` guard pages.
///
/// At rest the secret page stays `PROT_NONE` (unreadable and unwritable even inside the
/// same process). Calling [`GuardedSecret::expose_read`] briefly marks the page `PROT_READ`
/// inside a mutex + panic-safe RAII guard and immediately restores `PROT_NONE` on exit.
pub struct GuardedSecret<const N: usize> {
    #[cfg(all(unix, not(miri)))]
    base: NonNull<u8>,
    #[cfg(all(unix, not(miri)))]
    secret_ptr: NonNull<u8>,
    #[cfg(all(unix, not(miri)))]
    total_len: usize,
    #[cfg(all(unix, not(miri)))]
    access_lock: Mutex<()>,
    #[cfg(any(not(unix), miri))]
    fallback: Mutex<[u8; N]>,
}

// SAFETY: `GuardedSecret` owns its isolated anonymous `mmap` region and serializes all
// `mprotect` state transitions through `access_lock`.
unsafe impl<const N: usize> Send for GuardedSecret<N> {}
// SAFETY: Concurrent callers serialize through `access_lock` before reading the protected page.
unsafe impl<const N: usize> Sync for GuardedSecret<N> {}

impl<const N: usize> fmt::Debug for GuardedSecret<N> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("GuardedSecret([REDACTED])")
    }
}

impl<const N: usize> GuardedSecret<N> {
    /// Allocates a guarded page for `N` secret bytes, copies `secret` into it, wipes `secret`
    /// unconditionally (even on error), and seals the page to `PROT_NONE`.
    pub fn new(secret: &mut [u8; N]) -> Result<Self, CryptoError> {
        if N == 0 {
            return Err(CryptoError::InvalidInput);
        }
        #[cfg(all(unix, not(miri)))]
        {
            let res = Self::new_unix(secret);
            secret.zeroize();
            res
        }
        #[cfg(any(not(unix), miri))]
        {
            let copy = *secret;
            secret.zeroize();
            Ok(Self {
                fallback: Mutex::new(copy),
            })
        }
    }

    #[cfg(all(unix, not(miri)))]
    fn new_unix(secret: &mut [u8; N]) -> Result<Self, CryptoError> {
        let page_size = os_page_size()?;
        if N == 0 || N > page_size {
            return Err(CryptoError::InvalidInput);
        }

        let total_len = page_size
            .checked_mul(3)
            .ok_or(CryptoError::OperationFailed)?;

        if fault::should_fail(FaultPoint::Mmap) {
            return Err(CryptoError::OperationFailed);
        }
        // SAFETY: Allocates 3 anonymous private pages initially set to PROT_NONE (guard | secret | guard).
        let base_raw = unsafe {
            libc::mmap(
                ptr::null_mut(),
                total_len,
                libc::PROT_NONE,
                libc::MAP_PRIVATE | libc::MAP_ANONYMOUS,
                -1,
                0,
            )
        };
        if base_raw == libc::MAP_FAILED {
            return Err(CryptoError::OperationFailed);
        }
        let base = NonNull::new(base_raw.cast::<u8>()).ok_or(CryptoError::OperationFailed)?;

        // SAFETY: `base` points to `3 * page_size` bytes; `base.as_ptr().add(page_size)` is the middle page.
        let secret_raw = unsafe { base.as_ptr().add(page_size) };
        let secret_ptr = NonNull::new(secret_raw).ok_or(CryptoError::OperationFailed)?;

        // SAFETY: Enable RW on middle page only, apply hardening flags, copy secret, wipe input, then seal PROT_NONE.
        let setup_ok = unsafe {
            let writable = !fault::should_fail(FaultPoint::MprotectSetup)
                && libc::mprotect(
                    secret_ptr.as_ptr().cast(),
                    page_size,
                    libc::PROT_READ | libc::PROT_WRITE,
                ) == 0;
            if !writable {
                false
            } else {
                if !fault::should_fail(FaultPoint::Mlock) {
                    let _ = libc::mlock(secret_ptr.as_ptr().cast(), page_size);
                }
                #[cfg(target_os = "linux")]
                {
                    let _ =
                        libc::madvise(secret_ptr.as_ptr().cast(), page_size, libc::MADV_DONTDUMP);
                    let _ =
                        libc::madvise(secret_ptr.as_ptr().cast(), page_size, libc::MADV_WIPEONFORK);
                }
                ptr::copy_nonoverlapping(secret.as_ptr(), secret_ptr.as_ptr(), N);
                secret.zeroize();
                let sealed = !fault::should_fail(FaultPoint::MprotectSeal)
                    && libc::mprotect(secret_ptr.as_ptr().cast(), page_size, libc::PROT_NONE) == 0;
                if sealed {
                    true
                } else {
                    for i in 0..N {
                        ptr::write_volatile(secret_ptr.as_ptr().add(i), 0);
                    }
                    compiler_fence(Ordering::SeqCst);
                    let _ = libc::munlock(secret_ptr.as_ptr().cast(), page_size);
                    false
                }
            }
        };

        if !setup_ok {
            // SAFETY: Roll back mmap region on setup failure after wiping middle page if reachable.
            unsafe {
                let _ = libc::munmap(base.as_ptr().cast(), total_len);
            }
            return Err(CryptoError::OperationFailed);
        }

        Ok(Self {
            base,
            secret_ptr,
            total_len,
            access_lock: Mutex::new(()),
        })
    }

    /// Briefly maps the secret page `PROT_READ` for `f`, then restores `PROT_NONE` even on panic.
    pub fn expose_read<R>(&self, f: impl FnOnce(&[u8; N]) -> R) -> Result<R, CryptoError> {
        #[cfg(all(unix, not(miri)))]
        {
            let _guard = lock_ignore_poison(&self.access_lock);
            let page_size = self.total_len / 3;
            // SAFETY: Protected by `access_lock`; middle page is valid for `page_size` bytes.
            let ok = unsafe {
                !fault::should_fail(FaultPoint::MprotectRead)
                    && libc::mprotect(self.secret_ptr.as_ptr().cast(), page_size, libc::PROT_READ)
                        == 0
            };
            if !ok {
                return Err(CryptoError::OperationFailed);
            }
            let _reseal = ResealGuard {
                ptr: self.secret_ptr.as_ptr(),
                len: page_size,
            };
            // SAFETY: Middle page is currently `PROT_READ` and holds initialized `[u8; N]`.
            let slice_ref = unsafe { &*self.secret_ptr.as_ptr().cast::<[u8; N]>() };
            Ok(f(slice_ref))
        }
        #[cfg(any(not(unix), miri))]
        {
            let guard = lock_ignore_poison(&self.fallback);
            Ok(f(&guard))
        }
    }
}

#[cfg(all(unix, not(miri)))]
struct ResealGuard {
    ptr: *mut u8,
    len: usize,
}

#[cfg(all(unix, not(miri)))]
impl Drop for ResealGuard {
    fn drop(&mut self) {
        // SAFETY: Always restores `PROT_NONE` on scope exit or panic unwind.
        let resealed = unsafe { libc::mprotect(self.ptr.cast(), self.len, libc::PROT_NONE) == 0 };
        if !resealed {
            // Fail closed: if the kernel refuses to re-seal a secret page, continuing with
            // the page readable violates the core invariant. Aborting is the only safe option.
            // SAFETY: `abort` is an async-signal-safe process termination primitive.
            unsafe { libc::abort() };
        }
    }
}

impl<const N: usize> Drop for GuardedSecret<N> {
    fn drop(&mut self) {
        #[cfg(all(unix, not(miri)))]
        {
            let page_size = self.total_len / 3;
            // SAFETY: Unprotects the secret page when possible, volatile-zeroizes it, then
            // munlocks and unmaps guard+secret pages. If re-protection fails, skip the writes
            // (they would fault) and still unmap the region; no readable mapping survives.
            unsafe {
                let writable = libc::mprotect(
                    self.secret_ptr.as_ptr().cast(),
                    page_size,
                    libc::PROT_READ | libc::PROT_WRITE,
                ) == 0;
                if writable {
                    for i in 0..N {
                        ptr::write_volatile(self.secret_ptr.as_ptr().add(i), 0);
                    }
                    compiler_fence(Ordering::SeqCst);
                }
                let _ = libc::munlock(self.secret_ptr.as_ptr().cast(), page_size);
                let _ = libc::munmap(self.base.as_ptr().cast(), self.total_len);
            }
        }
        #[cfg(any(not(unix), miri))]
        {
            lock_ignore_poison(&self.fallback).zeroize();
        }
    }
}
