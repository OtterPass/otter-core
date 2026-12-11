//! Process and RAM hardening utilities (page-isolated mlocked buffers, core-dump suppression, constant-time equality).

#[cfg(all(unix, not(miri)))]
use std::{
    ptr::{self, NonNull},
    slice,
    sync::atomic::{compiler_fence, Ordering},
};

use subtle::ConstantTimeEq;

use crate::error::CryptoError;
#[cfg(all(unix, not(miri)))]
use crate::{
    fault::{self, FaultPoint},
    guarded::os_page_size,
};

/// Returns `true` if `a` and `b` are equal in constant time.
pub fn ct_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    a.ct_eq(b).into()
}

pub(crate) struct LockedPageBuf {
    #[cfg(all(unix, not(miri)))]
    ptr: NonNull<u8>,
    #[cfg(all(unix, not(miri)))]
    alloc_len: usize,
    #[cfg(all(unix, not(miri)))]
    len: usize,
    #[cfg(any(not(unix), miri))]
    buf: zeroize::Zeroizing<Vec<u8>>,
}

impl LockedPageBuf {
    pub(crate) fn new_zeroed(len: usize) -> Result<Self, CryptoError> {
        if len == 0 {
            return Err(CryptoError::InvalidInput);
        }
        #[cfg(all(unix, not(miri)))]
        {
            let page_size = os_page_size()?;
            let rem = len % page_size;
            let alloc_len = if rem == 0 {
                len
            } else {
                len.checked_add(page_size - rem)
                    .ok_or(CryptoError::InvalidInput)?
            };
            if fault::should_fail(FaultPoint::Mmap) {
                return Err(CryptoError::OperationFailed);
            }
            // SAFETY: Allocates page-aligned anonymous RW pages isolated from general heap/stack allocators.
            let raw = unsafe {
                libc::mmap(
                    ptr::null_mut(),
                    alloc_len,
                    libc::PROT_READ | libc::PROT_WRITE,
                    libc::MAP_PRIVATE | libc::MAP_ANONYMOUS,
                    -1,
                    0,
                )
            };
            if raw == libc::MAP_FAILED {
                return Err(CryptoError::OperationFailed);
            }
            let ptr = NonNull::new(raw.cast::<u8>()).ok_or(CryptoError::OperationFailed)?;
            // SAFETY: `ptr` owns `alloc_len` page-aligned bytes exclusively; mlock/madvise never touch neighboring allocations.
            unsafe {
                if !fault::should_fail(FaultPoint::Mlock) {
                    let _ = libc::mlock(ptr.as_ptr().cast(), alloc_len);
                }
                #[cfg(target_os = "linux")]
                {
                    let _ = libc::madvise(ptr.as_ptr().cast(), alloc_len, libc::MADV_DONTDUMP);
                    let _ = libc::madvise(ptr.as_ptr().cast(), alloc_len, libc::MADV_WIPEONFORK);
                }
            }
            Ok(Self {
                ptr,
                alloc_len,
                len,
            })
        }
        #[cfg(any(not(unix), miri))]
        {
            Ok(Self {
                buf: zeroize::Zeroizing::new(vec![0u8; len]),
            })
        }
    }

    pub(crate) fn as_slice(&self) -> &[u8] {
        #[cfg(all(unix, not(miri)))]
        // SAFETY: `ptr` points to `len <= alloc_len` initialized readable bytes owned by `self`.
        unsafe {
            slice::from_raw_parts(self.ptr.as_ptr(), self.len)
        }
        #[cfg(any(not(unix), miri))]
        {
            &self.buf
        }
    }

    pub(crate) fn as_mut_slice(&mut self) -> &mut [u8] {
        #[cfg(all(unix, not(miri)))]
        // SAFETY: Exclusive `&mut self` guarantees no aliasing over `[ptr, ptr + len)`.
        unsafe {
            slice::from_raw_parts_mut(self.ptr.as_ptr(), self.len)
        }
        #[cfg(any(not(unix), miri))]
        {
            &mut self.buf
        }
    }
}

impl Drop for LockedPageBuf {
    fn drop(&mut self) {
        #[cfg(all(unix, not(miri)))]
        // SAFETY: Volatile zeroization precedes `munlock` + `munmap` over dedicated private pages.
        unsafe {
            for i in 0..self.len {
                ptr::write_volatile(self.ptr.as_ptr().add(i), 0);
            }
            compiler_fence(Ordering::SeqCst);
            let _ = libc::munlock(self.ptr.as_ptr().cast(), self.alloc_len);
            let _ = libc::munmap(self.ptr.as_ptr().cast(), self.alloc_len);
        }
        #[cfg(any(not(unix), miri))]
        {
            use zeroize::Zeroize;
            self.buf.zeroize();
        }
    }
}

/// Disables OS core dumps and ptrace memory inspection where supported.
#[cfg(all(unix, not(miri)))]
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

#[cfg(any(not(unix), miri))]
pub fn harden_process_memory() {}
