//! Process and RAM hardening utilities (page-isolated mlocked buffers, core-dump suppression, constant-time equality).

#[cfg(unix)]
use std::{
    ptr::{self, NonNull},
    slice,
    sync::atomic::{compiler_fence, Ordering},
};

use subtle::ConstantTimeEq;

use crate::error::CryptoError;
#[cfg(unix)]
use crate::guarded::os_page_size;

/// Returns `true` if `a` and `b` are equal in constant time.
pub fn ct_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    a.ct_eq(b).into()
}

pub(crate) struct LockedPageBuf {
    #[cfg(unix)]
    ptr: NonNull<u8>,
    #[cfg(unix)]
    alloc_len: usize,
    #[cfg(unix)]
    len: usize,
    #[cfg(not(unix))]
    buf: zeroize::Zeroizing<Vec<u8>>,
}

impl LockedPageBuf {
    pub(crate) fn new_zeroed(len: usize) -> Result<Self, CryptoError> {
        if len == 0 {
            return Err(CryptoError::InvalidInput);
        }
        #[cfg(unix)]
        {
            let page_size = os_page_size()?;
            let rem = len % page_size;
            let alloc_len = if rem == 0 {
                len
            } else {
                len.checked_add(page_size - rem)
                    .ok_or(CryptoError::InvalidInput)?
            };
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
                let _ = libc::mlock(ptr.as_ptr().cast(), alloc_len);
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
        #[cfg(not(unix))]
        {
            Ok(Self {
                buf: zeroize::Zeroizing::new(vec![0u8; len]),
            })
        }
    }

    pub(crate) fn as_slice(&self) -> &[u8] {
        #[cfg(unix)]
        // SAFETY: `ptr` points to `len <= alloc_len` initialized readable bytes owned by `self`.
        unsafe {
            slice::from_raw_parts(self.ptr.as_ptr(), self.len)
        }
        #[cfg(not(unix))]
        {
            &self.buf
        }
    }

    pub(crate) fn as_mut_slice(&mut self) -> &mut [u8] {
        #[cfg(unix)]
        // SAFETY: Exclusive `&mut self` guarantees no aliasing over `[ptr, ptr + len)`.
        unsafe {
            slice::from_raw_parts_mut(self.ptr.as_ptr(), self.len)
        }
        #[cfg(not(unix))]
        {
            &mut self.buf
        }
    }
}

impl Drop for LockedPageBuf {
    fn drop(&mut self) {
        #[cfg(unix)]
        // SAFETY: Volatile zeroization precedes `munlock` + `munmap` over dedicated private pages.
        unsafe {
            for i in 0..self.len {
                ptr::write_volatile(self.ptr.as_ptr().add(i), 0);
            }
            compiler_fence(Ordering::SeqCst);
            let _ = libc::munlock(self.ptr.as_ptr().cast(), self.alloc_len);
            let _ = libc::munmap(self.ptr.as_ptr().cast(), self.alloc_len);
        }
    }
}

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
