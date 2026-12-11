# Unsafe Code Inventory

`otter-core` is a memory-safety-critical workspace. The non-cryptographic crates
(`otter-vault`, `otter-storage`, `otter-sync-client`, `otter-ffi`) currently
`forbid(unsafe_code)`. All `unsafe` blocks live in `otter-crypto`, and every block is
required by CI to carry a `SAFETY:` comment (`clippy::undocumented_unsafe_blocks` is
denied at workspace level).

This document is the human-readable counterpart to those comments: it states the
invariants each module relies on and what must be true for the code to remain sound.

## `guarded.rs` — `GuardedSecret`

**Layout.** A single anonymous `mmap` of exactly `3 * page_size` bytes:

```
[ PROT_NONE guard ][ PROT_READ|WRITE secret page ][ PROT_NONE guard ]
```

`base` is the start of the mapping; `secret_ptr = base + page_size`; `total_len =
3 * page_size`. `N` satisfies `0 < N <= page_size`.

**Invariants.**

1. The mapping is private, anonymous, and owned exclusively by one `GuardedSecret`.
   No pointer outside the struct aliases it.
2. At rest the secret page is `PROT_NONE`. The only window in which it is readable is
   inside `expose_read`, which:
   - takes `access_lock` (poison-recovering: a panic inside the read window must not
     permanently brick the secret),
   - calls `mprotect(PROT_READ)`,
   - installs `ResealGuard`, whose `Drop` restores `PROT_NONE` on normal return and
     during unwinding,
   - creates `&[u8; N]` over the middle page.
3. `N <= page_size` guarantees the slice cannot cross into a guard page. `N > 0`
   guarantees the slice is non-empty.
4. `Drop` re-enables `PROT_READ|PROT_WRITE`, performs volatile zeroization, emits a
   `SeqCst` compiler fence, `munlock`s, then `munmap`s the entire mapping.
5. `mlock`/`madvise` are best-effort: the secret must remain correct when the OS
   refuses to lock or exclude the page. The guard pages and `PROT_NONE` state are the
   primary protection.
6. The non-Unix and Miri paths use `Mutex<[u8; N]>`. Miri cannot model `mmap`, so this
   fallback is what allows the state machine and poison recovery to be interpreted.

**Failure paths.** If `mprotect` for setup fails, or sealing back to `PROT_NONE`
fails after the copy, the middle page is volatile-zeroized while still writable and
the mapping is unmapped before returning `OperationFailed`. If `munmap` itself fails
the OS retains the mapping; we cannot do better from userspace, and no secret remains
readable at rest.

## `memory.rs` — `LockedPageBuf`

**Invariants.**

1. `alloc_len` is `len` rounded up to a page boundary; the `mmap` owns exactly that
   range and nothing else.
2. `as_slice`/`as_mut_slice` expose only `len` bytes, which are initialized by
   `new_zeroed`/callers. `&mut self` guarantees no aliasing for the mutable view.
3. `Drop` volatile-zeroizes `len` bytes, fences, `munlock`s `alloc_len`, and
   `munmap`s `alloc_len`.

`harden_process_memory` calls `setrlimit(RLIMIT_CORE, 0)` and, on Linux,
`prctl(PR_SET_DUMPABLE, 0)`. Both are process-wide, idempotent, and intentionally
best-effort.

## `secret_key.rs` / `shamir.rs` — stack formatting

`Ot1StackBuf::as_str` and `Ot1sStackBuf::as_str` use
`str::from_utf8_unchecked`. **Invariant:** the fixed-size buffers are written only by
the formatting loops in the same modules, from `CROCKFORD_ALPHABET` (ASCII), `b'-'`,
and the ASCII literals `OT1-` / `OT1S-`. No external byte can reach the buffer before
`as_str`. Any future formatting change must preserve this invariant or switch to
`from_utf8` with an explicit error path.

## `tests/crypto_vectors.rs` — fork test

The `MADV_WIPEONFORK` test calls `fork` directly with no other threads guaranteed to
be quiet, and the child calls only `expose_read` and `_exit`. This is test-only code;
it is gated to Linux and excluded from Miri. `libc::waitpid` is called on the known
direct child PID.

## Rules for new unsafe code

1. Prefer safe abstractions; if `unsafe` is required, isolate it in a module with a
   documented invariant.
2. Every block needs a `SAFETY:` comment that names the invariant, not the operation.
3. Add the block to this document and to a Miri/sanitizer test where feasible.
4. Never add `unsafe` to the four crates that currently forbid it without an
   explicit design review and a spec update.
