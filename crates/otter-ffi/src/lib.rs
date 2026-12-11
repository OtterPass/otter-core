//! Foreign-function interface (UniFFI) entrypoints exposing `otter-core` to Kotlin and Swift clients.

#![cfg_attr(
    not(test),
    deny(clippy::unwrap_used, clippy::expect_used, clippy::panic)
)]
#![forbid(unsafe_code)]
#![deny(unsafe_op_in_unsafe_fn)]
#![warn(missing_debug_implementations)]

pub use otter_crypto::DEFAULT_PBKDF2_ITERATIONS;
