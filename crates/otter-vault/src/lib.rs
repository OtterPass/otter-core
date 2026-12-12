//! Vault item domain models, encrypted envelopes, and bounded history.

#![cfg_attr(
    not(test),
    deny(clippy::unwrap_used, clippy::expect_used, clippy::panic)
)]
#![forbid(unsafe_code)]
#![deny(unsafe_op_in_unsafe_fn)]
#![warn(missing_debug_implementations)]

mod envelope;
mod error;
mod item;
mod secret;

pub use envelope::{ItemEnvelope, ItemMetadata};
pub use error::VaultError;
pub use item::*;
pub use secret::{SecretBytes, SecretString};

pub use otter_crypto::CryptoError;
