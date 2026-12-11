//! Authenticated encryption (`AES-256-GCM`) via `ring` with mandatory domain-separated AAD.

use ring::{
    aead::{Aad, LessSafeKey, Nonce, UnboundKey, AES_256_GCM},
    rand::{SecureRandom, SystemRandom},
};
use zeroize::Zeroizing;

use crate::{error::CryptoError, kdf::DerivedKey};

pub const NONCE_LEN: usize = 12;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SealedBox {
    pub nonce: [u8; NONCE_LEN],
    pub ciphertext: Vec<u8>,
}

/// Encrypts `plaintext` with a fresh 96-bit CSPRNG nonce and authenticated `aad`.
pub fn seal_aes256_gcm(
    key: &DerivedKey,
    plaintext: &[u8],
    aad: &[u8],
) -> Result<SealedBox, CryptoError> {
    let mut nonce_bytes = [0u8; NONCE_LEN];
    SystemRandom::new()
        .fill(&mut nonce_bytes)
        .map_err(|_| CryptoError::OperationFailed)?;
    seal_aes256_gcm_with_nonce(key, plaintext, aad, nonce_bytes)
}

/// Deterministic-nonce encryption used internally and for cross-platform vector verification.
pub fn seal_aes256_gcm_with_nonce(
    key: &DerivedKey,
    plaintext: &[u8],
    aad: &[u8],
    nonce_bytes: [u8; NONCE_LEN],
) -> Result<SealedBox, CryptoError> {
    if aad.is_empty() {
        return Err(CryptoError::InvalidInput);
    }
    let unbound =
        UnboundKey::new(&AES_256_GCM, key.as_bytes()).map_err(|_| CryptoError::InvalidInput)?;
    let sealing_key = LessSafeKey::new(unbound);

    let mut buffer = plaintext.to_vec();
    sealing_key
        .seal_in_place_append_tag(
            Nonce::assume_unique_for_key(nonce_bytes),
            Aad::from(aad),
            &mut buffer,
        )
        .map_err(|_| CryptoError::OperationFailed)?;

    Ok(SealedBox {
        nonce: nonce_bytes,
        ciphertext: buffer,
    })
}

/// Decrypts and verifies `sealed` against `aad` in constant time inside `ring`.
pub fn open_aes256_gcm(
    key: &DerivedKey,
    sealed: &SealedBox,
    aad: &[u8],
) -> Result<Zeroizing<Vec<u8>>, CryptoError> {
    if aad.is_empty() {
        return Err(CryptoError::InvalidInput);
    }
    let unbound =
        UnboundKey::new(&AES_256_GCM, key.as_bytes()).map_err(|_| CryptoError::InvalidInput)?;
    let opening_key = LessSafeKey::new(unbound);

    let mut buffer = sealed.ciphertext.clone();
    let plaintext = opening_key
        .open_in_place(
            Nonce::assume_unique_for_key(sealed.nonce),
            Aad::from(aad),
            &mut buffer,
        )
        .map_err(|_| CryptoError::OperationFailed)?;

    let len = plaintext.len();
    buffer.truncate(len);
    Ok(Zeroizing::new(buffer))
}
