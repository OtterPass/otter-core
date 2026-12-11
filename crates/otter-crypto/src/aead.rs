//! Authenticated encryption (`AES-256-GCM`), zero-alloc in-place sealing, and CMT-4 Key-Committing `KC-AES-256-GCM`.

use ring::{
    aead::{Aad, LessSafeKey, Nonce, UnboundKey, AES_256_GCM},
    rand::{SecureRandom, SystemRandom},
};
use zeroize::Zeroizing;

use crate::{error::CryptoError, kdf::DerivedKey, memory::ct_eq};

pub const NONCE_LEN: usize = 12;
pub const COMMITMENT_LEN: usize = 32;
const GCM_TAG_LEN: usize = 16;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SealedBox {
    pub nonce: [u8; NONCE_LEN],
    pub ciphertext: Vec<u8>,
}

/// CMT-4 key-committing `AES-256-GCM` box immune to Invisible Salamanders multi-key ciphertext attacks.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CommittedSealedBox {
    pub nonce: [u8; NONCE_LEN],
    pub commitment: [u8; COMMITMENT_LEN],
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
    let mut buffer = plaintext.to_vec();
    seal_aes256_gcm_in_place_with_nonce(key, &mut buffer, aad, nonce_bytes)?;
    Ok(SealedBox {
        nonce: nonce_bytes,
        ciphertext: buffer,
    })
}

/// Encrypts `in_out` in-place (appending the 16-byte GCM tag), avoiding intermediate allocations.
pub fn seal_aes256_gcm_in_place(
    key: &DerivedKey,
    in_out: &mut Vec<u8>,
    aad: &[u8],
) -> Result<[u8; NONCE_LEN], CryptoError> {
    let mut nonce_bytes = [0u8; NONCE_LEN];
    SystemRandom::new()
        .fill(&mut nonce_bytes)
        .map_err(|_| CryptoError::OperationFailed)?;
    seal_aes256_gcm_in_place_with_nonce(key, in_out, aad, nonce_bytes)?;
    Ok(nonce_bytes)
}

fn seal_aes256_gcm_in_place_with_nonce(
    key: &DerivedKey,
    in_out: &mut Vec<u8>,
    aad: &[u8],
    nonce_bytes: [u8; NONCE_LEN],
) -> Result<(), CryptoError> {
    if aad.is_empty() {
        return Err(CryptoError::InvalidInput);
    }
    key.expose_read(|key_bytes| {
        let unbound =
            UnboundKey::new(&AES_256_GCM, key_bytes).map_err(|_| CryptoError::InvalidInput)?;
        let sealing_key = LessSafeKey::new(unbound);
        sealing_key
            .seal_in_place_append_tag(
                Nonce::assume_unique_for_key(nonce_bytes),
                Aad::from(aad),
                in_out,
            )
            .map_err(|_| CryptoError::OperationFailed)
    })?
}

/// Decrypts and verifies `sealed` against `aad` in constant time inside `ring`.
pub fn open_aes256_gcm(
    key: &DerivedKey,
    sealed: &SealedBox,
    aad: &[u8],
) -> Result<Zeroizing<Vec<u8>>, CryptoError> {
    let mut buffer = sealed.ciphertext.clone();
    open_aes256_gcm_in_place(key, &mut buffer, sealed.nonce, aad)?;
    Ok(Zeroizing::new(buffer))
}

/// Decrypts `in_out` in place over a caller-managed scratch buffer, truncating to exact plaintext length.
pub fn open_aes256_gcm_in_place(
    key: &DerivedKey,
    in_out: &mut Vec<u8>,
    nonce_bytes: [u8; NONCE_LEN],
    aad: &[u8],
) -> Result<(), CryptoError> {
    if aad.is_empty() {
        return Err(CryptoError::InvalidInput);
    }
    let pt_len = key.expose_read(|key_bytes| {
        let unbound =
            UnboundKey::new(&AES_256_GCM, key_bytes).map_err(|_| CryptoError::InvalidInput)?;
        let opening_key = LessSafeKey::new(unbound);
        let pt = opening_key
            .open_in_place(
                Nonce::assume_unique_for_key(nonce_bytes),
                Aad::from(aad),
                in_out,
            )
            .map_err(|_| CryptoError::OperationFailed)?;
        Ok::<_, CryptoError>(pt.len())
    })??;
    in_out.truncate(pt_len);
    Ok(())
}

/// Full CMT-4 key-committing `KC-AES-256-GCM` binding `(key, nonce, aad, gcm_tag)` via keyed `BLAKE3`.
pub fn seal_kc_aes256_gcm(
    key: &DerivedKey,
    plaintext: &[u8],
    aad: &[u8],
) -> Result<CommittedSealedBox, CryptoError> {
    if aad.is_empty() {
        return Err(CryptoError::InvalidInput);
    }
    let sealed = seal_aes256_gcm(key, plaintext, aad)?;
    let tag_start = sealed
        .ciphertext
        .len()
        .checked_sub(GCM_TAG_LEN)
        .ok_or(CryptoError::OperationFailed)?;
    let gcm_tag = &sealed.ciphertext[tag_start..];
    let commitment = compute_cmt4_commitment(key, sealed.nonce, aad, gcm_tag)?;
    Ok(CommittedSealedBox {
        nonce: sealed.nonce,
        commitment,
        ciphertext: sealed.ciphertext,
    })
}

/// Verifies full CMT-4 key commitment in constant time before decrypting `KC-AES-256-GCM`.
pub fn open_kc_aes256_gcm(
    key: &DerivedKey,
    box_kc: &CommittedSealedBox,
    aad: &[u8],
) -> Result<Zeroizing<Vec<u8>>, CryptoError> {
    if aad.is_empty() || box_kc.ciphertext.len() < GCM_TAG_LEN {
        return Err(CryptoError::InvalidInput);
    }
    let gcm_tag = &box_kc.ciphertext[box_kc.ciphertext.len() - GCM_TAG_LEN..];
    let expected = compute_cmt4_commitment(key, box_kc.nonce, aad, gcm_tag)?;
    if !ct_eq(&expected, &box_kc.commitment) {
        return Err(CryptoError::OperationFailed);
    }
    let mut buffer = box_kc.ciphertext.clone();
    open_aes256_gcm_in_place(key, &mut buffer, box_kc.nonce, aad)?;
    Ok(Zeroizing::new(buffer))
}

#[inline]
fn compute_cmt4_commitment(
    key: &DerivedKey,
    nonce: [u8; NONCE_LEN],
    aad: &[u8],
    gcm_tag: &[u8],
) -> Result<[u8; COMMITMENT_LEN], CryptoError> {
    key.expose_read(|kb| {
        let mut hasher = blake3::Hasher::new_keyed(kb);
        hasher.update(b"otter:kc:");
        hasher.update(&nonce);
        hasher.update(&(aad.len() as u32).to_be_bytes());
        hasher.update(aad);
        hasher.update(gcm_tag);
        *hasher.finalize().as_bytes()
    })
}
