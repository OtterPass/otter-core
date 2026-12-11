//! Two-Secret Key Derivation (2SKD) and AEAD primitives per `OtterPass/specs/01-cryptography.md`.

use aes_gcm::{
    aead::{Aead, KeyInit, Payload},
    Aes256Gcm, Nonce,
};
use hkdf::Hkdf;
use hmac::Hmac;
use pbkdf2::pbkdf2_hmac;
use rand_core::{OsRng, RngCore};
use sha2::Sha256;
use thiserror::Error;
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

pub const DEFAULT_PBKDF2_ITERATIONS: u32 = 650_000;
pub const MIN_PBKDF2_ITERATIONS: u32 = 600_000;
pub const SALT_LEN: usize = 16;
pub const SECRET_KEY_LEN: usize = 16;
pub const KEY_LEN: usize = 32;
pub const NONCE_LEN: usize = 12;

#[derive(Debug, Error, PartialEq, Eq)]
pub enum CryptoError {
    #[error("invalid cryptographic input")]
    InvalidInput,
    #[error("cryptographic operation failed")]
    OperationFailed,
}

#[derive(Clone, Zeroize, ZeroizeOnDrop)]
pub struct SecretKey([u8; SECRET_KEY_LEN]);

impl SecretKey {
    pub fn generate() -> Self {
        let mut bytes = [0u8; SECRET_KEY_LEN];
        OsRng.fill_bytes(&mut bytes);
        Self(bytes)
    }

    pub fn from_bytes(bytes: [u8; SECRET_KEY_LEN]) -> Self {
        Self(bytes)
    }

    pub fn as_bytes(&self) -> &[u8; SECRET_KEY_LEN] {
        &self.0
    }
}

#[derive(Clone, Zeroize, ZeroizeOnDrop)]
pub struct DerivedKey([u8; KEY_LEN]);

impl DerivedKey {
    pub fn as_bytes(&self) -> &[u8; KEY_LEN] {
        &self.0
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct KdfConfig {
    pub iterations: u32,
}

impl Default for KdfConfig {
    fn default() -> Self {
        Self {
            iterations: DEFAULT_PBKDF2_ITERATIONS,
        }
    }
}

/// Derives a 256-bit KEK using 2SKD (`PBKDF2-HMAC-SHA256(password)` + `HKDF(secret_key)`).
pub fn derive_kek_2skd(
    password: &[u8],
    secret_key: &SecretKey,
    kdf_salt: &[u8],
    vault_id: &[u8],
    keyslot_id: &[u8],
    config: KdfConfig,
) -> Result<DerivedKey, CryptoError> {
    if password.is_empty()
        || kdf_salt.len() != SALT_LEN
        || config.iterations < MIN_PBKDF2_ITERATIONS
    {
        return Err(CryptoError::InvalidInput);
    }

    let mut k_pw = Zeroizing::new([0u8; KEY_LEN]);
    pbkdf2_hmac::<Sha256>(password, kdf_salt, config.iterations, k_pw.as_mut());

    let mut sk_salt = Zeroizing::new(Vec::with_capacity(vault_id.len() + keyslot_id.len()));
    sk_salt.extend_from_slice(vault_id);
    sk_salt.extend_from_slice(keyslot_id);

    let mut k_sk = Zeroizing::new([0u8; KEY_LEN]);
    let hk_sk = Hkdf::<Sha256>::new(Some(&sk_salt), secret_key.as_bytes());
    hk_sk
        .expand(b"otterpass-v2-secret-key-v1", k_sk.as_mut())
        .map_err(|_| CryptoError::OperationFailed)?;

    let mut combined = Zeroizing::new([0u8; KEY_LEN]);
    for i in 0..KEY_LEN {
        combined[i] = k_pw[i] ^ k_sk[i];
    }

    let mut kek = [0u8; KEY_LEN];
    let hk_kek = Hkdf::<Sha256>::new(Some(kdf_salt), combined.as_ref());
    hk_kek
        .expand(b"otterpass-v2-kek-v1", &mut kek)
        .map_err(|_| CryptoError::OperationFailed)?;

    let _ = Hmac::<Sha256>::new_from_slice; // keep hmac linkage explicit for pbkdf2
    Ok(DerivedKey(kek))
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SealedBox {
    pub nonce: [u8; NONCE_LEN],
    pub ciphertext: Vec<u8>,
}

pub fn seal_aes256_gcm(
    key: &DerivedKey,
    plaintext: &[u8],
    aad: &[u8],
) -> Result<SealedBox, CryptoError> {
    let cipher =
        Aes256Gcm::new_from_slice(key.as_bytes()).map_err(|_| CryptoError::InvalidInput)?;
    let mut nonce_bytes = [0u8; NONCE_LEN];
    OsRng.fill_bytes(&mut nonce_bytes);
    let nonce = Nonce::from_slice(&nonce_bytes);
    let ciphertext = cipher
        .encrypt(
            nonce,
            Payload {
                msg: plaintext,
                aad,
            },
        )
        .map_err(|_| CryptoError::OperationFailed)?;
    Ok(SealedBox {
        nonce: nonce_bytes,
        ciphertext,
    })
}

pub fn open_aes256_gcm(
    key: &DerivedKey,
    sealed: &SealedBox,
    aad: &[u8],
) -> Result<Zeroizing<Vec<u8>>, CryptoError> {
    let cipher =
        Aes256Gcm::new_from_slice(key.as_bytes()).map_err(|_| CryptoError::InvalidInput)?;
    let nonce = Nonce::from_slice(&sealed.nonce);
    let plaintext = cipher
        .decrypt(
            nonce,
            Payload {
                msg: &sealed.ciphertext,
                aad,
            },
        )
        .map_err(|_| CryptoError::OperationFailed)?;
    Ok(Zeroizing::new(plaintext))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn two_secret_key_derivation_and_aead_roundtrip() {
        let sk = SecretKey::from_bytes([0x42; SECRET_KEY_LEN]);
        let salt = [0x11; SALT_LEN];
        let cfg = KdfConfig {
            iterations: MIN_PBKDF2_ITERATIONS,
        };

        let kek = derive_kek_2skd(
            b"correct-horse-battery-staple",
            &sk,
            &salt,
            b"vault-1",
            b"slot-1",
            cfg,
        )
        .expect("kek derivation should succeed");

        let sealed = seal_aes256_gcm(
            &kek,
            b"vault-dek-payload",
            b"otter:v2:keyslot:vault-1:slot-1",
        )
        .expect("seal succeeds");
        let opened = open_aes256_gcm(&kek, &sealed, b"otter:v2:keyslot:vault-1:slot-1")
            .expect("open succeeds");
        assert_eq!(&*opened, b"vault-dek-payload");

        let wrong_sk = SecretKey::from_bytes([0x99; SECRET_KEY_LEN]);
        let wrong_kek = derive_kek_2skd(
            b"correct-horse-battery-staple",
            &wrong_sk,
            &salt,
            b"vault-1",
            b"slot-1",
            cfg,
        )
        .expect("wrong sk still derives independent key");
        assert!(open_aes256_gcm(&wrong_kek, &sealed, b"otter:v2:keyslot:vault-1:slot-1").is_err());
    }
}
