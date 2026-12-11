//! 2SKD key derivation (`PBKDF2-HMAC-SHA256` + `HKDF-SHA256`) and strict domain key isolation.

use std::num::NonZeroU32;

use ring::{
    hkdf::{self, KeyType, HKDF_SHA256},
    hmac,
    pbkdf2::{self, PBKDF2_HMAC_SHA256},
};
use unicode_normalization::UnicodeNormalization;
use zeroize::{Zeroize, Zeroizing};

use crate::{
    error::CryptoError,
    memory::{lock_bytes, unlock_bytes},
    secret_key::SecretKey,
};

pub const DEFAULT_PBKDF2_ITERATIONS: u32 = 650_000;
pub const MIN_PBKDF2_ITERATIONS: u32 = 600_000;
pub const SALT_LEN: usize = 16;
pub const KEY_LEN: usize = 32;

/// Page-locked, auto-zeroizing 256-bit cryptographic key.
#[derive(Clone)]
pub struct DerivedKey([u8; KEY_LEN]);

impl DerivedKey {
    pub fn from_bytes(bytes: [u8; KEY_LEN]) -> Self {
        let key = Self(bytes);
        lock_bytes(&key.0);
        key
    }

    pub fn as_bytes(&self) -> &[u8; KEY_LEN] {
        &self.0
    }
}

impl Zeroize for DerivedKey {
    fn zeroize(&mut self) {
        self.0.zeroize();
    }
}

impl Drop for DerivedKey {
    fn drop(&mut self) {
        self.zeroize();
        unlock_bytes(&self.0);
    }
}

/// Strictly isolated domain keys derived from `2SKD` (`master_seed`).
pub struct MasterKeys {
    /// Master Unlock Key — unwraps local vault DEK keyslots; never leaves devices.
    pub muk: DerivedKey,
    /// Input keying material for `OPAQUE` RFC 9807 client authentication; never touches MUK/DEK.
    pub sync_auth_root: DerivedKey,
    /// Key derived for SQLCipher page encryption at rest (or device-wrapped key alternative).
    pub local_db_key: DerivedKey,
}

/// Vault-scoped subkeys expanded from the vault `DEK`.
pub struct VaultSubkeys {
    pub item_seal_key: DerivedKey,
    pub merkle_integrity_key: DerivedKey,
    pub reuse_audit_key: DerivedKey,
    pub session_verify_key: DerivedKey,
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

struct Len32;
impl KeyType for Len32 {
    fn len(&self) -> usize {
        KEY_LEN
    }
}

/// NFKC-normalizes a UTF-8 password inside zeroizing memory before stretching.
pub fn normalize_password(password: &str) -> Result<Zeroizing<Vec<u8>>, CryptoError> {
    if password.is_empty() {
        return Err(CryptoError::InvalidInput);
    }
    let normalized: String = password.nfkc().collect();
    if normalized.is_empty() {
        return Err(CryptoError::InvalidInput);
    }
    Ok(Zeroizing::new(normalized.into_bytes()))
}

/// Derives isolated `MasterKeys` (`MUK`, `SyncAuthRoot`, `LocalDbKey`) via `2SKD`.
pub fn derive_master_keys_2skd(
    password: &str,
    secret_key: &SecretKey,
    kdf_salt: &[u8],
    vault_id: &[u8],
    keyslot_id: &[u8],
    config: KdfConfig,
) -> Result<MasterKeys, CryptoError> {
    if kdf_salt.len() != SALT_LEN
        || vault_id.is_empty()
        || keyslot_id.is_empty()
        || config.iterations < MIN_PBKDF2_ITERATIONS
    {
        return Err(CryptoError::InvalidInput);
    }

    let pw_bytes = normalize_password(password)?;
    let iterations = NonZeroU32::new(config.iterations).ok_or(CryptoError::InvalidInput)?;

    // Step 1: PBKDF2-HMAC-SHA256 via `ring` hardware-accelerated SHA-256
    let mut k_pw = Zeroizing::new([0u8; KEY_LEN]);
    pbkdf2::derive(
        PBKDF2_HMAC_SHA256,
        iterations,
        kdf_salt,
        &pw_bytes,
        k_pw.as_mut(),
    );

    // Step 2: Expand 128-bit Secret Key bound to vault & keyslot
    let mut sk_salt = Zeroizing::new(Vec::with_capacity(vault_id.len() + keyslot_id.len()));
    sk_salt.extend_from_slice(vault_id);
    sk_salt.extend_from_slice(keyslot_id);
    let k_sk = hkdf_expand_single(&sk_salt, secret_key.as_bytes(), b"otter:secret-key")?;

    // Step 3: XOR combine & derive isolated master PRK (`master_seed`)
    let mut combined = Zeroizing::new([0u8; KEY_LEN]);
    for i in 0..KEY_LEN {
        combined[i] = k_pw[i] ^ k_sk.as_bytes()[i];
    }

    let seed_salt = hkdf::Salt::new(HKDF_SHA256, kdf_salt);
    let seed_prk = seed_salt.extract(combined.as_ref());
    let master_seed = expand_prk(&seed_prk, b"otter:master-seed")?;

    // Step 4: Expand isolated domain subkeys from `master_seed`
    let root_prk = hkdf::Prk::new_less_safe(HKDF_SHA256, master_seed.as_bytes());
    let muk = expand_prk(&root_prk, b"otter:muk")?;
    let sync_auth_root = expand_prk(&root_prk, b"otter:opaque-auth")?;
    let local_db_key = expand_prk(&root_prk, b"otter:sqlcipher-key")?;

    Ok(MasterKeys {
        muk,
        sync_auth_root,
        local_db_key,
    })
}

/// Expands vault-scoped subkeys from an unwrapped 256-bit `DEK`.
pub fn derive_vault_subkeys(dek: &DerivedKey) -> Result<VaultSubkeys, CryptoError> {
    let prk = hkdf::Prk::new_less_safe(HKDF_SHA256, dek.as_bytes());
    Ok(VaultSubkeys {
        item_seal_key: expand_prk(&prk, b"otter:item-seal")?,
        merkle_integrity_key: expand_prk(&prk, b"otter:merkle-mac")?,
        reuse_audit_key: expand_prk(&prk, b"otter:reuse-hmac")?,
        session_verify_key: expand_prk(&prk, b"otter:session-verify")?,
    })
}

/// Computes `HMAC-SHA256(key, data)` for blind reuse hashing or Merkle revision tags.
pub fn hmac_sha256(key: &DerivedKey, data: &[u8]) -> [u8; KEY_LEN] {
    let signing_key = hmac::Key::new(hmac::HMAC_SHA256, key.as_bytes());
    let tag = hmac::sign(&signing_key, data);
    let mut out = [0u8; KEY_LEN];
    out.copy_from_slice(tag.as_ref());
    out
}

fn hkdf_expand_single(salt: &[u8], ikm: &[u8], info: &[u8]) -> Result<DerivedKey, CryptoError> {
    let prk = hkdf::Salt::new(HKDF_SHA256, salt).extract(ikm);
    expand_prk(&prk, info)
}

fn expand_prk(prk: &hkdf::Prk, info: &[u8]) -> Result<DerivedKey, CryptoError> {
    let infos = [info];
    let okm = prk
        .expand(&infos, Len32)
        .map_err(|_| CryptoError::OperationFailed)?;
    let mut raw = Zeroizing::new([0u8; KEY_LEN]);
    okm.fill(raw.as_mut())
        .map_err(|_| CryptoError::OperationFailed)?;
    Ok(DerivedKey::from_bytes(*raw))
}
