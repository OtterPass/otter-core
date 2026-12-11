use std::{fmt, num::NonZeroU32};

use argon2::{Algorithm, Argon2, Params, Version};
use ring::{
    hkdf::{self, KeyType, HKDF_SHA256},
    hmac,
    pbkdf2::{self, PBKDF2_HMAC_SHA256},
};
use unicode_normalization::UnicodeNormalization;
use zeroize::{Zeroize, Zeroizing};

use crate::{
    error::CryptoError,
    guarded::GuardedSecret,
    memory::{ct_eq, lock_bytes, unlock_bytes},
    secret_key::SecretKey,
};

pub const DEFAULT_PBKDF2_ITERATIONS: u32 = 650_000;
pub const MIN_PBKDF2_ITERATIONS: u32 = 600_000;
pub const SALT_LEN: usize = 16;
pub const KEY_LEN: usize = 32;

pub const ARGON2_BACKUP_MEMORY_KIB: u32 = 65_536;
pub const ARGON2_BACKUP_ITERATIONS: u32 = 3;
pub const ARGON2_BACKUP_PARALLELISM: u32 = 4;

struct LockedBytes(Vec<u8>);

impl LockedBytes {
    fn new(mut bytes: Vec<u8>) -> Self {
        let len = bytes.len();
        if len > 0 {
            lock_bytes(&bytes);
        }
        let _ = &mut bytes;
        Self(bytes)
    }

    fn as_slice(&self) -> &[u8] {
        &self.0
    }
}

impl Drop for LockedBytes {
    fn drop(&mut self) {
        let len = self.0.len();
        self.0.zeroize();
        if len > 0 {
            unlock_bytes(&self.0);
        }
    }
}

pub struct DerivedKey(GuardedSecret<KEY_LEN>);

impl DerivedKey {
    pub fn from_bytes(mut bytes: [u8; KEY_LEN]) -> Result<Self, CryptoError> {
        Ok(Self(GuardedSecret::new(&mut bytes)?))
    }

    pub fn expose_read<R>(&self, f: impl FnOnce(&[u8; KEY_LEN]) -> R) -> Result<R, CryptoError> {
        self.0.expose_read(f)
    }
}

impl fmt::Debug for DerivedKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("DerivedKey([REDACTED])")
    }
}

pub struct MasterKeys {
    pub muk: DerivedKey,
    pub sync_auth_root: DerivedKey,
    pub local_db_key: DerivedKey,
}

impl fmt::Debug for MasterKeys {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("MasterKeys")
            .field("muk", &self.muk)
            .field("sync_auth_root", &self.sync_auth_root)
            .field("local_db_key", &self.local_db_key)
            .finish()
    }
}

pub struct VaultSubkeys {
    pub item_seal_key: DerivedKey,
    pub merkle_integrity_key: DerivedKey,
    pub reuse_audit_key: DerivedKey,
    pub session_verify_key: DerivedKey,
}

impl fmt::Debug for VaultSubkeys {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("VaultSubkeys")
            .field("item_seal_key", &self.item_seal_key)
            .field("merkle_integrity_key", &self.merkle_integrity_key)
            .field("reuse_audit_key", &self.reuse_audit_key)
            .field("session_verify_key", &self.session_verify_key)
            .finish()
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

struct Len32;
impl KeyType for Len32 {
    fn len(&self) -> usize {
        KEY_LEN
    }
}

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

fn normalize_password_locked(password: &str) -> Result<LockedBytes, CryptoError> {
    if password.is_empty() {
        return Err(CryptoError::InvalidInput);
    }
    let mut normalized: String = password.nfkc().collect();
    if normalized.is_empty() {
        return Err(CryptoError::InvalidInput);
    }
    let bytes = normalized.as_bytes().to_vec();
    normalized.zeroize();
    Ok(LockedBytes::new(bytes))
}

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

    let pw_bytes = normalize_password_locked(password)?;
    let iterations = NonZeroU32::new(config.iterations).ok_or(CryptoError::InvalidInput)?;

    let mut k_pw = Zeroizing::new([0u8; KEY_LEN]);
    lock_bytes(k_pw.as_ref());
    pbkdf2::derive(
        PBKDF2_HMAC_SHA256,
        iterations,
        kdf_salt,
        pw_bytes.as_slice(),
        k_pw.as_mut(),
    );

    let mut sk_salt = Zeroizing::new(Vec::with_capacity(vault_id.len() + keyslot_id.len()));
    sk_salt.extend_from_slice(vault_id);
    sk_salt.extend_from_slice(keyslot_id);
    let k_sk = secret_key
        .expose_read(|sk_raw| hkdf_expand_single(&sk_salt, sk_raw, b"otter:secret-key"))??;

    let mut combined = Zeroizing::new([0u8; KEY_LEN]);
    k_sk.expose_read(|sk_bytes| {
        for i in 0..KEY_LEN {
            combined[i] = k_pw[i] ^ sk_bytes[i];
        }
    })?;
    unlock_bytes(k_pw.as_ref());

    let seed_salt = hkdf::Salt::new(HKDF_SHA256, kdf_salt);
    let seed_prk = seed_salt.extract(combined.as_ref());
    let master_seed = expand_prk(&seed_prk, b"otter:master-seed")?;

    master_seed.expose_read(|seed_bytes| {
        let root_prk = hkdf::Prk::new_less_safe(HKDF_SHA256, seed_bytes);
        Ok(MasterKeys {
            muk: expand_prk(&root_prk, b"otter:muk")?,
            sync_auth_root: expand_prk(&root_prk, b"otter:opaque-auth")?,
            local_db_key: expand_prk(&root_prk, b"otter:sqlcipher-key")?,
        })
    })?
}

pub fn derive_vault_subkeys(dek: &DerivedKey) -> Result<VaultSubkeys, CryptoError> {
    dek.expose_read(|dek_bytes| {
        let prk = hkdf::Prk::new_less_safe(HKDF_SHA256, dek_bytes);
        Ok(VaultSubkeys {
            item_seal_key: expand_prk(&prk, b"otter:item-seal")?,
            merkle_integrity_key: expand_prk(&prk, b"otter:merkle-mac")?,
            reuse_audit_key: expand_prk(&prk, b"otter:reuse-hmac")?,
            session_verify_key: expand_prk(&prk, b"otter:session-verify")?,
        })
    })?
}

pub fn compute_session_verifier(
    session_verify_key: &DerivedKey,
    password: &str,
) -> Result<GuardedSecret<KEY_LEN>, CryptoError> {
    let pw = normalize_password_locked(password)?;
    let mut tag = session_verify_key.expose_read(|vk| {
        let mut hasher = blake3::Hasher::new_keyed(vk);
        hasher.update(b"otter:session-pw:");
        hasher.update(pw.as_slice());
        *hasher.finalize().as_bytes()
    })?;
    GuardedSecret::new(&mut tag)
}

pub fn verify_session_password(
    session_verify_key: &DerivedKey,
    verifier: &GuardedSecret<KEY_LEN>,
    candidate: &str,
) -> Result<bool, CryptoError> {
    let pw = match normalize_password_locked(candidate) {
        Ok(p) => p,
        Err(_) => return Ok(false),
    };
    let candidate_tag = Zeroizing::new(session_verify_key.expose_read(|vk| {
        let mut hasher = blake3::Hasher::new_keyed(vk);
        hasher.update(b"otter:session-pw:");
        hasher.update(pw.as_slice());
        *hasher.finalize().as_bytes()
    })?);
    verifier.expose_read(|expected| ct_eq(candidate_tag.as_ref(), expected))
}

pub fn derive_portable_argon2id(
    password: &str,
    salt: &[u8],
    memory_kib: u32,
    iterations: u32,
    parallelism: u32,
) -> Result<DerivedKey, CryptoError> {
    if salt.len() != SALT_LEN {
        return Err(CryptoError::InvalidInput);
    }
    let pw = normalize_password_locked(password)?;
    let params = Params::new(memory_kib, iterations, parallelism, Some(KEY_LEN))
        .map_err(|_| CryptoError::InvalidInput)?;
    let argon = Argon2::new(Algorithm::Argon2id, Version::V0x13, params);

    let mut out = [0u8; KEY_LEN];
    argon
        .hash_password_into(pw.as_slice(), salt, &mut out)
        .map_err(|_| CryptoError::OperationFailed)?;
    DerivedKey::from_bytes(out)
}

pub fn hmac_sha256(key: &DerivedKey, data: &[u8]) -> Result<[u8; KEY_LEN], CryptoError> {
    key.expose_read(|kb| {
        let signing_key = hmac::Key::new(hmac::HMAC_SHA256, kb);
        let tag = hmac::sign(&signing_key, data);
        let mut out = [0u8; KEY_LEN];
        out.copy_from_slice(tag.as_ref());
        out
    })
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
    let mut raw = [0u8; KEY_LEN];
    okm.fill(&mut raw)
        .map_err(|_| CryptoError::OperationFailed)?;
    DerivedKey::from_bytes(raw)
}
