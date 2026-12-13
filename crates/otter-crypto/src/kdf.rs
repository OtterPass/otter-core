use std::{fmt, num::NonZeroU32};

use argon2::{Algorithm, Argon2, Params, Version};
use ring::{
    hkdf::{self, KeyType, HKDF_SHA256},
    hmac,
    pbkdf2::{self, PBKDF2_HMAC_SHA256},
};
use unicode_normalization::UnicodeNormalization;
use zeroize::Zeroizing;

use crate::{
    error::CryptoError,
    guarded::GuardedSecret,
    memory::{ct_eq, LockedPageBuf},
    secret_key::SecretKey,
};

pub const DEFAULT_PBKDF2_ITERATIONS: u32 = 650_000;
pub const MIN_PBKDF2_ITERATIONS: u32 = 600_000;
pub const SALT_LEN: usize = 16;
pub const KEY_LEN: usize = 32;

pub const ARGON2_BACKUP_MEMORY_KIB: u32 = 65_536;
pub const ARGON2_BACKUP_ITERATIONS: u32 = 3;
pub const ARGON2_BACKUP_PARALLELISM: u32 = 4;

/// Upper bound on PBKDF2 iterations accepted from an `.otterbak` header.
///
/// Readers must not perform unbounded work chosen by an untrusted archive.
pub const MAX_BACKUP_PBKDF2_ITERATIONS: u32 = 10_000_000;

const BACKUP_2SKD_SALT: &[u8] = b"otter:backup:2skd";
const BACKUP_SECRET_KEY_INFO: &[u8] = b"otter:backup-secret-key";
const BACKUP_ARCHIVE_INFO: &[u8] = b"otter:backup-archive";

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

fn normalize_password_locked(password: &str) -> Result<LockedPageBuf, CryptoError> {
    if password.is_empty() {
        return Err(CryptoError::InvalidInput);
    }
    if password.is_ascii() {
        let mut page = LockedPageBuf::new_zeroed(password.len())?;
        page.as_mut_slice().copy_from_slice(password.as_bytes());
        return Ok(page);
    }
    let normalized = Zeroizing::new(password.nfkc().collect::<String>());
    if normalized.is_empty() {
        return Err(CryptoError::InvalidInput);
    }
    let mut page = LockedPageBuf::new_zeroed(normalized.len())?;
    page.as_mut_slice().copy_from_slice(normalized.as_bytes());
    Ok(page)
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

    let mut scratch = LockedPageBuf::new_zeroed(KEY_LEN * 4)?;
    let (k_pw, rest) = scratch.as_mut_slice().split_at_mut(KEY_LEN);
    let (k_sk, rest) = rest.split_at_mut(KEY_LEN);
    let (combined, master_seed) = rest.split_at_mut(KEY_LEN);

    pbkdf2::derive(
        PBKDF2_HMAC_SHA256,
        iterations,
        kdf_salt,
        pw_bytes.as_slice(),
        k_pw,
    );

    let total_salt_len = vault_id
        .len()
        .checked_add(keyslot_id.len())
        .ok_or(CryptoError::InvalidInput)?;
    let mut stack_salt = [0u8; 128];
    let mut heap_salt = Vec::new();
    let sk_salt: &[u8] = if total_salt_len <= stack_salt.len() {
        stack_salt[..vault_id.len()].copy_from_slice(vault_id);
        stack_salt[vault_id.len()..total_salt_len].copy_from_slice(keyslot_id);
        &stack_salt[..total_salt_len]
    } else {
        heap_salt.reserve_exact(total_salt_len);
        heap_salt.extend_from_slice(vault_id);
        heap_salt.extend_from_slice(keyslot_id);
        &heap_salt
    };
    secret_key.expose_read(|sk_raw| {
        let prk = hkdf::Salt::new(HKDF_SHA256, sk_salt).extract(sk_raw);
        expand_prk_into(&prk, b"otter:secret-key", k_sk)
    })??;

    for i in 0..KEY_LEN {
        combined[i] = k_pw[i] ^ k_sk[i];
    }

    let seed_salt = hkdf::Salt::new(HKDF_SHA256, kdf_salt);
    let seed_prk = seed_salt.extract(combined);
    expand_prk_into(&seed_prk, b"otter:master-seed", master_seed)?;

    let root_prk = hkdf::Prk::new_less_safe(HKDF_SHA256, master_seed);
    Ok(MasterKeys {
        muk: expand_prk(&root_prk, b"otter:muk")?,
        sync_auth_root: expand_prk(&root_prk, b"otter:opaque-auth")?,
        local_db_key: expand_prk(&root_prk, b"otter:sqlcipher-key")?,
    })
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

/// Derives the `.otterbak` v1 archive key from a master password and `OT1` key.
///
/// This is deliberately separate from [`derive_master_keys_2skd`]: an archive
/// must be recoverable from the password, the `OT1` key, and its own header
/// alone, without the original vault id or keyslot id. The final HKDF step
/// domain-separates the archive key from every vault subkey.
pub fn derive_backup_key_2skd(
    password: &str,
    secret_key: &SecretKey,
    salt: &[u8],
    iterations: u32,
) -> Result<DerivedKey, CryptoError> {
    if salt.len() != SALT_LEN
        || !(MIN_PBKDF2_ITERATIONS..=MAX_BACKUP_PBKDF2_ITERATIONS).contains(&iterations)
    {
        return Err(CryptoError::InvalidInput);
    }

    let pw = normalize_password_locked(password)?;
    let iterations = NonZeroU32::new(iterations).ok_or(CryptoError::InvalidInput)?;

    let mut scratch = LockedPageBuf::new_zeroed(KEY_LEN * 3)?;
    let (k_pw, rest) = scratch.as_mut_slice().split_at_mut(KEY_LEN);
    let (k_sk, combined) = rest.split_at_mut(KEY_LEN);

    pbkdf2::derive(PBKDF2_HMAC_SHA256, iterations, salt, pw.as_slice(), k_pw);

    secret_key.expose_read(|sk_raw| {
        let prk = hkdf::Salt::new(HKDF_SHA256, BACKUP_2SKD_SALT).extract(sk_raw);
        expand_prk_into(&prk, BACKUP_SECRET_KEY_INFO, k_sk)
    })??;

    for (out, (pw_byte, sk_byte)) in combined.iter_mut().zip(k_pw.iter().zip(k_sk.iter())) {
        *out = pw_byte ^ sk_byte;
    }

    let prk = hkdf::Salt::new(HKDF_SHA256, salt).extract(combined);
    let mut raw = [0u8; KEY_LEN];
    expand_prk_into(&prk, BACKUP_ARCHIVE_INFO, &mut raw)?;
    DerivedKey::from_bytes(raw)
}

/// Derives the `.otterbak` v1 portable-passphrase archive key.
///
/// Portable mode uses the fixed Argon2id profile from `specs/04-storage.md`
/// and a final HKDF step so the archive key is distinct from any other use of
/// the same Argon2id output.
pub fn derive_backup_key_portable(password: &str, salt: &[u8]) -> Result<DerivedKey, CryptoError> {
    let argon = derive_portable_argon2id(
        password,
        salt,
        ARGON2_BACKUP_MEMORY_KIB,
        ARGON2_BACKUP_ITERATIONS,
        ARGON2_BACKUP_PARALLELISM,
    )?;
    argon.expose_read(|raw| {
        let prk = hkdf::Salt::new(HKDF_SHA256, salt).extract(raw);
        let mut out = [0u8; KEY_LEN];
        expand_prk_into(&prk, BACKUP_ARCHIVE_INFO, &mut out)?;
        DerivedKey::from_bytes(out)
    })?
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

fn expand_prk_into(prk: &hkdf::Prk, info: &[u8], out: &mut [u8]) -> Result<(), CryptoError> {
    let infos = [info];
    let okm = prk
        .expand(&infos, Len32)
        .map_err(|_| CryptoError::OperationFailed)?;
    okm.fill(out).map_err(|_| CryptoError::OperationFailed)
}

fn expand_prk(prk: &hkdf::Prk, info: &[u8]) -> Result<DerivedKey, CryptoError> {
    let mut raw = [0u8; KEY_LEN];
    expand_prk_into(prk, info, &mut raw)?;
    DerivedKey::from_bytes(raw)
}
