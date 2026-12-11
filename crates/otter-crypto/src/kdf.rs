//! 2SKD key derivation (`PBKDF2-HMAC-SHA256` + `HKDF-SHA256`), `Argon2id` backup KDF,
//! `GuardedSecret`-backed session keys, and sub-millisecond `SessionVerifyKey` verification.

use std::{fmt, num::NonZeroU32};

use argon2::{Algorithm, Argon2, Params, Version};
use ring::{
    hkdf::{self, KeyType, HKDF_SHA256},
    hmac,
    pbkdf2::{self, PBKDF2_HMAC_SHA256},
};
use unicode_normalization::UnicodeNormalization;
use zeroize::Zeroizing;

use crate::{error::CryptoError, guarded::GuardedSecret, memory::ct_eq, secret_key::SecretKey};

pub const DEFAULT_PBKDF2_ITERATIONS: u32 = 650_000;
pub const MIN_PBKDF2_ITERATIONS: u32 = 600_000;
pub const SALT_LEN: usize = 16;
pub const KEY_LEN: usize = 32;

pub const ARGON2_BACKUP_MEMORY_KIB: u32 = 65_536; // 64 MiB
pub const ARGON2_BACKUP_ITERATIONS: u32 = 3;
pub const ARGON2_BACKUP_PARALLELISM: u32 = 4;

/// 256-bit key stored strictly inside an OS guard-paged, `mlock`'d [`GuardedSecret`].
pub struct DerivedKey(GuardedSecret<KEY_LEN>);

impl DerivedKey {
    /// Moves `bytes` into a guard-paged [`GuardedSecret`] and wipes `bytes`.
    pub fn from_bytes(mut bytes: [u8; KEY_LEN]) -> Result<Self, CryptoError> {
        Ok(Self(GuardedSecret::new(&mut bytes)?))
    }

    /// Briefly opens the protected `PROT_NONE` page to read `[u8; 32]` inside `f`.
    pub fn expose_read<R>(&self, f: impl FnOnce(&[u8; KEY_LEN]) -> R) -> Result<R, CryptoError> {
        self.0.expose_read(f)
    }
}

impl fmt::Debug for DerivedKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("DerivedKey([REDACTED])")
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

impl fmt::Debug for MasterKeys {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("MasterKeys")
            .field("muk", &self.muk)
            .field("sync_auth_root", &self.sync_auth_root)
            .field("local_db_key", &self.local_db_key)
            .finish()
    }
}

/// Vault-scoped subkeys expanded from the vault `DEK`.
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
    k_sk.expose_read(|sk_bytes| {
        for i in 0..KEY_LEN {
            combined[i] = k_pw[i] ^ sk_bytes[i];
        }
    })?;

    let seed_salt = hkdf::Salt::new(HKDF_SHA256, kdf_salt);
    let seed_prk = seed_salt.extract(combined.as_ref());
    let master_seed = expand_prk(&seed_prk, b"otter:master-seed")?;

    // Step 4: Expand isolated domain subkeys from `master_seed`
    master_seed.expose_read(|seed_bytes| {
        let root_prk = hkdf::Prk::new_less_safe(HKDF_SHA256, seed_bytes);
        Ok(MasterKeys {
            muk: expand_prk(&root_prk, b"otter:muk")?,
            sync_auth_root: expand_prk(&root_prk, b"otter:opaque-auth")?,
            local_db_key: expand_prk(&root_prk, b"otter:sqlcipher-key")?,
        })
    })?
}

/// Expands vault-scoped guarded subkeys from an unwrapped 256-bit `DEK`.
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

/// Computes an in-session password verifier (`BLAKE3_keyed(SessionVerifyKey, pw_nfkc)`) stored inside
/// [`GuardedSecret`], enabling microsecond in-session re-auth with zero cached plaintext passwords.
pub fn compute_session_verifier(
    session_verify_key: &DerivedKey,
    password: &str,
) -> Result<GuardedSecret<KEY_LEN>, CryptoError> {
    let pw = normalize_password(password)?;
    let mut tag = session_verify_key.expose_read(|vk| {
        let mut hasher = blake3::Hasher::new_keyed(vk);
        hasher.update(b"otter:session-pw:");
        hasher.update(&pw);
        *hasher.finalize().as_bytes()
    })?;
    GuardedSecret::new(&mut tag)
}

/// Constant-time, sub-millisecond verification of `candidate` against an in-session verifier.
pub fn verify_session_password(
    session_verify_key: &DerivedKey,
    verifier: &GuardedSecret<KEY_LEN>,
    candidate: &str,
) -> Result<bool, CryptoError> {
    let pw = match normalize_password(candidate) {
        Ok(p) => p,
        Err(_) => return Ok(false),
    };
    let candidate_tag = Zeroizing::new(session_verify_key.expose_read(|vk| {
        let mut hasher = blake3::Hasher::new_keyed(vk);
        hasher.update(b"otter:session-pw:");
        hasher.update(&pw);
        *hasher.finalize().as_bytes()
    })?);
    verifier.expose_read(|expected| ct_eq(candidate_tag.as_ref(), expected))
}

/// Standalone `Argon2id` derivation reserved strictly for portable passphrase `.otterbak` backups.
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
    let pw = normalize_password(password)?;
    let params = Params::new(memory_kib, iterations, parallelism, Some(KEY_LEN))
        .map_err(|_| CryptoError::InvalidInput)?;
    let argon = Argon2::new(Algorithm::Argon2id, Version::V0x13, params);

    let mut out = [0u8; KEY_LEN];
    argon
        .hash_password_into(&pw, salt, &mut out)
        .map_err(|_| CryptoError::OperationFailed)?;
    DerivedKey::from_bytes(out)
}

/// Computes `HMAC-SHA256(key, data)` for blind reuse hashing or keyslot verification.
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
