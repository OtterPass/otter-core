//! Vault item registry from `specs/03-data-model.md`.

use std::fmt;

use serde::{Deserialize, Serialize};
use uuid::Uuid;
use zeroize::Zeroize;

use crate::error::VaultError;
use crate::secret::{SecretBytes, SecretString};

/// Stable, opaque vault item identifier (UUID).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(transparent)]
pub struct ItemId(Uuid);

impl ItemId {
    /// Generates a random item identifier.
    ///
    /// Returns an error if the operating system CSPRNG fails.
    pub fn generate() -> Result<Self, VaultError> {
        let mut bytes = [0u8; 16];
        getrandom::fill(&mut bytes)
            .map_err(|_| VaultError::Crypto(otter_crypto::CryptoError::OperationFailed))?;
        bytes[6] = (bytes[6] & 0x0f) | 0x40;
        bytes[8] = (bytes[8] & 0x3f) | 0x80;
        Ok(Self(Uuid::from_bytes(bytes)))
    }

    /// Wraps an existing UUID.
    pub fn from_uuid(value: Uuid) -> Self {
        Self(value)
    }

    /// Parses a hyphenated UUID string.
    pub fn parse(value: &str) -> Result<Self, uuid::Error> {
        Uuid::parse_str(value).map(Self)
    }

    /// Returns the underlying UUID.
    pub fn as_uuid(&self) -> &Uuid {
        &self.0
    }
}

impl fmt::Display for ItemId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.0.fmt(f)
    }
}

/// Typed payload stored inside an encrypted item envelope.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Zeroize)]
#[serde(deny_unknown_fields)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum ItemPayload {
    /// Website or application login.
    Login(LoginItem),
    /// Standalone WebAuthn credential.
    Passkey(PasskeyItem),
    /// Standalone TOTP/HOTP/Steam seed.
    Authenticator(AuthenticatorItem),
    /// SSH private key and agent policy.
    SshKey(SshKeyItem),
    /// Structured secure note.
    SecureNote(SecureNoteItem),
    /// Payment card.
    Card(CardItem),
    /// Developer secret bundle for `otter run`.
    SecretEnvironment(SecretEnvironmentItem),
}

impl Drop for ItemPayload {
    fn drop(&mut self) {
        self.zeroize();
    }
}

/// Login entry.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Zeroize)]
#[serde(deny_unknown_fields)]
pub struct LoginItem {
    /// Human-readable title.
    pub title: String,
    /// URLs or `androidapp://` identifiers.
    #[serde(default)]
    pub urls: Vec<String>,
    /// Username or email.
    #[serde(default)]
    pub username: String,
    /// Password or passphrase.
    pub password: SecretString,
    /// Attached one-time-password configuration.
    #[serde(default)]
    pub totp: Option<OtpConfig>,
    /// Passkey credentials linked to this login.
    #[serde(default)]
    pub passkeys: Vec<PasskeyCredential>,
    /// One-time recovery codes.
    #[serde(default)]
    pub recovery_codes: Vec<RecoveryCode>,
    /// Additional fields.
    #[serde(default)]
    pub custom_fields: Vec<CustomField>,
    /// Free-form notes.
    #[serde(default)]
    pub notes: SecretString,
}

/// One-time-password algorithm family.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum OtpKind {
    /// Time-based one-time password.
    Totp,
    /// Counter-based one-time password.
    Hotp,
    /// Steam Guard code.
    Steam,
}

/// Hash algorithm used by an OTP configuration.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum OtpAlgorithm {
    /// SHA-1 (legacy default).
    Sha1,
    /// SHA-256.
    Sha256,
    /// SHA-512.
    Sha512,
}

/// TOTP/HOTP/Steam configuration.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Zeroize)]
#[serde(deny_unknown_fields)]
pub struct OtpConfig {
    /// OTP family.
    #[zeroize(skip)]
    pub kind: OtpKind,
    /// Raw shared secret.
    pub secret: SecretBytes,
    /// Number of output digits.
    pub digits: u8,
    /// Time step in seconds (`TOTP`/`Steam`).
    pub period_secs: u32,
    /// Counter (`HOTP`).
    pub counter: u64,
    /// Hash algorithm.
    #[zeroize(skip)]
    pub algorithm: OtpAlgorithm,
    /// Issuer label.
    #[serde(default)]
    pub issuer: String,
    /// Account label.
    #[serde(default)]
    pub account: String,
}

/// Standalone authenticator entry.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Zeroize)]
#[serde(deny_unknown_fields)]
pub struct AuthenticatorItem {
    /// OTP configuration.
    pub config: OtpConfig,
}

/// WebAuthn signing algorithm.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PasskeyAlgorithm {
    /// ECDSA over P-256 with SHA-256.
    Es256,
    /// Ed25519.
    Ed25519,
}

/// WebAuthn credential material.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Zeroize)]
#[serde(deny_unknown_fields)]
pub struct PasskeyCredential {
    /// Credential identifier.
    pub credential_id: Vec<u8>,
    /// User handle.
    pub user_handle: Vec<u8>,
    /// User name shown by the authenticator.
    #[serde(default)]
    pub user_name: String,
    /// Signing algorithm.
    #[zeroize(skip)]
    pub algorithm: PasskeyAlgorithm,
    /// PKCS#8 private key.
    pub pkcs8_private_key: SecretBytes,
    /// Signature counter.
    #[serde(default)]
    pub sign_count: u32,
    /// Whether the authenticator supports the WebAuthn PRF extension.
    #[serde(default)]
    pub prf_supported: bool,
}

/// Standalone passkey entry.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Zeroize)]
#[serde(deny_unknown_fields)]
pub struct PasskeyItem {
    /// Relying-party identifier.
    pub rp_id: String,
    /// Relying-party display name.
    pub rp_name: String,
    /// Credential material.
    pub credential: PasskeyCredential,
    /// Creation time, Unix milliseconds.
    pub created_at_ms: u64,
    /// Last use time, Unix milliseconds.
    #[serde(default)]
    pub last_used_at_ms: Option<u64>,
}

/// SSH key algorithm.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SshAlgorithm {
    /// Ed25519.
    Ed25519,
    /// ECDSA P-256.
    EcdsaP256,
}

/// Agent confirmation policy for an SSH key.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SshPromptPolicy {
    /// Confirm every signature.
    Always,
    /// Confirm once per agent session.
    OncePerSession,
    /// Never prompt while unlocked.
    Never,
}

/// SSH key entry.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Zeroize)]
#[serde(deny_unknown_fields)]
pub struct SshKeyItem {
    /// Human-readable title.
    pub title: String,
    /// Key algorithm.
    #[zeroize(skip)]
    pub algorithm: SshAlgorithm,
    /// PKCS#8 private key.
    pub pkcs8_private_key: SecretBytes,
    /// OpenSSH public key line.
    pub openssh_public_key: String,
    /// `SHA256` fingerprint.
    pub sha256_fingerprint: String,
    /// Hosts allowed to request signatures.
    #[serde(default)]
    pub allowed_hosts: Vec<String>,
    /// Prompt policy.
    #[zeroize(skip)]
    pub prompt_policy: SshPromptPolicy,
}

/// Structured secure note.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Zeroize)]
#[serde(deny_unknown_fields)]
pub struct SecureNoteItem {
    /// Human-readable title.
    pub title: String,
    /// Note body.
    pub body: SecretString,
    /// Individually protected fields.
    #[serde(default)]
    pub protected_fields: Vec<CustomField>,
}

/// Payment card.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Zeroize)]
#[serde(deny_unknown_fields)]
pub struct CardItem {
    /// Human-readable title.
    pub title: String,
    /// Cardholder name.
    pub cardholder: String,
    /// Full primary account number.
    pub pan: SecretString,
    /// Expiry month (1-12).
    pub expiry_month: u8,
    /// Expiry year.
    pub expiry_year: u16,
    /// Card verification value.
    pub cvv: SecretString,
    /// Optional billing address.
    #[serde(default)]
    pub billing: Option<BillingAddress>,
}

/// Billing address metadata.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Zeroize)]
#[serde(deny_unknown_fields)]
pub struct BillingAddress {
    /// Street address.
    #[serde(default)]
    pub line1: String,
    /// Apartment or suite.
    #[serde(default)]
    pub line2: String,
    /// City.
    #[serde(default)]
    pub city: String,
    /// State or region.
    #[serde(default)]
    pub region: String,
    /// Postal code.
    #[serde(default)]
    pub postal_code: String,
    /// Country code.
    #[serde(default)]
    pub country: String,
}

/// Developer secret bundle.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Zeroize)]
#[serde(deny_unknown_fields)]
pub struct SecretEnvironmentItem {
    /// Bundle name.
    pub name: String,
    /// Environment entries.
    #[serde(default)]
    pub vars: Vec<EnvironmentEntry>,
}

/// One environment variable.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Zeroize)]
#[serde(deny_unknown_fields)]
pub struct EnvironmentEntry {
    /// Variable name.
    pub key: String,
    /// Variable value.
    pub value: SecretString,
}

/// Additional protected field.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Zeroize)]
#[serde(deny_unknown_fields)]
pub struct CustomField {
    /// Field name.
    pub name: String,
    /// Field value.
    pub value: SecretString,
}

/// One-time recovery code.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Zeroize)]
#[serde(deny_unknown_fields)]
pub struct RecoveryCode {
    /// Recovery code value.
    pub code: SecretString,
    /// Whether the code has been consumed.
    #[serde(default)]
    pub used: bool,
}

/// One overwritten version retained inside the encrypted payload.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Zeroize)]
#[serde(deny_unknown_fields)]
pub struct HistoryEntry {
    /// Revision this snapshot belonged to.
    pub revision: u64,
    /// Snapshot timestamp, Unix milliseconds.
    pub updated_at_ms: u64,
    /// Snapshot payload.
    pub payload: ItemPayload,
}

/// Decrypted item payload plus bounded version history.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Zeroize)]
#[serde(deny_unknown_fields)]
pub struct VaultItem {
    /// Current payload.
    pub payload: ItemPayload,
    /// Previous payload snapshots, oldest first.
    #[serde(default)]
    pub history: Vec<HistoryEntry>,
}

impl VaultItem {
    /// Maximum number of previous versions retained.
    pub const MAX_HISTORY: usize = 10;

    /// Creates an item with no history.
    pub fn new(payload: ItemPayload) -> Self {
        Self {
            payload,
            history: Vec::new(),
        }
    }

    /// Records the version being replaced, evicting the oldest snapshot.
    pub fn record_previous(&mut self, payload: ItemPayload, revision: u64, updated_at_ms: u64) {
        self.history.push(HistoryEntry {
            revision,
            updated_at_ms,
            payload,
        });
        if self.history.len() > Self::MAX_HISTORY {
            self.history.remove(0);
        }
    }

    /// Returns whether the current payload and history satisfy the registry
    /// rules for `current_revision`.
    ///
    /// Importers and archive readers use this before accepting serialized
    /// items; [`ItemEnvelope`](crate::ItemEnvelope) applies it automatically.
    pub fn is_valid(&self, current_revision: u64) -> bool {
        self.history.len() <= Self::MAX_HISTORY
            && self
                .history
                .iter()
                .all(|entry| entry.revision < current_revision)
            && self
                .history
                .windows(2)
                .all(|pair| pair[0].revision < pair[1].revision)
    }
}
