//! Encrypted per-item envelopes with metadata-bound AAD.

use std::io;

use otter_crypto::{
    open_kc_aes256_gcm, seal_kc_aes256_gcm, CommittedSealedBox, DerivedKey, COMMITMENT_LEN,
    NONCE_LEN,
};
use serde::{Deserialize, Serialize};
use zeroize::{Zeroize, Zeroizing};

use crate::error::VaultError;
use crate::item::{ItemId, VaultItem};

/// Plaintext metadata stored alongside an encrypted item payload.
///
/// `item_id` and `revision` are authenticated by the item AAD. Timestamps are
/// not part of the spec-mandated AAD; storage and sync must authenticate them
/// separately if their integrity is security-relevant.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct ItemMetadata {
    /// Opaque item identifier.
    pub item_id: ItemId,
    /// Monotonic item revision.
    pub revision: u64,
    /// Last update time, Unix milliseconds. Not covered by the item AAD.
    pub updated_at_ms: u64,
    /// Soft-delete timestamp, Unix milliseconds. Not covered by the item AAD;
    /// storage and sync must authenticate it if it is security-relevant.
    #[serde(default)]
    pub deleted_at_ms: Option<u64>,
}

impl ItemMetadata {
    /// Builds the mandatory `AES-256-GCM` AAD from `specs/01-cryptography.md`:
    /// `otter:item:<vault_id>:<item_id>:<revision>`.
    fn aad(&self, vault_id: &str) -> Result<Vec<u8>, VaultError> {
        if vault_id.is_empty() || vault_id.contains(':') || vault_id.contains('\0') {
            return Err(VaultError::InvalidVaultId);
        }
        Ok(format!("otter:item:{vault_id}:{}:{}", self.item_id, self.revision).into_bytes())
    }
}

/// Encrypted item row: metadata stays plaintext for indexing and sync.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ItemEnvelope {
    /// Opaque item identifier.
    pub item_id: ItemId,
    /// Monotonic item revision.
    pub revision: u64,
    /// Last update time, Unix milliseconds. Not covered by the item AAD.
    pub updated_at_ms: u64,
    /// Soft-delete timestamp, Unix milliseconds. Not covered by the item AAD.
    #[serde(default)]
    pub deleted_at_ms: Option<u64>,
    /// AES-GCM nonce.
    pub nonce: [u8; NONCE_LEN],
    /// CMT-4 key commitment.
    pub commitment: [u8; COMMITMENT_LEN],
    /// Ciphertext with appended GCM tag.
    pub ciphertext: Vec<u8>,
}

impl ItemEnvelope {
    /// Encrypts an item payload with the vault `ItemSealKey`.
    ///
    /// The AAD is exactly `otter:item:<vault_id>:<item_id>:<revision>`, so a
    /// ciphertext cannot be opened under a different vault, item, or revision.
    /// `open` additionally requires the caller to supply the expected row
    /// identity, so a complete envelope cannot be relabeled onto another row.
    pub fn seal(
        item_seal_key: &DerivedKey,
        vault_id: &str,
        metadata: ItemMetadata,
        item: &VaultItem,
    ) -> Result<Self, VaultError> {
        if !item.is_valid(metadata.revision) {
            return Err(VaultError::InvalidPayload);
        }
        let aad = metadata.aad(vault_id)?;
        let mut plaintext = ZeroizingWriter::new();
        serde_json::to_writer(&mut plaintext, item).map_err(|_| VaultError::InvalidPayload)?;
        let sealed = seal_kc_aes256_gcm(item_seal_key, plaintext.as_slice(), &aad)?;
        Ok(Self {
            item_id: metadata.item_id,
            revision: metadata.revision,
            updated_at_ms: metadata.updated_at_ms,
            deleted_at_ms: metadata.deleted_at_ms,
            nonce: sealed.nonce,
            commitment: sealed.commitment,
            ciphertext: sealed.ciphertext,
        })
    }

    /// Decrypts and verifies an item payload.
    ///
    /// `expected_item_id` and `expected_revision` must be the identity of the
    /// storage row or sync record that supplied this envelope. Requiring them
    /// prevents a complete envelope from being copied onto another row. The
    /// CMT-4 commitment and GCM tag are verified against the AAD built from
    /// these values and `vault_id`.
    pub fn open(
        &self,
        item_seal_key: &DerivedKey,
        vault_id: &str,
        expected_item_id: ItemId,
        expected_revision: u64,
    ) -> Result<VaultItem, VaultError> {
        if self.item_id != expected_item_id || self.revision != expected_revision {
            return Err(VaultError::InvalidPayload);
        }
        let metadata = ItemMetadata {
            item_id: expected_item_id,
            revision: expected_revision,
            updated_at_ms: self.updated_at_ms,
            deleted_at_ms: self.deleted_at_ms,
        };
        let aad = metadata.aad(vault_id)?;
        let sealed = CommittedSealedBox {
            nonce: self.nonce,
            commitment: self.commitment,
            ciphertext: self.ciphertext.clone(),
        };
        let plaintext = open_kc_aes256_gcm(item_seal_key, &sealed, &aad)?;
        let item: VaultItem =
            serde_json::from_slice(&plaintext).map_err(|_| VaultError::InvalidPayload)?;
        if !item.is_valid(self.revision) {
            return Err(VaultError::InvalidPayload);
        }
        Ok(item)
    }
}

/// JSON writer that wipes its old allocation whenever the buffer grows.
///
/// A plain `Zeroizing<Vec<u8>>` still leaves plaintext fragments in freed heap
/// blocks after a reallocation. This writer copies into a fresh allocation and
/// zeroizes the old buffer before releasing it.
struct ZeroizingWriter {
    buffer: Zeroizing<Vec<u8>>,
}

impl ZeroizingWriter {
    fn new() -> Self {
        Self {
            buffer: Zeroizing::new(Vec::new()),
        }
    }

    fn as_slice(&self) -> &[u8] {
        self.buffer.as_slice()
    }
}

impl io::Write for ZeroizingWriter {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        let needed =
            self.buffer.len().checked_add(bytes.len()).ok_or_else(|| {
                io::Error::new(io::ErrorKind::OutOfMemory, "buffer length overflow")
            })?;
        if self.buffer.capacity() < needed {
            let doubled = self.buffer.capacity().saturating_mul(2);
            let capacity = needed.max(doubled).max(64);
            let mut grown = Vec::with_capacity(capacity);
            grown.extend_from_slice(self.buffer.as_slice());
            let mut old = std::mem::take(&mut *self.buffer);
            old.zeroize();
            *self.buffer = grown;
        }
        self.buffer.extend_from_slice(bytes);
        Ok(bytes.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn metadata() -> ItemMetadata {
        ItemMetadata {
            item_id: ItemId::parse("018f3c1e-7a2b-7c4d-8e9f-0123456789ab").unwrap(),
            revision: 7,
            updated_at_ms: 1_700_000_000_000,
            deleted_at_ms: None,
        }
    }

    #[test]
    fn aad_matches_the_spec_byte_for_byte() {
        assert_eq!(
            metadata()
                .aad("vault-01945000-0000-7000-8000-000000000001")
                .unwrap(),
            b"otter:item:vault-01945000-0000-7000-8000-000000000001:018f3c1e-7a2b-7c4d-8e9f-0123456789ab:7"
                .as_slice()
        );
    }

    #[test]
    fn aad_rejects_empty_or_ambiguous_vault_ids() {
        assert!(metadata().aad("").is_err());
        assert!(metadata().aad("vault:one").is_err());
        assert!(metadata().aad("vault\0one").is_err());
    }
}
