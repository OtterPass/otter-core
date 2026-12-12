//! Vault envelope round-trip, binding, history, and redaction tests.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use otter_crypto::{seal_kc_aes256_gcm, CryptoError, DerivedKey};
use otter_vault::{
    AuthenticatorItem, BillingAddress, CardItem, CustomField, EnvironmentEntry, HistoryEntry,
    ItemEnvelope, ItemId, ItemMetadata, ItemPayload, LoginItem, OtpAlgorithm, OtpConfig, OtpKind,
    PasskeyAlgorithm, PasskeyCredential, PasskeyItem, RecoveryCode, SecretBytes,
    SecretEnvironmentItem, SecretString, SecureNoteItem, SshAlgorithm, SshKeyItem, SshPromptPolicy,
    VaultError, VaultItem,
};

const VAULT_ID: &str = "vault-01945000-0000-7000-8000-000000000001";
const ITEM_AAD: &[u8] =
    b"otter:item:vault-01945000-0000-7000-8000-000000000001:018f3c1e-7a2b-7c4d-8e9f-0123456789ab:1";

fn item_seal_key() -> DerivedKey {
    DerivedKey::from_bytes([0x42; 32]).unwrap()
}

fn item_id() -> ItemId {
    ItemId::parse("018f3c1e-7a2b-7c4d-8e9f-0123456789ab").unwrap()
}

fn metadata(revision: u64) -> ItemMetadata {
    ItemMetadata {
        item_id: item_id(),
        revision,
        updated_at_ms: 1_700_000_000_000,
        deleted_at_ms: None,
    }
}

fn open_at(
    envelope: &ItemEnvelope,
    key: &DerivedKey,
    revision: u64,
) -> Result<VaultItem, VaultError> {
    envelope.open(key, VAULT_ID, item_id(), revision)
}

fn raw_envelope(plaintext: &[u8], aad: &[u8]) -> ItemEnvelope {
    let sealed = seal_kc_aes256_gcm(&item_seal_key(), plaintext, aad).unwrap();
    let metadata = metadata(1);
    ItemEnvelope {
        item_id: metadata.item_id,
        revision: metadata.revision,
        updated_at_ms: metadata.updated_at_ms,
        deleted_at_ms: metadata.deleted_at_ms,
        nonce: sealed.nonce,
        commitment: sealed.commitment,
        ciphertext: sealed.ciphertext,
    }
}

fn otp_config() -> OtpConfig {
    OtpConfig {
        kind: OtpKind::Totp,
        secret: SecretBytes::new(b"otp-secret".to_vec()),
        digits: 6,
        period_secs: 30,
        counter: 0,
        algorithm: OtpAlgorithm::Sha1,
        issuer: "Otter".to_owned(),
        account: "person@example.com".to_owned(),
    }
}

fn login() -> LoginItem {
    LoginItem {
        title: "Example".to_owned(),
        urls: vec!["https://example.com".to_owned()],
        username: "person@example.com".to_owned(),
        password: SecretString::new("hunter2"),
        totp: Some(otp_config()),
        passkeys: vec![passkey_credential()],
        recovery_codes: vec![RecoveryCode {
            code: SecretString::new("recovery-code"),
            used: false,
        }],
        custom_fields: vec![CustomField {
            name: "security question".to_owned(),
            value: SecretString::new("blue"),
        }],
        notes: SecretString::new("private note"),
    }
}

fn passkey_credential() -> PasskeyCredential {
    PasskeyCredential {
        credential_id: vec![1, 2, 3, 4],
        user_handle: vec![5, 6, 7, 8],
        user_name: "person@example.com".to_owned(),
        algorithm: PasskeyAlgorithm::Es256,
        pkcs8_private_key: SecretBytes::new(vec![9; 32]),
        sign_count: 7,
        prf_supported: true,
    }
}

fn ssh_key() -> SshKeyItem {
    SshKeyItem {
        title: "work key".to_owned(),
        algorithm: SshAlgorithm::Ed25519,
        pkcs8_private_key: SecretBytes::new(vec![0xAA; 48]),
        openssh_public_key: "ssh-ed25519 AAAA test".to_owned(),
        sha256_fingerprint: "SHA256:abc".to_owned(),
        allowed_hosts: vec!["git.example.com".to_owned()],
        prompt_policy: SshPromptPolicy::OncePerSession,
    }
}

fn card() -> CardItem {
    CardItem {
        title: "personal card".to_owned(),
        cardholder: "A Person".to_owned(),
        pan: SecretString::new("4111111111111111"),
        expiry_month: 12,
        expiry_year: 2030,
        cvv: SecretString::new("123"),
        billing: Some(BillingAddress {
            line1: "1 Main St".to_owned(),
            line2: String::new(),
            city: "Springfield".to_owned(),
            region: "CA".to_owned(),
            postal_code: "90210".to_owned(),
            country: "US".to_owned(),
        }),
    }
}

fn note() -> SecureNoteItem {
    SecureNoteItem {
        title: "note".to_owned(),
        body: SecretString::new("secret body"),
        protected_fields: vec![CustomField {
            name: "pin".to_owned(),
            value: SecretString::new("0000"),
        }],
    }
}

fn all_payloads() -> Vec<ItemPayload> {
    vec![
        ItemPayload::Login(login()),
        ItemPayload::Passkey(PasskeyItem {
            rp_id: "example.com".to_owned(),
            rp_name: "Example".to_owned(),
            credential: passkey_credential(),
            created_at_ms: 1_700_000_000_000,
            last_used_at_ms: Some(1_700_000_100_000),
        }),
        ItemPayload::Authenticator(AuthenticatorItem {
            config: otp_config(),
        }),
        ItemPayload::SshKey(ssh_key()),
        ItemPayload::SecureNote(note()),
        ItemPayload::Card(card()),
        ItemPayload::SecretEnvironment(SecretEnvironmentItem {
            name: "dev".to_owned(),
            vars: vec![EnvironmentEntry {
                key: "API_TOKEN".to_owned(),
                value: SecretString::new("token"),
            }],
        }),
    ]
}

#[test]
fn round_trips_every_item_type() {
    for payload in all_payloads() {
        let item = VaultItem::new(payload);
        let envelope = ItemEnvelope::seal(&item_seal_key(), VAULT_ID, metadata(1), &item).unwrap();
        assert_eq!(open_at(&envelope, &item_seal_key(), 1).unwrap(), item);
    }
}

#[test]
fn wrong_key_is_rejected() {
    let item = VaultItem::new(ItemPayload::Login(login()));
    let envelope = ItemEnvelope::seal(&item_seal_key(), VAULT_ID, metadata(1), &item).unwrap();
    let other_key = DerivedKey::from_bytes([0x24; 32]).unwrap();
    assert!(matches!(
        open_at(&envelope, &other_key, 1),
        Err(VaultError::Crypto(_))
    ));
}

#[test]
fn tampered_revision_is_rejected() {
    let item = VaultItem::new(ItemPayload::Login(login()));
    let mut envelope = ItemEnvelope::seal(&item_seal_key(), VAULT_ID, metadata(1), &item).unwrap();
    envelope.revision = 2;

    assert_eq!(
        open_at(&envelope, &item_seal_key(), 1),
        Err(VaultError::InvalidPayload)
    );
    assert!(matches!(
        open_at(&envelope, &item_seal_key(), 2),
        Err(VaultError::Crypto(_))
    ));
}

#[test]
fn tampered_item_id_is_rejected() {
    let item = VaultItem::new(ItemPayload::Login(login()));
    let mut envelope = ItemEnvelope::seal(&item_seal_key(), VAULT_ID, metadata(1), &item).unwrap();
    envelope.item_id = ItemId::generate().unwrap();

    // The envelope's own id is used only to build the AAD here; the ciphertext
    // was sealed under the original id, so the tag check fails.
    assert!(matches!(
        envelope.open(&item_seal_key(), VAULT_ID, envelope.item_id, 1),
        Err(VaultError::Crypto(_))
    ));
}

#[test]
fn envelope_swapped_to_another_row_is_rejected() {
    let item = VaultItem::new(ItemPayload::Login(login()));
    let envelope = ItemEnvelope::seal(&item_seal_key(), VAULT_ID, metadata(1), &item).unwrap();

    let other_item_id = ItemId::generate().unwrap();
    assert_eq!(
        envelope.open(&item_seal_key(), VAULT_ID, other_item_id, 1),
        Err(VaultError::InvalidPayload)
    );
}

#[test]
fn cross_vault_envelope_is_rejected() {
    let item = VaultItem::new(ItemPayload::Login(login()));
    let envelope = ItemEnvelope::seal(&item_seal_key(), VAULT_ID, metadata(1), &item).unwrap();

    let other_vault = "vault-01945000-0000-7000-8000-000000000002";
    assert!(matches!(
        envelope.open(&item_seal_key(), other_vault, item_id(), 1),
        Err(VaultError::Crypto(_))
    ));
}

#[test]
fn ambiguous_vault_id_is_rejected() {
    let item = VaultItem::new(ItemPayload::Login(login()));
    for vault_id in ["", "vault:broken"] {
        assert_eq!(
            ItemEnvelope::seal(&item_seal_key(), vault_id, metadata(1), &item),
            Err(VaultError::InvalidVaultId)
        );
    }
}

#[test]
fn tampered_ciphertext_and_commitment_are_rejected() {
    let item = VaultItem::new(ItemPayload::Login(login()));
    let envelope = ItemEnvelope::seal(&item_seal_key(), VAULT_ID, metadata(1), &item).unwrap();

    let mut ciphertext = envelope.clone();
    ciphertext.ciphertext[0] ^= 0x01;
    assert!(matches!(
        open_at(&ciphertext, &item_seal_key(), 1),
        Err(VaultError::Crypto(_))
    ));

    let mut commitment = envelope;
    commitment.commitment[0] ^= 0x01;
    assert!(matches!(
        open_at(&commitment, &item_seal_key(), 1),
        Err(VaultError::Crypto(_))
    ));
}

#[test]
fn history_is_capped_and_ordered() {
    let payload = ItemPayload::SecureNote(note());
    let mut item = VaultItem::new(payload.clone());
    for revision in 0..25 {
        item.record_previous(payload.clone(), revision, revision);
    }
    assert_eq!(item.history.len(), VaultItem::MAX_HISTORY);
    assert_eq!(item.history[0].revision, 15);
    assert_eq!(item.history[9].revision, 24);

    let envelope = ItemEnvelope::seal(&item_seal_key(), VAULT_ID, metadata(25), &item).unwrap();
    assert_eq!(open_at(&envelope, &item_seal_key(), 25).unwrap(), item);
}

#[test]
fn invalid_history_is_rejected() {
    let payload = ItemPayload::SecureNote(note());
    let mut item = VaultItem::new(payload.clone());
    item.record_previous(payload.clone(), 1, 1);
    item.record_previous(payload, 2, 2);

    let too_old_current = ItemMetadata {
        revision: 1,
        ..metadata(1)
    };
    assert_eq!(
        ItemEnvelope::seal(&item_seal_key(), VAULT_ID, too_old_current, &item),
        Err(VaultError::InvalidPayload)
    );

    let out_of_order = VaultItem {
        payload: ItemPayload::SecureNote(note()),
        history: vec![
            HistoryEntry {
                revision: 2,
                updated_at_ms: 2,
                payload: item.payload.clone(),
            },
            HistoryEntry {
                revision: 1,
                updated_at_ms: 1,
                payload: item.payload.clone(),
            },
        ],
    };
    assert_eq!(
        ItemEnvelope::seal(&item_seal_key(), VAULT_ID, metadata(3), &out_of_order),
        Err(VaultError::InvalidPayload)
    );
}

#[test]
fn tampered_history_inside_valid_ciphertext_is_rejected() {
    let payload = ItemPayload::SecureNote(note());
    let mut bad = VaultItem::new(payload.clone());
    bad.record_previous(payload.clone(), 1, 1);
    bad.record_previous(payload, 2, 2);

    let plaintext = serde_json::to_vec(&bad).unwrap();
    let envelope = raw_envelope(&plaintext, ITEM_AAD);
    assert_eq!(
        open_at(&envelope, &item_seal_key(), 1),
        Err(VaultError::InvalidPayload)
    );
}

#[test]
fn envelope_uses_the_spec_aad_bytes() {
    let item = VaultItem::new(ItemPayload::SecureNote(note()));
    let plaintext = serde_json::to_vec(&item).unwrap();
    let envelope = raw_envelope(&plaintext, ITEM_AAD);
    assert_eq!(open_at(&envelope, &item_seal_key(), 1).unwrap(), item);
}

#[test]
fn secrets_are_redacted_in_debug_output() {
    let login = login();
    let debug = format!("{login:?}");
    assert!(!debug.contains("hunter2"));
    assert!(!debug.contains("otp-secret"));
    assert!(!debug.contains("private note"));
    assert!(debug.contains("REDACTED"));
}

#[test]
fn envelope_json_contains_only_public_metadata() {
    let item = VaultItem::new(ItemPayload::Login(login()));
    let envelope = ItemEnvelope::seal(&item_seal_key(), VAULT_ID, metadata(1), &item).unwrap();
    let json = serde_json::to_string(&envelope).unwrap();
    assert!(!json.contains("hunter2"));
    assert!(!json.contains("example.com"));

    let value: serde_json::Value = serde_json::from_str(&json).unwrap();
    assert_eq!(value["item_id"], item_id().to_string());
    assert_eq!(value["revision"], 1);
    assert!(value.get("ciphertext").is_some());

    let decoded: ItemEnvelope = serde_json::from_str(&json).unwrap();
    assert_eq!(decoded, envelope);
    assert_eq!(open_at(&decoded, &item_seal_key(), 1).unwrap(), item);
}

#[test]
fn tombstone_metadata_round_trips() {
    let item = VaultItem::new(ItemPayload::SecureNote(note()));
    let metadata = ItemMetadata {
        deleted_at_ms: Some(1_700_000_200_000),
        ..metadata(2)
    };
    let envelope = ItemEnvelope::seal(&item_seal_key(), VAULT_ID, metadata, &item).unwrap();
    assert_eq!(envelope.deleted_at_ms, metadata.deleted_at_ms);
    assert_eq!(open_at(&envelope, &item_seal_key(), 2).unwrap(), item);
}

#[test]
fn timestamps_are_not_aad_bound() {
    let item = VaultItem::new(ItemPayload::SecureNote(note()));
    let mut envelope = ItemEnvelope::seal(&item_seal_key(), VAULT_ID, metadata(1), &item).unwrap();
    envelope.updated_at_ms += 1;
    envelope.deleted_at_ms = Some(1_700_000_200_000);

    // Spec AAD covers only vault_id, item_id, and revision. The storage/sync
    // layer must authenticate timestamps and tombstones separately.
    assert_eq!(open_at(&envelope, &item_seal_key(), 1).unwrap(), item);
}

#[test]
fn short_ciphertext_is_rejected() {
    let item = VaultItem::new(ItemPayload::Login(login()));
    let mut envelope = ItemEnvelope::seal(&item_seal_key(), VAULT_ID, metadata(1), &item).unwrap();
    envelope.ciphertext.truncate(15);
    assert_eq!(
        open_at(&envelope, &item_seal_key(), 1),
        Err(VaultError::Crypto(CryptoError::InvalidInput))
    );
}

#[test]
fn malformed_envelope_json_is_rejected() {
    assert!(serde_json::from_str::<ItemEnvelope>("not json").is_err());
    assert!(serde_json::from_str::<ItemEnvelope>("{}").is_err());
}

#[test]
fn crypto_errors_stay_generic() {
    let item = VaultItem::new(ItemPayload::Login(login()));
    let mut envelope = ItemEnvelope::seal(&item_seal_key(), VAULT_ID, metadata(1), &item).unwrap();
    envelope.ciphertext[0] ^= 0x01;
    assert!(matches!(
        open_at(&envelope, &item_seal_key(), 1),
        Err(VaultError::Crypto(CryptoError::OperationFailed))
    ));
}

#[test]
fn generated_item_ids_are_v4() {
    let id = ItemId::generate().unwrap();
    assert_eq!(id.as_uuid().get_version_num(), 4);
}
