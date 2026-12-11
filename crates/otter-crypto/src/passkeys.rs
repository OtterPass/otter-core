//! WebAuthn signing primitives (`ES256` P-256 & `Ed25519`) and ephemeral X25519 pairing keys via `ring`.

use ring::{
    agreement::{self, EphemeralPrivateKey, UnparsedPublicKey, X25519},
    hkdf::{KeyType, Salt, HKDF_SHA256},
    rand::SystemRandom,
    signature::{
        EcdsaKeyPair, Ed25519KeyPair, KeyPair, ECDSA_P256_SHA256_ASN1_SIGNING,
        ECDSA_P256_SHA256_FIXED_SIGNING,
    },
};
use zeroize::Zeroizing;

use crate::{
    error::CryptoError,
    kdf::{DerivedKey, KEY_LEN},
};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PasskeyAlgorithm {
    Es256,
    Ed25519,
}

/// Generates a PKCS#8 v2 keypair for WebAuthn passkeys (`ES256` or `Ed25519`).
pub fn generate_passkey_pkcs8(alg: PasskeyAlgorithm) -> Result<Zeroizing<Vec<u8>>, CryptoError> {
    let rng = SystemRandom::new();
    let doc = match alg {
        PasskeyAlgorithm::Es256 => {
            EcdsaKeyPair::generate_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, &rng)
                .map_err(|_| CryptoError::OperationFailed)?
        }
        PasskeyAlgorithm::Ed25519 => {
            Ed25519KeyPair::generate_pkcs8(&rng).map_err(|_| CryptoError::OperationFailed)?
        }
    };
    Ok(Zeroizing::new(doc.as_ref().to_vec()))
}

/// Returns the uncompressed/raw public key bytes for a stored PKCS#8 passkey.
pub fn passkey_public_key(alg: PasskeyAlgorithm, pkcs8: &[u8]) -> Result<Vec<u8>, CryptoError> {
    let rng = SystemRandom::new();
    match alg {
        PasskeyAlgorithm::Es256 => {
            let pair = EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, pkcs8, &rng)
                .map_err(|_| CryptoError::InvalidInput)?;
            Ok(pair.public_key().as_ref().to_vec())
        }
        PasskeyAlgorithm::Ed25519 => {
            let pair = Ed25519KeyPair::from_pkcs8(pkcs8).map_err(|_| CryptoError::InvalidInput)?;
            Ok(pair.public_key().as_ref().to_vec())
        }
    }
}

/// Signs WebAuthn assertion payload (`authenticatorData || clientDataHash`).
/// `ES256` emits ASN.1 DER per WebAuthn specification; `Es256` fixed signature helper is also handled cleanly.
pub fn sign_passkey_assertion(
    alg: PasskeyAlgorithm,
    pkcs8: &[u8],
    message: &[u8],
) -> Result<Vec<u8>, CryptoError> {
    let rng = SystemRandom::new();
    match alg {
        PasskeyAlgorithm::Es256 => {
            let pair = EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, pkcs8, &rng)
                .map_err(|_| CryptoError::InvalidInput)?;
            let sig = pair
                .sign(&rng, message)
                .map_err(|_| CryptoError::OperationFailed)?;
            let _ = &ECDSA_P256_SHA256_FIXED_SIGNING; // reserve fixed option cleanly if needed
            Ok(sig.as_ref().to_vec())
        }
        PasskeyAlgorithm::Ed25519 => {
            let pair = Ed25519KeyPair::from_pkcs8(pkcs8).map_err(|_| CryptoError::InvalidInput)?;
            Ok(pair.sign(message).as_ref().to_vec())
        }
    }
}

struct PairingLen32;
impl KeyType for PairingLen32 {
    fn len(&self) -> usize {
        KEY_LEN
    }
}

/// Generates an ephemeral X25519 keypair for Android <-> Desktop QR pairing.
pub fn generate_pairing_keypair() -> Result<(EphemeralPrivateKey, Vec<u8>), CryptoError> {
    let rng = SystemRandom::new();
    let priv_key =
        EphemeralPrivateKey::generate(&X25519, &rng).map_err(|_| CryptoError::OperationFailed)?;
    let pub_key = priv_key
        .compute_public_key()
        .map_err(|_| CryptoError::OperationFailed)?;
    Ok((priv_key, pub_key.as_ref().to_vec()))
}

/// Completes ephemeral X25519 key agreement and derives `(pairing_aead_key, 6-digit SAS code)`.
pub fn complete_pairing_key_agreement(
    my_private: EphemeralPrivateKey,
    peer_public_bytes: &[u8],
    session_nonce: &[u8],
) -> Result<(DerivedKey, String), CryptoError> {
    let peer_pub = UnparsedPublicKey::new(&X25519, peer_public_bytes);
    let (key, sas) = agreement::agree_ephemeral(my_private, &peer_pub, |shared_secret| {
        let prk = Salt::new(HKDF_SHA256, session_nonce).extract(shared_secret);
        let mut raw_key = Zeroizing::new([0u8; KEY_LEN]);
        prk.expand(&[b"otter:device-pair-key"], PairingLen32)
            .map_err(|_| CryptoError::OperationFailed)?
            .fill(raw_key.as_mut())
            .map_err(|_| CryptoError::OperationFailed)?;

        let mut sas_bytes = [0u8; KEY_LEN];
        prk.expand(&[b"otter:device-pair-sas"], PairingLen32)
            .map_err(|_| CryptoError::OperationFailed)?
            .fill(&mut sas_bytes)
            .map_err(|_| CryptoError::OperationFailed)?;
        let code = u32::from_be_bytes([sas_bytes[0], sas_bytes[1], sas_bytes[2], sas_bytes[3]])
            % 1_000_000;
        Ok::<_, CryptoError>((DerivedKey::from_bytes(*raw_key), format!("{code:06}")))
    })
    .map_err(|_| CryptoError::OperationFailed)??;

    Ok((key, sas))
}
