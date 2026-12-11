//! WebAuthn signing primitives (`ES256` P-256 & `Ed25519`) via `ring`.

use ring::{
    rand::SystemRandom,
    signature::{
        EcdsaKeyPair, Ed25519KeyPair, KeyPair, ECDSA_P256_SHA256_ASN1_SIGNING,
        ECDSA_P256_SHA256_FIXED_SIGNING,
    },
};
use zeroize::Zeroizing;

use crate::error::CryptoError;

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
            let _ = &ECDSA_P256_SHA256_FIXED_SIGNING;
            Ok(sig.as_ref().to_vec())
        }
        PasskeyAlgorithm::Ed25519 => {
            let pair = Ed25519KeyPair::from_pkcs8(pkcs8).map_err(|_| CryptoError::InvalidInput)?;
            Ok(pair.sign(message).as_ref().to_vec())
        }
    }
}
