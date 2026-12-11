//! Post-Quantum Hybrid Key Exchange (`ML-KEM-768` FIPS 203 + `X25519`) for QR device pairing and sync transport.

use std::fmt;

use ml_kem::{
    array::Array,
    kem::{Decapsulate, Encapsulate, Kem, KeyExport},
    ml_kem_768::{Ciphertext, DecapsulationKey, EncapsulationKey},
    MlKem768,
};
use ring::{
    agreement::{self, EphemeralPrivateKey, UnparsedPublicKey, X25519},
    hkdf::{KeyType, Salt, HKDF_SHA256},
    rand::SystemRandom,
};
use zeroize::Zeroizing;

use crate::{
    error::CryptoError,
    kdf::{DerivedKey, KEY_LEN},
};

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HybridPublicBundle {
    pub x25519_public: [u8; 32],
    pub mlkem_encapsulation_key: Vec<u8>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HybridCiphertextBundle {
    pub x25519_public: [u8; 32],
    pub mlkem_ciphertext: Vec<u8>,
}

pub struct HybridPairingInitiator {
    x25519_priv: EphemeralPrivateKey,
    x25519_pub: [u8; 32],
    mlkem_dk: DecapsulationKey,
    mlkem_ek_bytes: Vec<u8>,
}

impl fmt::Debug for HybridPairingInitiator {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("HybridPairingInitiator([REDACTED])")
    }
}

struct Len32;
impl KeyType for Len32 {
    fn len(&self) -> usize {
        KEY_LEN
    }
}

impl HybridPairingInitiator {
    pub fn generate() -> Result<Self, CryptoError> {
        let rng = SystemRandom::new();
        let x25519_priv = EphemeralPrivateKey::generate(&X25519, &rng)
            .map_err(|_| CryptoError::OperationFailed)?;
        let pub_bytes = x25519_priv
            .compute_public_key()
            .map_err(|_| CryptoError::OperationFailed)?;
        let mut x25519_pub = [0u8; 32];
        x25519_pub.copy_from_slice(pub_bytes.as_ref());

        let (mlkem_dk, mlkem_ek) = MlKem768::generate_keypair();
        let mlkem_ek_bytes = mlkem_ek.to_bytes().as_slice().to_vec();

        Ok(Self {
            x25519_priv,
            x25519_pub,
            mlkem_dk,
            mlkem_ek_bytes,
        })
    }

    pub fn public_bundle(&self) -> HybridPublicBundle {
        HybridPublicBundle {
            x25519_public: self.x25519_pub,
            mlkem_encapsulation_key: self.mlkem_ek_bytes.clone(),
        }
    }

    /// Completes hybrid PQ+classical key agreement and outputs `(aead_key, 6-digit SAS)`.
    pub fn complete(
        self,
        peer_bundle: &HybridCiphertextBundle,
        session_nonce: &[u8],
    ) -> Result<(DerivedKey, String), CryptoError> {
        let ct_arr = Array::try_from(peer_bundle.mlkem_ciphertext.as_slice())
            .map_err(|_| CryptoError::InvalidInput)?;
        let ct: Ciphertext = ct_arr;
        let pq_ss = Zeroizing::new(self.mlkem_dk.decapsulate(&ct));

        let peer_x25519 = UnparsedPublicKey::new(&X25519, &peer_bundle.x25519_public);
        agreement::agree_ephemeral(self.x25519_priv, &peer_x25519, |x25519_ss| {
            combine_hybrid_secrets(x25519_ss, pq_ss.as_slice(), session_nonce)
        })
        .map_err(|_| CryptoError::OperationFailed)?
    }
}

/// Responder encapsulates against initiator's public bundle, returning `(ciphertext_bundle, aead_key, 6-digit SAS)`.
pub fn respond_hybrid_pairing(
    initiator_bundle: &HybridPublicBundle,
    session_nonce: &[u8],
) -> Result<(HybridCiphertextBundle, DerivedKey, String), CryptoError> {
    let ek_arr = Array::try_from(initiator_bundle.mlkem_encapsulation_key.as_slice())
        .map_err(|_| CryptoError::InvalidInput)?;
    let ek = EncapsulationKey::new(&ek_arr).map_err(|_| CryptoError::InvalidInput)?;
    let (pq_ct, pq_ss) = ek.encapsulate();
    let pq_ss = Zeroizing::new(pq_ss);

    let rng = SystemRandom::new();
    let my_priv =
        EphemeralPrivateKey::generate(&X25519, &rng).map_err(|_| CryptoError::OperationFailed)?;
    let my_pub_bytes = my_priv
        .compute_public_key()
        .map_err(|_| CryptoError::OperationFailed)?;
    let mut x25519_public = [0u8; 32];
    x25519_public.copy_from_slice(my_pub_bytes.as_ref());

    let peer_x25519 = UnparsedPublicKey::new(&X25519, &initiator_bundle.x25519_public);
    let (derived_key, sas) = agreement::agree_ephemeral(my_priv, &peer_x25519, |x25519_ss| {
        combine_hybrid_secrets(x25519_ss, pq_ss.as_slice(), session_nonce)
    })
    .map_err(|_| CryptoError::OperationFailed)??;

    Ok((
        HybridCiphertextBundle {
            x25519_public,
            mlkem_ciphertext: pq_ct.as_slice().to_vec(),
        },
        derived_key,
        sas,
    ))
}

fn combine_hybrid_secrets(
    x25519_ss: &[u8],
    mlkem_ss: &[u8],
    session_nonce: &[u8],
) -> Result<(DerivedKey, String), CryptoError> {
    if session_nonce.is_empty() {
        return Err(CryptoError::InvalidInput);
    }
    let mut ikm = Zeroizing::new(Vec::with_capacity(x25519_ss.len() + mlkem_ss.len()));
    ikm.extend_from_slice(x25519_ss);
    ikm.extend_from_slice(mlkem_ss);

    let prk = Salt::new(HKDF_SHA256, session_nonce).extract(&ikm);
    let mut key_raw = [0u8; KEY_LEN];
    prk.expand(&[b"otter:pq-pair-key"], Len32)
        .map_err(|_| CryptoError::OperationFailed)?
        .fill(&mut key_raw)
        .map_err(|_| CryptoError::OperationFailed)?;

    let mut sas_raw = [0u8; KEY_LEN];
    prk.expand(&[b"otter:pq-pair-sas"], Len32)
        .map_err(|_| CryptoError::OperationFailed)?
        .fill(&mut sas_raw)
        .map_err(|_| CryptoError::OperationFailed)?;
    let code = u32::from_be_bytes([sas_raw[0], sas_raw[1], sas_raw[2], sas_raw[3]]) % 1_000_000;
    Ok((DerivedKey::from_bytes(key_raw)?, format!("{code:06}")))
}
