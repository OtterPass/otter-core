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

    pub fn complete(
        self,
        peer_bundle: &HybridCiphertextBundle,
        session_nonce: &[u8],
    ) -> Result<(DerivedKey, String), CryptoError> {
        let ct_arr = Array::try_from(peer_bundle.mlkem_ciphertext.as_slice())
            .map_err(|_| CryptoError::InvalidInput)?;
        let ct: Ciphertext = ct_arr;
        let pq_ss = Zeroizing::new(self.mlkem_dk.decapsulate(&ct));

        let transcript = compute_transcript_digest(
            &self.x25519_pub,
            &peer_bundle.x25519_public,
            &self.mlkem_ek_bytes,
            &peer_bundle.mlkem_ciphertext,
        )?;

        let peer_x25519 = UnparsedPublicKey::new(&X25519, &peer_bundle.x25519_public);
        agreement::agree_ephemeral(self.x25519_priv, &peer_x25519, |x25519_ss| {
            combine_hybrid_secrets(x25519_ss, pq_ss.as_slice(), &transcript, session_nonce)
        })
        .map_err(|_| CryptoError::OperationFailed)?
    }
}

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

    let mlkem_ciphertext = pq_ct.as_slice().to_vec();
    let transcript = compute_transcript_digest(
        &initiator_bundle.x25519_public,
        &x25519_public,
        &initiator_bundle.mlkem_encapsulation_key,
        &mlkem_ciphertext,
    )?;

    let peer_x25519 = UnparsedPublicKey::new(&X25519, &initiator_bundle.x25519_public);
    let (derived_key, sas) = agreement::agree_ephemeral(my_priv, &peer_x25519, |x25519_ss| {
        combine_hybrid_secrets(x25519_ss, pq_ss.as_slice(), &transcript, session_nonce)
    })
    .map_err(|_| CryptoError::OperationFailed)??;

    Ok((
        HybridCiphertextBundle {
            x25519_public,
            mlkem_ciphertext,
        },
        derived_key,
        sas,
    ))
}

fn compute_transcript_digest(
    init_x25519: &[u8; 32],
    resp_x25519: &[u8; 32],
    mlkem_ek: &[u8],
    mlkem_ct: &[u8],
) -> Result<[u8; 32], CryptoError> {
    let ek_len = u32::try_from(mlkem_ek.len()).map_err(|_| CryptoError::InvalidInput)?;
    let ct_len = u32::try_from(mlkem_ct.len()).map_err(|_| CryptoError::InvalidInput)?;
    let mut hasher = blake3::Hasher::new();
    hasher.update(b"otter:pq-transcript:");
    hasher.update(init_x25519);
    hasher.update(resp_x25519);
    hasher.update(&ek_len.to_be_bytes());
    hasher.update(mlkem_ek);
    hasher.update(&ct_len.to_be_bytes());
    hasher.update(mlkem_ct);
    Ok(*hasher.finalize().as_bytes())
}

fn combine_hybrid_secrets(
    x25519_ss: &[u8],
    mlkem_ss: &[u8],
    transcript_digest: &[u8; 32],
    session_nonce: &[u8],
) -> Result<(DerivedKey, String), CryptoError> {
    if session_nonce.is_empty() {
        return Err(CryptoError::InvalidInput);
    }
    let mut ikm = Zeroizing::new(Vec::with_capacity(
        x25519_ss.len() + mlkem_ss.len() + transcript_digest.len(),
    ));
    ikm.extend_from_slice(x25519_ss);
    ikm.extend_from_slice(mlkem_ss);
    ikm.extend_from_slice(transcript_digest);

    let prk = Salt::new(HKDF_SHA256, session_nonce).extract(&ikm);
    let mut key_raw = [0u8; KEY_LEN];
    prk.expand(&[b"otter:pq-pair-key"], Len32)
        .map_err(|_| CryptoError::OperationFailed)?
        .fill(&mut key_raw)
        .map_err(|_| CryptoError::OperationFailed)?;

    let mut sas_raw = Zeroizing::new([0u8; KEY_LEN]);
    prk.expand(&[b"otter:pq-pair-sas"], Len32)
        .map_err(|_| CryptoError::OperationFailed)?
        .fill(sas_raw.as_mut())
        .map_err(|_| CryptoError::OperationFailed)?;
    let code = u32::from_be_bytes([sas_raw[0], sas_raw[1], sas_raw[2], sas_raw[3]]) % 1_000_000;
    Ok((DerivedKey::from_bytes(key_raw)?, format!("{code:06}")))
}
