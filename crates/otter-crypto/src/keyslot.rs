use ring::{
    hmac,
    rand::{SecureRandom, SystemRandom},
};
use zeroize::Zeroizing;

use crate::{
    aead::{open_kc_aes256_gcm, seal_kc_aes256_gcm, CommittedSealedBox},
    error::CryptoError,
    kdf::{DerivedKey, KEY_LEN},
};

pub const KEYSLOT_FRAME_LEN: usize = 512;
const KEYSLOT_HEADER_LEN: usize = 4;
const MAX_KEYSLOT_PAYLOAD_LEN: usize = KEYSLOT_FRAME_LEN - KEYSLOT_HEADER_LEN;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum KeyslotKind {
    Primary2Skd = 1,
    BiometricHardware = 2,
    Fido2HmacSecret = 3,
    DuressDecoy = 4,
}

impl KeyslotKind {
    fn from_u8(val: u8) -> Result<Self, CryptoError> {
        match val {
            1 => Ok(Self::Primary2Skd),
            2 => Ok(Self::BiometricHardware),
            3 => Ok(Self::Fido2HmacSecret),
            4 => Ok(Self::DuressDecoy),
            _ => Err(CryptoError::InvalidInput),
        }
    }
}

pub fn seal_keyslot_frame(
    wrapping_key: &DerivedKey,
    kind: KeyslotKind,
    flags: u8,
    payload: &[u8],
    aad: &[u8],
) -> Result<CommittedSealedBox, CryptoError> {
    let payload_len = u16::try_from(payload.len()).map_err(|_| CryptoError::InvalidInput)?;
    if payload.len() > MAX_KEYSLOT_PAYLOAD_LEN {
        return Err(CryptoError::InvalidInput);
    }

    let mut frame = Zeroizing::new([0u8; KEYSLOT_FRAME_LEN]);
    SystemRandom::new()
        .fill(frame.as_mut())
        .map_err(|_| CryptoError::OperationFailed)?;

    frame[0] = kind as u8;
    frame[1] = flags;
    let len_be = payload_len.to_be_bytes();
    frame[2] = len_be[0];
    frame[3] = len_be[1];
    frame[KEYSLOT_HEADER_LEN..KEYSLOT_HEADER_LEN + payload.len()].copy_from_slice(payload);

    seal_kc_aes256_gcm(wrapping_key, frame.as_ref(), aad)
}

pub fn open_keyslot_frame(
    wrapping_key: &DerivedKey,
    sealed: &CommittedSealedBox,
    aad: &[u8],
) -> Result<(KeyslotKind, u8, Zeroizing<Vec<u8>>), CryptoError> {
    let frame = open_kc_aes256_gcm(wrapping_key, sealed, aad)?;
    if frame.len() != KEYSLOT_FRAME_LEN {
        return Err(CryptoError::OperationFailed);
    }

    let kind = KeyslotKind::from_u8(frame[0])?;
    let flags = frame[1];
    let payload_len = usize::from(u16::from_be_bytes([frame[2], frame[3]]));
    if payload_len > MAX_KEYSLOT_PAYLOAD_LEN {
        return Err(CryptoError::OperationFailed);
    }

    Ok((
        kind,
        flags,
        Zeroizing::new(frame[KEYSLOT_HEADER_LEN..KEYSLOT_HEADER_LEN + payload_len].to_vec()),
    ))
}

/// Unwraps a 32-byte key from a keyslot directly into a guarded [`DerivedKey`] page.
pub fn open_keyslot_to_derived_key(
    wrapping_key: &DerivedKey,
    sealed: &CommittedSealedBox,
    aad: &[u8],
) -> Result<(KeyslotKind, u8, DerivedKey), CryptoError> {
    let frame = open_kc_aes256_gcm(wrapping_key, sealed, aad)?;
    if frame.len() != KEYSLOT_FRAME_LEN {
        return Err(CryptoError::OperationFailed);
    }

    let kind = KeyslotKind::from_u8(frame[0])?;
    let flags = frame[1];
    let payload_len = usize::from(u16::from_be_bytes([frame[2], frame[3]]));
    if payload_len != KEY_LEN {
        return Err(CryptoError::OperationFailed);
    }
    let mut raw = [0u8; KEY_LEN];
    raw.copy_from_slice(&frame[KEYSLOT_HEADER_LEN..KEYSLOT_HEADER_LEN + KEY_LEN]);
    Ok((kind, flags, DerivedKey::from_bytes(raw)?))
}

pub fn compute_audit_chain_mac(
    merkle_integrity_key: &DerivedKey,
    prev_mac: &[u8; KEY_LEN],
    sequence: u64,
    timestamp_ms: u64,
    event_kind: &str,
    payload_digest: &[u8; KEY_LEN],
) -> Result<[u8; KEY_LEN], CryptoError> {
    let event_len = u32::try_from(event_kind.len()).map_err(|_| CryptoError::InvalidInput)?;
    merkle_integrity_key.expose_read(|kb| {
        let signing_key = hmac::Key::new(hmac::HMAC_SHA256, kb);
        let mut ctx = hmac::Context::with_key(&signing_key);
        ctx.update(b"otter:audit:");
        ctx.update(prev_mac);
        ctx.update(&sequence.to_be_bytes());
        ctx.update(&timestamp_ms.to_be_bytes());
        ctx.update(&event_len.to_be_bytes());
        ctx.update(event_kind.as_bytes());
        ctx.update(payload_digest);
        let tag = ctx.sign();

        let mut out = [0u8; KEY_LEN];
        out.copy_from_slice(tag.as_ref());
        out
    })
}
