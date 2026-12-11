//! `OT1` 128-bit Secret Key codec using Crockford Base32 and a CRC-5 typo check symbol.

use ring::rand::{SecureRandom, SystemRandom};
use subtle::ConstantTimeEq;
use zeroize::{Zeroize, Zeroizing};

use crate::{
    error::CryptoError,
    memory::{lock_bytes, unlock_bytes},
};

pub const SECRET_KEY_LEN: usize = 16;
const CROCKFORD_ALPHABET: &[u8; 32] = b"0123456789ABCDEFGHJKMNPQRSTVWXYZ";
const PAYLOAD_CHARS: usize = 26; // 26 * 5 = 130 bits (128 key bits + 2 zero pad bits)
const TOTAL_BODY_CHARS: usize = PAYLOAD_CHARS + 1; // + 1 CRC-5 check symbol

/// 128-bit client Secret Key protecting remote sync and external backups alongside Master Password.
#[derive(Clone)]
pub struct SecretKey([u8; SECRET_KEY_LEN]);

impl SecretKey {
    /// Generates a fresh 128-bit Secret Key from the OS CSPRNG.
    pub fn generate() -> Result<Self, CryptoError> {
        let rng = SystemRandom::new();
        let mut bytes = [0u8; SECRET_KEY_LEN];
        rng.fill(&mut bytes)
            .map_err(|_| CryptoError::OperationFailed)?;
        Ok(Self::from_bytes(bytes))
    }

    pub fn from_bytes(bytes: [u8; SECRET_KEY_LEN]) -> Self {
        let key = Self(bytes);
        lock_bytes(&key.0);
        key
    }

    pub fn as_bytes(&self) -> &[u8; SECRET_KEY_LEN] {
        &self.0
    }

    /// Formats as canonical `OT1-XXXXXX-XXXXXX-XXXXXX-XXXXXX-XXX` (32 body+prefix+hyphens).
    pub fn to_ot1_string(&self) -> Zeroizing<String> {
        let mut symbols = [0u8; TOTAL_BODY_CHARS];
        let mut bit_buf: u16 = 0;
        let mut bit_count: u8 = 0;
        let mut sym_idx: usize = 0;

        for &byte in &self.0 {
            bit_buf = (bit_buf << 8) | u16::from(byte);
            bit_count += 8;
            while bit_count >= 5 {
                bit_count -= 5;
                let idx = ((bit_buf >> bit_count) & 0x1F) as usize;
                symbols[sym_idx] = CROCKFORD_ALPHABET[idx];
                sym_idx += 1;
            }
        }
        if bit_count > 0 {
            // Left-aligned with 2 zero pad bits (`128 + 2 = 130 = 26 * 5`).
            let idx = ((bit_buf << (5 - bit_count)) & 0x1F) as usize;
            symbols[sym_idx] = CROCKFORD_ALPHABET[idx];
        }

        let check_val = crc5_ot1(&self.0) as usize;
        symbols[PAYLOAD_CHARS] = CROCKFORD_ALPHABET[check_val];

        let mut out = String::with_capacity(36);
        out.push_str("OT1-");
        for (i, &ch) in symbols.iter().enumerate() {
            if i == 6 || i == 12 || i == 18 || i == 24 {
                out.push('-');
            }
            out.push(char::from(ch));
        }
        symbols.zeroize();
        Zeroizing::new(out)
    }

    /// Parses and checksum-validates an `OT1` Secret Key (tolerating spaces, hyphens, case, `O/0`, `I/L/1`).
    pub fn parse_ot1(input: &str) -> Result<Self, CryptoError> {
        let mut clean = Zeroizing::new(String::with_capacity(input.len()));
        for ch in input.chars() {
            if ch == '-' || ch.is_whitespace() {
                continue;
            }
            if !ch.is_ascii() {
                return Err(CryptoError::InvalidSecretKey);
            }
            clean.push(ch.to_ascii_uppercase());
        }

        let body = clean
            .strip_prefix("OT1")
            .ok_or(CryptoError::InvalidSecretKey)?;
        if body.len() != TOTAL_BODY_CHARS {
            return Err(CryptoError::InvalidSecretKey);
        }

        let mut decoded = Zeroizing::new([0u8; TOTAL_BODY_CHARS]);
        for (i, b) in body.bytes().enumerate() {
            decoded[i] = decode_crockford(b).ok_or(CryptoError::InvalidSecretKey)?;
        }

        let mut key_bytes = Zeroizing::new([0u8; SECRET_KEY_LEN]);
        let mut bit_buf: u16 = 0;
        let mut bit_count: u8 = 0;
        let mut byte_idx: usize = 0;

        for &val in &decoded[..PAYLOAD_CHARS] {
            bit_buf = (bit_buf << 5) | u16::from(val);
            bit_count += 5;
            if bit_count >= 8 {
                bit_count -= 8;
                key_bytes[byte_idx] = ((bit_buf >> bit_count) & 0xFF) as u8;
                byte_idx += 1;
            }
        }
        // The 2 trailing padding bits in symbol 25 must be zero for canonical encoding.
        let remaining_mask = (1u16 << bit_count) - 1;
        if (bit_buf & remaining_mask) != 0 {
            return Err(CryptoError::InvalidSecretKey);
        }

        let expected_check = crc5_ot1(&key_bytes);
        let actual_check = decoded[PAYLOAD_CHARS];
        if !bool::from(expected_check.ct_eq(&actual_check)) {
            return Err(CryptoError::InvalidChecksum);
        }

        Ok(Self::from_bytes(*key_bytes))
    }
}

impl Zeroize for SecretKey {
    fn zeroize(&mut self) {
        self.0.zeroize();
    }
}

impl Drop for SecretKey {
    fn drop(&mut self) {
        self.zeroize();
        unlock_bytes(&self.0);
    }
}

/// Deterministic CRC-5 (`x^5 + x^2 + 1`, poly `0x05`, init `0x1F`) over `b"OT1" || bytes`.
fn crc5_ot1(bytes: &[u8; SECRET_KEY_LEN]) -> u8 {
    let mut crc: u8 = 0x1F;
    for &b in b"OT1".iter().chain(bytes.iter()) {
        crc ^= (b >> 3) & 0x1F;
        for bit_idx in (0..8).rev() {
            let msb = (crc & 0x10) != 0;
            crc = ((crc << 1) & 0x1F) | ((b >> bit_idx) & 1);
            if msb {
                crc ^= 0x05;
            }
        }
    }
    for _ in 0..5 {
        let msb = (crc & 0x10) != 0;
        crc = (crc << 1) & 0x1F;
        if msb {
            crc ^= 0x05;
        }
    }
    crc & 0x1F
}

fn decode_crockford(b: u8) -> Option<u8> {
    let normalized = match b {
        b'O' => b'0',
        b'I' | b'L' => b'1',
        other => other,
    };
    CROCKFORD_ALPHABET
        .iter()
        .position(|&c| c == normalized)
        .map(|pos| pos as u8)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ot1_roundtrip_normalization_and_checksum() {
        let raw = [
            0x00, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0xAA, 0xBB, 0xCC, 0xDD,
            0xEE, 0xFF,
        ];
        let sk = SecretKey::from_bytes(raw);
        let formatted = sk.to_ot1_string();
        assert!(formatted.starts_with("OT1-"));
        assert_eq!(formatted.len(), 35); // "OT1-" (4) + 27 chars + 4 hyphens

        // Exact parse
        let parsed = SecretKey::parse_ot1(&formatted).expect("valid OT1 must parse");
        assert_eq!(parsed.as_bytes(), &raw);

        // Lowercase, no hyphens, spaces, and O->0, I/L->1 tolerance across the body
        let messy_body = formatted[4..]
            .to_ascii_lowercase()
            .replace('-', " ")
            .replace('0', "o")
            .replace('1', "l");
        let messy = format!("ot1 {messy_body}");
        let parsed_messy = SecretKey::parse_ot1(&messy).expect("normalized OT1 must parse");
        assert_eq!(parsed_messy.as_bytes(), &raw);

        // Flip any character -> checksum catches typo before KDF
        let mut chars: Vec<char> = formatted.chars().collect();
        chars[6] = if chars[6] == 'A' { 'B' } else { 'A' };
        let mutated: String = chars.into_iter().collect();
        assert_eq!(
            SecretKey::parse_ot1(&mutated).err(),
            Some(CryptoError::InvalidChecksum)
        );
    }
}
