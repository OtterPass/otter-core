//! `OT1` 128-bit Secret Key codec using Crockford Base32 and a GF(32) Damm check symbol.

use std::{fmt, ops::Deref};

use ring::rand::{SecureRandom, SystemRandom};
use subtle::ConstantTimeEq;
use zeroize::{Zeroize, Zeroizing};

use crate::{
    error::CryptoError,
    memory::{lock_bytes, unlock_bytes},
};

pub const SECRET_KEY_LEN: usize = 16;
pub(crate) const CROCKFORD_ALPHABET: &[u8; 32] = b"0123456789ABCDEFGHJKMNPQRSTVWXYZ";
const PAYLOAD_CHARS: usize = 26; // 26 * 5 = 130 bits (128 key bits + 2 zero pad bits)
const TOTAL_BODY_CHARS: usize = PAYLOAD_CHARS + 1; // + 1 GF(32) Damm check symbol
const OT1_FORMATTED_LEN: usize = 35; // "OT1-" + 27 body chars + 4 hyphens

/// Stack-allocated, auto-zeroizing `OT1` string buffer (`0` heap allocations).
pub struct Ot1StackBuf([u8; OT1_FORMATTED_LEN]);

impl Ot1StackBuf {
    pub fn as_str(&self) -> &str {
        // SAFETY: Always constructed strictly from ASCII Crockford + `-` + `OT1` prefix.
        unsafe { std::str::from_utf8_unchecked(&self.0) }
    }
}

impl Deref for Ot1StackBuf {
    type Target = str;

    fn deref(&self) -> &Self::Target {
        self.as_str()
    }
}

impl Zeroize for Ot1StackBuf {
    fn zeroize(&mut self) {
        self.0.zeroize();
    }
}

impl fmt::Debug for Ot1StackBuf {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Ot1StackBuf([REDACTED])")
    }
}

impl Drop for Ot1StackBuf {
    fn drop(&mut self) {
        self.zeroize();
    }
}

/// 128-bit client Secret Key protecting remote sync and external backups alongside Master Password.
pub struct SecretKey([u8; SECRET_KEY_LEN]);

impl fmt::Debug for SecretKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("SecretKey([REDACTED])")
    }
}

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

    /// Formats as canonical `OT1-XXXXXX-XXXXXX-XXXXXX-XXXXXX-XXX` strictly on stack (`0` heap allocations).
    pub fn to_ot1_stack(&self) -> Ot1StackBuf {
        let mut symbols = [0u8; TOTAL_BODY_CHARS];
        encode_bytes_crockford(&self.0, &mut symbols[..PAYLOAD_CHARS]);
        let check_val = damm_gf32_check(0x1F, &symbols[..PAYLOAD_CHARS]) as usize;
        symbols[PAYLOAD_CHARS] = check_val as u8;

        let mut buf = [0u8; OT1_FORMATTED_LEN];
        buf[0..4].copy_from_slice(b"OT1-");
        let mut cursor = 4;
        for (i, &sym) in symbols.iter().enumerate() {
            if i == 6 || i == 12 || i == 18 || i == 24 {
                buf[cursor] = b'-';
                cursor += 1;
            }
            buf[cursor] = CROCKFORD_ALPHABET[sym as usize];
            cursor += 1;
        }
        symbols.zeroize();
        Ot1StackBuf(buf)
    }

    /// Formats as canonical `OT1-XXXXXX-XXXXXX-XXXXXX-XXXXXX-XXX`.
    pub fn to_ot1_string(&self) -> Zeroizing<String> {
        Zeroizing::new(self.to_ot1_stack().as_str().to_owned())
    }

    /// Parses and GF(32)-Damm validates an `OT1` Secret Key with zero heap allocations.
    pub fn parse_ot1(input: &str) -> Result<Self, CryptoError> {
        let mut clean = Zeroizing::new([0u8; 30]);
        let mut clean_len = 0usize;
        for b in input.bytes() {
            if b == b'-' || b.is_ascii_whitespace() {
                continue;
            }
            if !b.is_ascii() || clean_len >= clean.len() {
                return Err(CryptoError::InvalidSecretKey);
            }
            clean[clean_len] = b.to_ascii_uppercase();
            clean_len += 1;
        }

        if clean_len != 3 + TOTAL_BODY_CHARS || &clean[0..3] != b"OT1" {
            return Err(CryptoError::InvalidSecretKey);
        }

        let mut decoded = Zeroizing::new([0u8; TOTAL_BODY_CHARS]);
        for (i, &b) in clean[3..3 + TOTAL_BODY_CHARS].iter().enumerate() {
            decoded[i] = decode_crockford(b).ok_or(CryptoError::InvalidSecretKey)?;
        }

        let expected_check = damm_gf32_check(0x1F, &decoded[..PAYLOAD_CHARS]);
        let actual_check = decoded[PAYLOAD_CHARS];
        if !bool::from(expected_check.ct_eq(&actual_check)) {
            return Err(CryptoError::InvalidChecksum);
        }

        let mut key_bytes = Zeroizing::new([0u8; SECRET_KEY_LEN]);
        decode_bytes_crockford(&decoded[..PAYLOAD_CHARS], &mut *key_bytes)?;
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

/// Encodes `src` MSB-first into 5-bit Crockford symbol indices (`0..32`), padding trailing bits with zeros.
pub(crate) fn encode_bytes_crockford(src: &[u8], dst_symbols: &mut [u8]) {
    let mut bit_buf: u16 = 0;
    let mut bit_count: u8 = 0;
    let mut sym_idx: usize = 0;

    for &byte in src {
        bit_buf = (bit_buf << 8) | u16::from(byte);
        bit_count += 8;
        while bit_count >= 5 {
            bit_count -= 5;
            dst_symbols[sym_idx] = ((bit_buf >> bit_count) & 0x1F) as u8;
            sym_idx += 1;
        }
    }
    if bit_count > 0 {
        dst_symbols[sym_idx] = ((bit_buf << (5 - bit_count)) & 0x1F) as u8;
    }
}

/// Decodes 5-bit symbol indices back into `dst`, rejecting non-zero trailing pad bits.
pub(crate) fn decode_bytes_crockford(
    src_symbols: &[u8],
    dst: &mut [u8],
) -> Result<(), CryptoError> {
    let mut bit_buf: u16 = 0;
    let mut bit_count: u8 = 0;
    let mut byte_idx: usize = 0;

    for &val in src_symbols {
        bit_buf = (bit_buf << 5) | u16::from(val);
        bit_count += 5;
        if bit_count >= 8 {
            bit_count -= 8;
            dst[byte_idx] = ((bit_buf >> bit_count) & 0xFF) as u8;
            byte_idx += 1;
        }
    }
    let remaining_mask = (1u16 << bit_count) - 1;
    if (bit_buf & remaining_mask) != 0 {
        return Err(CryptoError::InvalidSecretKey);
    }
    Ok(())
}

/// Totally anti-symmetric GF(32) Damm quasigroup over `x^5 + x^2 + 1` (`0x25`).
/// Detects 100% of single substitutions, adjacent transpositions, jump transpositions, and twin errors.
#[inline]
pub(crate) fn damm_gf32_check(seed: u8, payload_symbols: &[u8]) -> u8 {
    let mut state = seed & 0x1F;
    for &sym in payload_symbols {
        state = gf32_mul_2(state) ^ (sym & 0x1F);
    }
    gf32_mul_2(state)
}

#[inline]
fn gf32_mul_2(v: u8) -> u8 {
    let shifted = (v & 0x1F) << 1;
    let mask = ((shifted >> 5) & 1).wrapping_neg() & 0x25;
    (shifted ^ mask) & 0x1F
}

/// Constant-time branchless Crockford Base32 character decode (`0-9, A-Z` excluding `U`; `O->0, I/L->1`).
#[inline]
pub(crate) fn decode_crockford(b: u8) -> Option<u8> {
    let mut val = 0u8;
    let mut found = 0u8;
    let is_o = u8::from(b == b'O');
    let is_il = u8::from(b == b'I' || b == b'L');
    let normalized = b ^ ((b ^ b'0') & is_o.wrapping_neg()) ^ ((b ^ b'1') & is_il.wrapping_neg());

    for (idx, &cand) in CROCKFORD_ALPHABET.iter().enumerate() {
        let eq = u8::from(normalized == cand).wrapping_neg();
        val |= (idx as u8) & eq;
        found |= eq;
    }
    if found != 0 {
        Some(val)
    } else {
        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ot1_roundtrip_normalization_and_damm_errors() {
        let raw = [
            0x00, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0xAA, 0xBB, 0xCC, 0xDD,
            0xEE, 0xFF,
        ];
        let sk = SecretKey::from_bytes(raw);
        let formatted = sk.to_ot1_string();
        assert!(formatted.starts_with("OT1-"));
        assert_eq!(formatted.len(), 35);

        let parsed = SecretKey::parse_ot1(&formatted).expect("valid OT1 must parse");
        assert_eq!(parsed.as_bytes(), &raw);

        let messy_body = formatted[4..]
            .to_ascii_lowercase()
            .replace('-', " ")
            .replace('0', "o")
            .replace('1', "l");
        let parsed_messy =
            SecretKey::parse_ot1(&format!("ot1 {messy_body}")).expect("normalized OT1 must parse");
        assert_eq!(parsed_messy.as_bytes(), &raw);

        // Single-char typo
        let mut chars: Vec<char> = formatted.chars().collect();
        chars[6] = if chars[6] == 'A' { 'B' } else { 'A' };
        let mutated: String = chars.iter().collect();
        assert_eq!(
            SecretKey::parse_ot1(&mutated).err(),
            Some(CryptoError::InvalidChecksum)
        );

        // Adjacent transposition
        let mut swapped: Vec<char> = formatted.chars().collect();
        if swapped[4] != swapped[5] {
            swapped.swap(4, 5);
            let swapped_str: String = swapped.into_iter().collect();
            assert_eq!(
                SecretKey::parse_ot1(&swapped_str).err(),
                Some(CryptoError::InvalidChecksum)
            );
        }
    }
}
