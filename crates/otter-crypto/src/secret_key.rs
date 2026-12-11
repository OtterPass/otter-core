use std::{fmt, ops::Deref};

use ring::rand::{SecureRandom, SystemRandom};
use subtle::ConstantTimeEq;
use zeroize::{Zeroize, Zeroizing};

use crate::{error::CryptoError, guarded::GuardedSecret};

pub const SECRET_KEY_LEN: usize = 16;
pub(crate) const CROCKFORD_ALPHABET: &[u8; 32] = b"0123456789ABCDEFGHJKMNPQRSTVWXYZ";
const PAYLOAD_CHARS: usize = 26;
const TOTAL_BODY_CHARS: usize = PAYLOAD_CHARS + 1;
const OT1_FORMATTED_LEN: usize = 35;

pub struct Ot1StackBuf([u8; OT1_FORMATTED_LEN]);

impl Ot1StackBuf {
    pub fn as_str(&self) -> &str {
        // SAFETY: Buffer contains strictly ASCII Crockford characters, hyphens, and `OT1` prefix.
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

pub struct SecretKey(GuardedSecret<SECRET_KEY_LEN>);

impl fmt::Debug for SecretKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("SecretKey([REDACTED])")
    }
}

impl SecretKey {
    pub fn generate() -> Result<Self, CryptoError> {
        let mut bytes = [0u8; SECRET_KEY_LEN];
        SystemRandom::new()
            .fill(&mut bytes)
            .map_err(|_| CryptoError::OperationFailed)?;
        Self::from_bytes(bytes)
    }

    pub fn from_bytes(mut bytes: [u8; SECRET_KEY_LEN]) -> Result<Self, CryptoError> {
        Ok(Self(GuardedSecret::new(&mut bytes)?))
    }

    pub fn expose_read<R>(
        &self,
        f: impl FnOnce(&[u8; SECRET_KEY_LEN]) -> R,
    ) -> Result<R, CryptoError> {
        self.0.expose_read(f)
    }

    pub fn to_ot1_stack(&self) -> Result<Ot1StackBuf, CryptoError> {
        let mut symbols = Zeroizing::new([0u8; TOTAL_BODY_CHARS]);
        self.expose_read(|raw| {
            encode_bytes_crockford(raw, &mut symbols[..PAYLOAD_CHARS]);
        })?;
        symbols[PAYLOAD_CHARS] = damm_gf32_check(0x1F, &symbols[..PAYLOAD_CHARS]);

        let mut buf = [0u8; OT1_FORMATTED_LEN];
        buf[0..4].copy_from_slice(b"OT1-");
        let mut cursor = 4;
        for (i, &sym) in symbols.iter().enumerate() {
            if i == 6 || i == 12 || i == 18 || i == 24 {
                buf[cursor] = b'-';
                cursor += 1;
            }
            buf[cursor] = CROCKFORD_ALPHABET[usize::from(sym & 0x1F)];
            cursor += 1;
        }
        Ok(Ot1StackBuf(buf))
    }

    pub fn to_ot1_string(&self) -> Result<Zeroizing<String>, CryptoError> {
        Ok(Zeroizing::new(self.to_ot1_stack()?.as_str().to_owned()))
    }

    /// Validates `OT1` syntax and GF(32) Damm checksum on the stack with zero allocations or OS syscalls.
    pub fn verify_ot1_format(input: &str) -> Result<(), CryptoError> {
        let mut key_bytes = Zeroizing::new([0u8; SECRET_KEY_LEN]);
        decode_ot1_to_buf(input, &mut key_bytes)
    }

    pub fn parse_ot1(input: &str) -> Result<Self, CryptoError> {
        let mut key_bytes = Zeroizing::new([0u8; SECRET_KEY_LEN]);
        decode_ot1_to_buf(input, &mut key_bytes)?;
        Self::from_bytes(*key_bytes)
    }
}

fn decode_ot1_to_buf(input: &str, out: &mut [u8; SECRET_KEY_LEN]) -> Result<(), CryptoError> {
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

    decode_bytes_crockford(&decoded[..PAYLOAD_CHARS], out)
}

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

// Totally anti-symmetric GF(32) Damm quasigroup over x^5 + x^2 + 1 (0x25).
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
        let sk = SecretKey::from_bytes(raw).unwrap();
        let formatted = sk.to_ot1_string().unwrap();
        assert!(formatted.starts_with("OT1-"));
        assert_eq!(formatted.len(), 35);

        let parsed = SecretKey::parse_ot1(&formatted).unwrap();
        parsed.expose_read(|b| assert_eq!(b, &raw)).unwrap();

        let messy_body = formatted[4..]
            .to_ascii_lowercase()
            .replace('-', " ")
            .replace('0', "o")
            .replace('1', "l");
        let parsed_messy = SecretKey::parse_ot1(&format!("ot1 {messy_body}")).unwrap();
        parsed_messy.expose_read(|b| assert_eq!(b, &raw)).unwrap();

        let mut chars: Vec<char> = formatted.chars().collect();
        chars[6] = if chars[6] == 'A' { 'B' } else { 'A' };
        let mutated: String = chars.iter().collect();
        assert_eq!(
            SecretKey::parse_ot1(&mutated).err(),
            Some(CryptoError::InvalidChecksum)
        );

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
