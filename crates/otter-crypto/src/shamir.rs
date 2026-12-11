use std::{fmt, ops::Deref};

use ring::rand::{SecureRandom, SystemRandom};
use subtle::ConstantTimeEq;
use zeroize::{Zeroize, Zeroizing};

use crate::{
    error::CryptoError,
    guarded::GuardedSecret,
    secret_key::{
        damm_gf32_check, decode_bytes_crockford, decode_crockford, encode_bytes_crockford,
        SecretKey, CROCKFORD_ALPHABET, SECRET_KEY_LEN,
    },
};

pub const MIN_SHARE_THRESHOLD: u8 = 2;
pub const MAX_SHARE_COUNT: u8 = 16;

const SHARE_WIRE_LEN: usize = 1 + SECRET_KEY_LEN;
const SHARE_PAYLOAD_CHARS: usize = 28;
const SHARE_TOTAL_BODY_CHARS: usize = SHARE_PAYLOAD_CHARS + 1;
const OT1S_FORMATTED_LEN: usize = 38;
const DAMM_SHARE_SEED: u8 = 0x15;

pub struct Ot1sStackBuf([u8; OT1S_FORMATTED_LEN]);

impl Ot1sStackBuf {
    pub fn as_str(&self) -> &str {
        // SAFETY: Buffer contains strictly ASCII Crockford characters, hyphens, and `OT1S` prefix.
        unsafe { std::str::from_utf8_unchecked(&self.0) }
    }
}

impl Deref for Ot1sStackBuf {
    type Target = str;

    fn deref(&self) -> &Self::Target {
        self.as_str()
    }
}

impl Zeroize for Ot1sStackBuf {
    fn zeroize(&mut self) {
        self.0.zeroize();
    }
}

impl fmt::Debug for Ot1sStackBuf {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Ot1sStackBuf([REDACTED])")
    }
}

impl Drop for Ot1sStackBuf {
    fn drop(&mut self) {
        self.zeroize();
    }
}

pub struct ShamirShare {
    pub threshold: u8,
    pub index: u8,
    value: GuardedSecret<SECRET_KEY_LEN>,
}

impl fmt::Debug for ShamirShare {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ShamirShare")
            .field("threshold", &self.threshold)
            .field("index", &self.index)
            .field("value", &self.value)
            .finish()
    }
}

impl ShamirShare {
    pub fn from_raw(
        threshold: u8,
        index: u8,
        mut value: [u8; SECRET_KEY_LEN],
    ) -> Result<Self, CryptoError> {
        if !(MIN_SHARE_THRESHOLD..=MAX_SHARE_COUNT).contains(&threshold)
            || index == 0
            || index > MAX_SHARE_COUNT
        {
            value.zeroize();
            return Err(CryptoError::InvalidInput);
        }
        Ok(Self {
            threshold,
            index,
            value: GuardedSecret::new(&mut value)?,
        })
    }

    pub fn expose_value<R>(
        &self,
        f: impl FnOnce(&[u8; SECRET_KEY_LEN]) -> R,
    ) -> Result<R, CryptoError> {
        self.value.expose_read(f)
    }

    pub fn to_ot1s_stack(&self) -> Result<Ot1sStackBuf, CryptoError> {
        if !(MIN_SHARE_THRESHOLD..=MAX_SHARE_COUNT).contains(&self.threshold)
            || self.index == 0
            || self.index > MAX_SHARE_COUNT
        {
            return Err(CryptoError::InvalidInput);
        }

        let meta = ((self.threshold - 1) << 4) | (self.index - 1);
        let mut wire = Zeroizing::new([0u8; SHARE_WIRE_LEN]);
        wire[0] = meta;
        self.value.expose_read(|v| wire[1..].copy_from_slice(v))?;

        let mut symbols = Zeroizing::new([0u8; SHARE_TOTAL_BODY_CHARS]);
        encode_bytes_crockford(&*wire, &mut symbols[..SHARE_PAYLOAD_CHARS]);
        symbols[SHARE_PAYLOAD_CHARS] =
            damm_gf32_check(DAMM_SHARE_SEED, &symbols[..SHARE_PAYLOAD_CHARS]);

        let mut buf = [0u8; OT1S_FORMATTED_LEN];
        buf[0..5].copy_from_slice(b"OT1S-");
        let mut cursor = 5;
        for (i, &sym) in symbols.iter().enumerate() {
            if i == 6 || i == 12 || i == 18 || i == 24 {
                buf[cursor] = b'-';
                cursor += 1;
            }
            buf[cursor] = CROCKFORD_ALPHABET[usize::from(sym & 0x1F)];
            cursor += 1;
        }
        Ok(Ot1sStackBuf(buf))
    }

    pub fn to_ot1s_string(&self) -> Result<Zeroizing<String>, CryptoError> {
        Ok(Zeroizing::new(self.to_ot1s_stack()?.as_str().to_owned()))
    }

    /// Validates `OT1S` syntax and GF(32) Damm checksum on the stack with zero allocations or OS syscalls.
    pub fn verify_ot1s_format(input: &str) -> Result<(), CryptoError> {
        let mut value = Zeroizing::new([0u8; SECRET_KEY_LEN]);
        let _ = decode_ot1s_to_buf(input, &mut value)?;
        Ok(())
    }

    pub fn parse_ot1s(input: &str) -> Result<Self, CryptoError> {
        let mut value = Zeroizing::new([0u8; SECRET_KEY_LEN]);
        let (threshold, index) = decode_ot1s_to_buf(input, &mut value)?;
        Self::from_raw(threshold, index, *value)
    }
}

fn decode_ot1s_to_buf(
    input: &str,
    out_value: &mut [u8; SECRET_KEY_LEN],
) -> Result<(u8, u8), CryptoError> {
    let mut clean = Zeroizing::new([0u8; 34]);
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

    if clean_len != 4 + SHARE_TOTAL_BODY_CHARS || &clean[0..4] != b"OT1S" {
        return Err(CryptoError::InvalidSecretKey);
    }

    let mut decoded = Zeroizing::new([0u8; SHARE_TOTAL_BODY_CHARS]);
    for (i, &b) in clean[4..4 + SHARE_TOTAL_BODY_CHARS].iter().enumerate() {
        decoded[i] = decode_crockford(b).ok_or(CryptoError::InvalidSecretKey)?;
    }

    let expected_check = damm_gf32_check(DAMM_SHARE_SEED, &decoded[..SHARE_PAYLOAD_CHARS]);
    if !bool::from(expected_check.ct_eq(&decoded[SHARE_PAYLOAD_CHARS])) {
        return Err(CryptoError::InvalidChecksum);
    }

    let mut wire = Zeroizing::new([0u8; SHARE_WIRE_LEN]);
    decode_bytes_crockford(&decoded[..SHARE_PAYLOAD_CHARS], &mut *wire)?;

    let threshold = (wire[0] >> 4) + 1;
    let index = (wire[0] & 0x0F) + 1;
    if !(MIN_SHARE_THRESHOLD..=MAX_SHARE_COUNT).contains(&threshold) || index > MAX_SHARE_COUNT {
        return Err(CryptoError::InvalidSecretKey);
    }

    out_value.copy_from_slice(&wire[1..]);
    Ok((threshold, index))
}

pub fn split_secret_key(
    secret_key: &SecretKey,
    threshold: u8,
    share_count: u8,
) -> Result<Vec<ShamirShare>, CryptoError> {
    if threshold < MIN_SHARE_THRESHOLD || threshold > share_count || share_count > MAX_SHARE_COUNT {
        return Err(CryptoError::InvalidInput);
    }

    let coeff_len = usize::from(threshold - 1) * SECRET_KEY_LEN;
    let mut coeffs = Zeroizing::new([0u8; (MAX_SHARE_COUNT as usize - 1) * SECRET_KEY_LEN]);
    SystemRandom::new()
        .fill(&mut coeffs[..coeff_len])
        .map_err(|_| CryptoError::OperationFailed)?;

    split_with_coeffs(secret_key, threshold, share_count, &coeffs[..coeff_len])
}

pub fn split_with_coeffs(
    secret_key: &SecretKey,
    threshold: u8,
    share_count: u8,
    coeffs: &[u8],
) -> Result<Vec<ShamirShare>, CryptoError> {
    if threshold < MIN_SHARE_THRESHOLD
        || threshold > share_count
        || share_count > MAX_SHARE_COUNT
        || coeffs.len() != usize::from(threshold - 1) * SECRET_KEY_LEN
    {
        return Err(CryptoError::InvalidInput);
    }

    let degree = usize::from(threshold - 1);
    secret_key.expose_read(|secret| {
        let mut shares = Vec::with_capacity(usize::from(share_count));
        for share_idx in 1..=share_count {
            let mut y = [0u8; SECRET_KEY_LEN];
            for (byte_pos, y_out) in y.iter_mut().enumerate() {
                let mut acc = 0u8;
                for coeff_pos in (0..degree).rev() {
                    let c = coeffs[coeff_pos * SECRET_KEY_LEN + byte_pos];
                    acc = gf256_mul(acc, share_idx) ^ c;
                }
                *y_out = gf256_mul(acc, share_idx) ^ secret[byte_pos];
            }
            shares.push(ShamirShare::from_raw(threshold, share_idx, y)?);
        }
        Ok(shares)
    })?
}

pub fn reconstruct_secret_key(shares: &[ShamirShare]) -> Result<SecretKey, CryptoError> {
    if shares.is_empty() {
        return Err(CryptoError::InvalidInput);
    }
    let threshold = shares[0].threshold;
    if !(MIN_SHARE_THRESHOLD..=MAX_SHARE_COUNT).contains(&threshold)
        || shares.len() < usize::from(threshold)
    {
        return Err(CryptoError::InvalidInput);
    }

    let mut seen_mask: u16 = 0;
    for s in shares {
        if s.threshold != threshold || s.index == 0 || s.index > MAX_SHARE_COUNT {
            return Err(CryptoError::InvalidInput);
        }
        let bit = 1u16 << (s.index - 1);
        if (seen_mask & bit) != 0 {
            return Err(CryptoError::InvalidInput);
        }
        seen_mask |= bit;
    }
    let active = &shares[..usize::from(threshold)];

    let mut out = Zeroizing::new([0u8; SECRET_KEY_LEN]);
    for (i, si) in active.iter().enumerate() {
        let xi = si.index;
        let mut num = 1u8;
        let mut den = 1u8;
        for (j, sj) in active.iter().enumerate() {
            if i == j {
                continue;
            }
            let xj = sj.index;
            // Lagrange coefficient at x = 0 in GF(2^8): x_j / (x_i ^ x_j)
            num = gf256_mul(num, xj);
            den = gf256_mul(den, xi ^ xj);
        }
        let lagrange_i = gf256_mul(num, gf256_inv(den));
        si.value.expose_read(|val| {
            for (byte_pos, out_b) in out.iter_mut().enumerate() {
                *out_b ^= gf256_mul(val[byte_pos], lagrange_i);
            }
        })?;
    }

    SecretKey::from_bytes(*out)
}

#[inline]
fn gf256_mul(mut a: u8, mut b: u8) -> u8 {
    let mut acc = 0u8;
    for _ in 0..8 {
        let lsb_mask = (b & 1).wrapping_neg();
        acc ^= a & lsb_mask;
        let carry_mask = ((a >> 7) & 1).wrapping_neg();
        a = (a << 1) ^ (0x1B & carry_mask);
        b >>= 1;
    }
    acc
}

// Multiplicative inverse via Fermat's Little Theorem (a^254 in GF(256)) without lookup-table side channels.
#[inline]
fn gf256_inv(a: u8) -> u8 {
    let a2 = gf256_mul(a, a);
    let a3 = gf256_mul(a2, a);
    let a6 = gf256_mul(a3, a3);
    let a12 = gf256_mul(a6, a6);
    let a15 = gf256_mul(a12, a3);
    let a30 = gf256_mul(a15, a15);
    let a60 = gf256_mul(a30, a30);
    let a120 = gf256_mul(a60, a60);
    let a240 = gf256_mul(a120, a120);
    let a252 = gf256_mul(a240, a12);
    gf256_mul(a252, a2)
}
