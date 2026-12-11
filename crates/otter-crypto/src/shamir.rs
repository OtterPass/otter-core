//! Constant-time Shamir's Secret Sharing (`M-of-N`) over AES field `GF(256)` (`0x11B`).

use std::fmt;

use ring::rand::{SecureRandom, SystemRandom};
use subtle::ConstantTimeEq;
use zeroize::{Zeroize, Zeroizing};

use crate::{
    error::CryptoError,
    memory::{lock_bytes, unlock_bytes},
    secret_key::{
        damm_gf32_check, decode_bytes_crockford, decode_crockford, encode_bytes_crockford,
        SecretKey, CROCKFORD_ALPHABET, SECRET_KEY_LEN,
    },
};

pub const MIN_SHARE_THRESHOLD: u8 = 2;
pub const MAX_SHARE_COUNT: u8 = 16;

const SHARE_WIRE_LEN: usize = 1 + SECRET_KEY_LEN; // 1 meta byte (threshold, index) + 16-byte y
const SHARE_PAYLOAD_CHARS: usize = 28; // 28 * 5 = 140 bits (136 wire bits + 4 pad bits)
const SHARE_TOTAL_BODY_CHARS: usize = SHARE_PAYLOAD_CHARS + 1; // + 1 GF(32) Damm check symbol
const DAMM_SHARE_SEED: u8 = 0x15;

pub struct ShamirShare {
    pub threshold: u8,
    pub index: u8, // 1..=16
    pub value: [u8; SECRET_KEY_LEN],
}

impl fmt::Debug for ShamirShare {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ShamirShare")
            .field("threshold", &self.threshold)
            .field("index", &self.index)
            .field("value", &"[REDACTED]")
            .finish()
    }
}

impl ShamirShare {
    pub fn to_ot1s_string(&self) -> Result<Zeroizing<String>, CryptoError> {
        if self.threshold < MIN_SHARE_THRESHOLD
            || self.threshold > MAX_SHARE_COUNT
            || self.index == 0
            || self.index > MAX_SHARE_COUNT
        {
            return Err(CryptoError::InvalidInput);
        }

        let meta = ((self.threshold - 1) << 4) | (self.index - 1);
        let mut wire = Zeroizing::new([0u8; SHARE_WIRE_LEN]);
        wire[0] = meta;
        wire[1..].copy_from_slice(&self.value);

        let mut symbols = [0u8; SHARE_TOTAL_BODY_CHARS];
        encode_bytes_crockford(&*wire, &mut symbols[..SHARE_PAYLOAD_CHARS]);
        symbols[SHARE_PAYLOAD_CHARS] =
            damm_gf32_check(DAMM_SHARE_SEED, &symbols[..SHARE_PAYLOAD_CHARS]);

        let mut out = String::with_capacity(40);
        out.push_str("OT1S-");
        for (i, &sym) in symbols.iter().enumerate() {
            if i == 6 || i == 12 || i == 18 || i == 24 {
                out.push('-');
            }
            out.push(char::from(CROCKFORD_ALPHABET[sym as usize]));
        }
        symbols.zeroize();
        Ok(Zeroizing::new(out))
    }

    pub fn parse_ot1s(input: &str) -> Result<Self, CryptoError> {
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
            .strip_prefix("OT1S")
            .ok_or(CryptoError::InvalidSecretKey)?;
        if body.len() != SHARE_TOTAL_BODY_CHARS {
            return Err(CryptoError::InvalidSecretKey);
        }

        let mut decoded = Zeroizing::new([0u8; SHARE_TOTAL_BODY_CHARS]);
        for (i, b) in body.bytes().enumerate() {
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
        if !(MIN_SHARE_THRESHOLD..=MAX_SHARE_COUNT).contains(&threshold) || index > MAX_SHARE_COUNT
        {
            return Err(CryptoError::InvalidSecretKey);
        }

        let mut value = [0u8; SECRET_KEY_LEN];
        value.copy_from_slice(&wire[1..]);
        lock_bytes(&value);
        Ok(Self {
            threshold,
            index,
            value,
        })
    }
}

impl Zeroize for ShamirShare {
    fn zeroize(&mut self) {
        self.value.zeroize();
    }
}

impl Drop for ShamirShare {
    fn drop(&mut self) {
        self.zeroize();
        unlock_bytes(&self.value);
    }
}

/// Splits `secret_key` into `share_count` shares where any `threshold` shares reconstruct it.
pub fn split_secret_key(
    secret_key: &SecretKey,
    threshold: u8,
    share_count: u8,
) -> Result<Vec<ShamirShare>, CryptoError> {
    if threshold < MIN_SHARE_THRESHOLD || threshold > share_count || share_count > MAX_SHARE_COUNT {
        return Err(CryptoError::InvalidInput);
    }

    let rng = SystemRandom::new();
    let mut coeffs = Zeroizing::new(vec![0u8; usize::from(threshold - 1) * SECRET_KEY_LEN]);
    rng.fill(&mut coeffs)
        .map_err(|_| CryptoError::OperationFailed)?;

    split_with_coeffs(secret_key, threshold, share_count, &coeffs)
}

/// Deterministic coefficient helper exposed for frozen vector testing and proptests.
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

    let secret = secret_key.as_bytes();
    let degree = usize::from(threshold - 1);
    let mut shares = Vec::with_capacity(usize::from(share_count));

    for share_idx in 1..=share_count {
        let mut y = [0u8; SECRET_KEY_LEN];
        for (byte_pos, y_out) in y.iter_mut().enumerate() {
            // Horner evaluation: a_0 + a_1*x + ... + a_{m-1}*x^{m-1}
            let mut acc = 0u8;
            for coeff_pos in (0..degree).rev() {
                let c = coeffs[coeff_pos * SECRET_KEY_LEN + byte_pos];
                acc = gf256_mul(acc, share_idx) ^ c;
            }
            *y_out = gf256_mul(acc, share_idx) ^ secret[byte_pos];
        }
        lock_bytes(&y);
        shares.push(ShamirShare {
            threshold,
            index: share_idx,
            value: y,
        });
    }

    Ok(shares)
}

/// Reconstructs the `128-bit` `SecretKey` from `>= threshold` distinct shares via Lagrange interpolation at `x = 0`.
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

    let active = &shares[..usize::from(threshold)];
    for (i, si) in active.iter().enumerate() {
        if si.threshold != threshold || si.index == 0 || si.index > MAX_SHARE_COUNT {
            return Err(CryptoError::InvalidInput);
        }
        for sj in &active[i + 1..] {
            if si.index == sj.index {
                return Err(CryptoError::InvalidInput);
            }
        }
    }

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
            // At x = 0: (0 - x_j) / (x_i - x_j) = x_j / (x_i ^ x_j) in GF(2^8)
            num = gf256_mul(num, xj);
            den = gf256_mul(den, xi ^ xj);
        }
        let lagrange_i = gf256_mul(num, gf256_inv(den));
        for (byte_pos, out_b) in out.iter_mut().enumerate() {
            *out_b ^= gf256_mul(si.value[byte_pos], lagrange_i);
        }
    }

    Ok(SecretKey::from_bytes(*out))
}

/// Constant-time multiplication in `GF(256)` modulo `0x11B` (`x^8 + x^4 + x^3 + x + 1`).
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

/// Constant-time multiplicative inverse via Fermat's Little Theorem (`a^254` in `GF(256)`).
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
