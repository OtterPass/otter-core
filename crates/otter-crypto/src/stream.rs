use std::io::{Read, Write};

use ring::{
    aead::{Aad, LessSafeKey, Nonce, UnboundKey, AES_256_GCM},
    rand::{SecureRandom, SystemRandom},
};
use zeroize::Zeroizing;

use crate::{
    aead::{open_aes256_gcm_in_place, COMMITMENT_LEN, NONCE_LEN},
    error::CryptoError,
    kdf::{DerivedKey, KEY_LEN},
    memory::ct_eq,
};

pub const STREAM_CHUNK_SIZE: usize = 64 * 1024;
const STREAM_SALT_LEN: usize = 16;

/// Encrypts `reader` into `writer` with a 128-bit per-stream salt, derived ephemeral stream key,
/// CMT-4 header commitment, and 64 KiB `AES-256-GCM-STREAM` chunks.
pub fn seal_stream<R: Read, W: Write>(
    base_key: &DerivedKey,
    mut reader: R,
    mut writer: W,
    base_aad: &[u8],
) -> Result<(), CryptoError> {
    if base_aad.is_empty() {
        return Err(CryptoError::InvalidInput);
    }

    let mut stream_salt = [0u8; STREAM_SALT_LEN];
    SystemRandom::new()
        .fill(&mut stream_salt)
        .map_err(|_| CryptoError::OperationFailed)?;

    let stream_key = derive_stream_key(base_key, &stream_salt)?;
    let header_tag = compute_stream_header_commitment(&stream_key, &stream_salt, base_aad)?;

    writer
        .write_all(&stream_salt)
        .map_err(|_| CryptoError::OperationFailed)?;
    writer
        .write_all(&header_tag)
        .map_err(|_| CryptoError::OperationFailed)?;

    let mut read_buf = Zeroizing::new(vec![0u8; STREAM_CHUNK_SIZE]);
    let mut work_buf = Zeroizing::new(Vec::with_capacity(STREAM_CHUNK_SIZE + 16));
    let mut aad_buf = Vec::with_capacity(14 + 8 + 1 + base_aad.len());

    let mut filled = read_full_chunk(&mut reader, &mut read_buf)?;
    let mut chunk_idx: u64 = 0;

    loop {
        let mut next_probe = [0u8; 1];
        let is_final = if filled < STREAM_CHUNK_SIZE {
            1u8
        } else {
            u8::from(read_exact_or_eof(&mut reader, &mut next_probe)? == 0)
        };

        work_buf.clear();
        work_buf.extend_from_slice(&read_buf[..filled]);
        build_stream_aad(&mut aad_buf, chunk_idx, is_final, base_aad);
        let nonce = make_chunk_nonce(chunk_idx);
        seal_chunk_in_place(&stream_key, &mut work_buf, nonce, &aad_buf)?;

        let frame_len = (work_buf.len() as u32).to_be_bytes();
        writer
            .write_all(&frame_len)
            .map_err(|_| CryptoError::OperationFailed)?;
        writer
            .write_all(&work_buf)
            .map_err(|_| CryptoError::OperationFailed)?;

        if is_final == 1 {
            break;
        }
        chunk_idx = chunk_idx.checked_add(1).ok_or(CryptoError::InvalidInput)?;
        read_buf[0] = next_probe[0];
        filled = 1 + read_full_chunk(&mut reader, &mut read_buf[1..])?;
    }

    Ok(())
}

/// Decrypts an `AES-256-GCM-STREAM`, verifying CMT-4 header commitment, chunk order, and final chunk.
pub fn open_stream<R: Read, W: Write>(
    base_key: &DerivedKey,
    mut reader: R,
    mut writer: W,
    base_aad: &[u8],
) -> Result<(), CryptoError> {
    if base_aad.is_empty() {
        return Err(CryptoError::InvalidInput);
    }

    let mut stream_salt = [0u8; STREAM_SALT_LEN];
    reader
        .read_exact(&mut stream_salt)
        .map_err(|_| CryptoError::OperationFailed)?;
    let mut actual_hdr = [0u8; COMMITMENT_LEN];
    reader
        .read_exact(&mut actual_hdr)
        .map_err(|_| CryptoError::OperationFailed)?;

    let stream_key = derive_stream_key(base_key, &stream_salt)?;
    let expected_hdr = compute_stream_header_commitment(&stream_key, &stream_salt, base_aad)?;
    if !ct_eq(&expected_hdr, &actual_hdr) {
        return Err(CryptoError::OperationFailed);
    }

    let mut len_buf = [0u8; 4];
    if read_exact_or_eof(&mut reader, &mut len_buf)? != 4 {
        return Err(CryptoError::OperationFailed);
    }

    let mut work_buf = Zeroizing::new(Vec::with_capacity(STREAM_CHUNK_SIZE + 16));
    let mut aad_buf = Vec::with_capacity(14 + 8 + 1 + base_aad.len());
    let mut chunk_idx: u64 = 0;

    loop {
        let frame_len =
            usize::try_from(u32::from_be_bytes(len_buf)).map_err(|_| CryptoError::InvalidInput)?;
        if !(16..=STREAM_CHUNK_SIZE + 16).contains(&frame_len) {
            return Err(CryptoError::OperationFailed);
        }

        work_buf.resize(frame_len, 0);
        reader
            .read_exact(&mut work_buf)
            .map_err(|_| CryptoError::OperationFailed)?;

        let mut next_probe = [0u8; 1];
        let is_final = u8::from(read_exact_or_eof(&mut reader, &mut next_probe)? == 0);

        build_stream_aad(&mut aad_buf, chunk_idx, is_final, base_aad);
        let nonce = make_chunk_nonce(chunk_idx);
        open_aes256_gcm_in_place(&stream_key, &mut work_buf, nonce, &aad_buf)?;

        writer
            .write_all(&work_buf)
            .map_err(|_| CryptoError::OperationFailed)?;

        if is_final == 1 {
            break;
        }
        chunk_idx = chunk_idx.checked_add(1).ok_or(CryptoError::InvalidInput)?;
        len_buf[0] = next_probe[0];
        reader
            .read_exact(&mut len_buf[1..])
            .map_err(|_| CryptoError::OperationFailed)?;
    }

    Ok(())
}

fn derive_stream_key(
    base_key: &DerivedKey,
    stream_salt: &[u8; STREAM_SALT_LEN],
) -> Result<DerivedKey, CryptoError> {
    let raw: [u8; KEY_LEN] = base_key.expose_read(|kb| {
        let mut hasher = blake3::Hasher::new_keyed(kb);
        hasher.update(b"otter:stream-key:");
        hasher.update(stream_salt);
        *hasher.finalize().as_bytes()
    })?;
    DerivedKey::from_bytes(raw)
}

fn compute_stream_header_commitment(
    stream_key: &DerivedKey,
    stream_salt: &[u8; STREAM_SALT_LEN],
    base_aad: &[u8],
) -> Result<[u8; COMMITMENT_LEN], CryptoError> {
    stream_key.expose_read(|kb| {
        let mut hasher = blake3::Hasher::new_keyed(kb);
        hasher.update(b"otter:stream-hdr:");
        hasher.update(stream_salt);
        hasher.update(&(base_aad.len() as u32).to_be_bytes());
        hasher.update(base_aad);
        *hasher.finalize().as_bytes()
    })
}

fn seal_chunk_in_place(
    key: &DerivedKey,
    buf: &mut Vec<u8>,
    nonce: [u8; NONCE_LEN],
    aad: &[u8],
) -> Result<(), CryptoError> {
    key.expose_read(|kb| {
        let unbound = UnboundKey::new(&AES_256_GCM, kb).map_err(|_| CryptoError::InvalidInput)?;
        LessSafeKey::new(unbound)
            .seal_in_place_append_tag(Nonce::assume_unique_for_key(nonce), Aad::from(aad), buf)
            .map_err(|_| CryptoError::OperationFailed)
    })?
}

// Ephemeral per-stream `stream_key` allows monotonic 0-based chunk nonces with zero multi-stream collision risk.
#[inline]
fn make_chunk_nonce(chunk_idx: u64) -> [u8; NONCE_LEN] {
    let mut nonce = [0u8; NONCE_LEN];
    nonce[4..].copy_from_slice(&chunk_idx.to_be_bytes());
    nonce
}

fn build_stream_aad(buf: &mut Vec<u8>, chunk_idx: u64, is_final: u8, base_aad: &[u8]) {
    buf.clear();
    buf.extend_from_slice(b"otter:stream:");
    buf.extend_from_slice(&chunk_idx.to_be_bytes());
    buf.push(is_final);
    buf.extend_from_slice(base_aad);
}

fn read_full_chunk<R: Read>(reader: &mut R, dst: &mut [u8]) -> Result<usize, CryptoError> {
    let mut read_total = 0;
    while read_total < dst.len() {
        match reader.read(&mut dst[read_total..]) {
            Ok(0) => break,
            Ok(n) => read_total += n,
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(_) => return Err(CryptoError::OperationFailed),
        }
    }
    Ok(read_total)
}

fn read_exact_or_eof<R: Read>(reader: &mut R, dst: &mut [u8]) -> Result<usize, CryptoError> {
    let mut read_total = 0;
    while read_total < dst.len() {
        match reader.read(&mut dst[read_total..]) {
            Ok(0) => return Ok(read_total),
            Ok(n) => read_total += n,
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(_) => return Err(CryptoError::OperationFailed),
        }
    }
    Ok(read_total)
}
