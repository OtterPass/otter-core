use std::io::{Read, Write};

use ring::{
    aead::{Aad, LessSafeKey, Nonce, UnboundKey, AES_256_GCM},
    rand::{SecureRandom, SystemRandom},
};

use crate::{
    aead::{COMMITMENT_LEN, NONCE_LEN},
    error::CryptoError,
    kdf::{DerivedKey, KEY_LEN},
    memory::{ct_eq, LockedPageBuf},
};

pub const STREAM_CHUNK_SIZE: usize = 64 * 1024;
const GCM_TAG_LEN: usize = 16;
const STREAM_SALT_LEN: usize = 16;

/// Encrypts `reader` into `writer` with a 128-bit per-stream salt, derived ephemeral stream key,
/// CMT-4 header commitment, and 64 KiB `AES-256-GCM-STREAM` chunks inside page-locked buffers.
pub fn seal_stream<R: Read, W: Write>(
    base_key: &DerivedKey,
    mut reader: R,
    mut writer: W,
    base_aad: &[u8],
) -> Result<(), CryptoError> {
    let aad_len = u32::try_from(base_aad.len()).map_err(|_| CryptoError::InvalidInput)?;
    if aad_len == 0 {
        return Err(CryptoError::InvalidInput);
    }

    let mut stream_salt = [0u8; STREAM_SALT_LEN];
    SystemRandom::new()
        .fill(&mut stream_salt)
        .map_err(|_| CryptoError::OperationFailed)?;

    let mut key_page = LockedPageBuf::new_zeroed(KEY_LEN)?;
    derive_stream_key_into(base_key, &stream_salt, key_page.as_mut_slice())?;
    let key_arr: &[u8; KEY_LEN] = key_page
        .as_slice()
        .try_into()
        .map_err(|_| CryptoError::OperationFailed)?;
    let header_tag = compute_stream_header_commitment(key_arr, &stream_salt, aad_len, base_aad);
    let unbound =
        UnboundKey::new(&AES_256_GCM, key_arr).map_err(|_| CryptoError::OperationFailed)?;
    let cipher = LessSafeKey::new(unbound);
    drop(key_page);

    writer
        .write_all(&stream_salt)
        .map_err(|_| CryptoError::OperationFailed)?;
    writer
        .write_all(&header_tag)
        .map_err(|_| CryptoError::OperationFailed)?;

    let mut work_page = LockedPageBuf::new_zeroed(STREAM_CHUNK_SIZE + GCM_TAG_LEN)?;
    let mut aad_buf = Vec::with_capacity(13 + 8 + 1 + base_aad.len());

    let mut filled = read_full_chunk(
        &mut reader,
        &mut work_page.as_mut_slice()[..STREAM_CHUNK_SIZE],
    )?;
    let mut chunk_idx: u64 = 0;

    loop {
        let mut next_probe = [0u8; 1];
        let is_final = if filled < STREAM_CHUNK_SIZE {
            1u8
        } else {
            u8::from(read_exact_or_eof(&mut reader, &mut next_probe)? == 0)
        };

        build_stream_aad(&mut aad_buf, chunk_idx, is_final, base_aad);
        let nonce = make_chunk_nonce(chunk_idx);
        let buf = work_page.as_mut_slice();
        let tag = cipher
            .seal_in_place_separate_tag(
                Nonce::assume_unique_for_key(nonce),
                Aad::from(&aad_buf),
                &mut buf[..filled],
            )
            .map_err(|_| CryptoError::OperationFailed)?;
        buf[filled..filled + GCM_TAG_LEN].copy_from_slice(tag.as_ref());

        let total_len = filled + GCM_TAG_LEN;
        let frame_len = u32::try_from(total_len)
            .map_err(|_| CryptoError::InvalidInput)?
            .to_be_bytes();
        writer
            .write_all(&frame_len)
            .map_err(|_| CryptoError::OperationFailed)?;
        writer
            .write_all(&buf[..total_len])
            .map_err(|_| CryptoError::OperationFailed)?;

        if is_final == 1 {
            break;
        }
        chunk_idx = chunk_idx.checked_add(1).ok_or(CryptoError::InvalidInput)?;
        work_page.as_mut_slice()[0] = next_probe[0];
        filled = 1 + read_full_chunk(
            &mut reader,
            &mut work_page.as_mut_slice()[1..STREAM_CHUNK_SIZE],
        )?;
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
    let aad_len = u32::try_from(base_aad.len()).map_err(|_| CryptoError::InvalidInput)?;
    if aad_len == 0 {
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

    let mut key_page = LockedPageBuf::new_zeroed(KEY_LEN)?;
    derive_stream_key_into(base_key, &stream_salt, key_page.as_mut_slice())?;
    let key_arr: &[u8; KEY_LEN] = key_page
        .as_slice()
        .try_into()
        .map_err(|_| CryptoError::OperationFailed)?;
    let expected_hdr = compute_stream_header_commitment(key_arr, &stream_salt, aad_len, base_aad);
    if !ct_eq(&expected_hdr, &actual_hdr) {
        return Err(CryptoError::OperationFailed);
    }
    let unbound =
        UnboundKey::new(&AES_256_GCM, key_arr).map_err(|_| CryptoError::OperationFailed)?;
    let cipher = LessSafeKey::new(unbound);
    drop(key_page);

    let mut len_buf = [0u8; 4];
    if read_exact_or_eof(&mut reader, &mut len_buf)? != 4 {
        return Err(CryptoError::OperationFailed);
    }

    let mut work_page = LockedPageBuf::new_zeroed(STREAM_CHUNK_SIZE + GCM_TAG_LEN)?;
    let mut aad_buf = Vec::with_capacity(13 + 8 + 1 + base_aad.len());
    let mut chunk_idx: u64 = 0;

    loop {
        let frame_len =
            usize::try_from(u32::from_be_bytes(len_buf)).map_err(|_| CryptoError::InvalidInput)?;
        if !(GCM_TAG_LEN..=STREAM_CHUNK_SIZE + GCM_TAG_LEN).contains(&frame_len) {
            return Err(CryptoError::OperationFailed);
        }

        let buf = work_page.as_mut_slice();
        reader
            .read_exact(&mut buf[..frame_len])
            .map_err(|_| CryptoError::OperationFailed)?;

        let mut next_probe = [0u8; 1];
        let is_final = u8::from(read_exact_or_eof(&mut reader, &mut next_probe)? == 0);

        build_stream_aad(&mut aad_buf, chunk_idx, is_final, base_aad);
        let nonce = make_chunk_nonce(chunk_idx);
        let pt_len = cipher
            .open_in_place(
                Nonce::assume_unique_for_key(nonce),
                Aad::from(&aad_buf),
                &mut buf[..frame_len],
            )
            .map_err(|_| CryptoError::OperationFailed)?
            .len();

        writer
            .write_all(&buf[..pt_len])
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

fn derive_stream_key_into(
    base_key: &DerivedKey,
    stream_salt: &[u8; STREAM_SALT_LEN],
    out: &mut [u8],
) -> Result<(), CryptoError> {
    if out.len() != KEY_LEN {
        return Err(CryptoError::InvalidInput);
    }
    base_key.expose_read(|kb| {
        let mut hasher = blake3::Hasher::new_keyed(kb);
        hasher.update(b"otter:stream-key:");
        hasher.update(stream_salt);
        out.copy_from_slice(hasher.finalize().as_bytes());
    })
}

fn compute_stream_header_commitment(
    stream_key: &[u8; KEY_LEN],
    stream_salt: &[u8; STREAM_SALT_LEN],
    aad_len: u32,
    base_aad: &[u8],
) -> [u8; COMMITMENT_LEN] {
    let mut hasher = blake3::Hasher::new_keyed(stream_key);
    hasher.update(b"otter:stream-hdr:");
    hasher.update(stream_salt);
    hasher.update(&aad_len.to_be_bytes());
    hasher.update(base_aad);
    *hasher.finalize().as_bytes()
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
