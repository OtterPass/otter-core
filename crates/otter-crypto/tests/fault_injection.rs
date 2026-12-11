//! Syscall failure injection for the audited unsafe error paths.
//!
//! Run with: `cargo test -p otter-crypto --features fault-injection --test fault_injection`

#![cfg(feature = "fault-injection")]
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::io::Cursor;

use otter_crypto::fault::{clear, fail_next, FaultPoint};
use otter_crypto::{
    open_stream, seal_stream, CryptoError, DerivedKey, GuardedSecret, STREAM_CHUNK_SIZE,
};

fn recv_ok(guarded: &GuardedSecret<32>) {
    guarded
        .expose_read(|bytes| assert_eq!(bytes, &[0x77; 32]))
        .unwrap();
}

#[test]
fn mmap_failure_is_reported_zeroizes_input_and_recovers() {
    clear();
    let mut raw = [0x77; 32];
    fail_next(FaultPoint::Mmap);
    assert_eq!(
        GuardedSecret::new(&mut raw).err(),
        Some(CryptoError::OperationFailed)
    );
    assert_eq!(raw, [0u8; 32], "input must be wiped even when mmap fails");

    // The injection is one-shot; the next allocation must succeed.
    let guarded = GuardedSecret::new(&mut [0x77; 32]).unwrap();
    recv_ok(&guarded);
}

#[test]
fn setup_mprotect_failure_rolls_back_the_mapping() {
    clear();
    fail_next(FaultPoint::MprotectSetup);
    assert_eq!(
        GuardedSecret::new(&mut [0x77; 32]).err(),
        Some(CryptoError::OperationFailed)
    );
    let guarded = GuardedSecret::new(&mut [0x77; 32]).unwrap();
    recv_ok(&guarded);
}

#[test]
fn seal_mprotect_failure_wipes_and_unmaps() {
    clear();
    fail_next(FaultPoint::MprotectSeal);
    assert_eq!(
        GuardedSecret::new(&mut [0x77; 32]).err(),
        Some(CryptoError::OperationFailed)
    );
    let guarded = GuardedSecret::new(&mut [0x77; 32]).unwrap();
    recv_ok(&guarded);
}

#[test]
fn read_mprotect_failure_leaves_the_page_sealed_and_readable_later() {
    clear();
    let guarded = GuardedSecret::new(&mut [0x77; 32]).unwrap();
    fail_next(FaultPoint::MprotectRead);
    assert_eq!(
        guarded.expose_read(|bytes| bytes[0]).err(),
        Some(CryptoError::OperationFailed)
    );
    // A failed open must not leave the page readable or the mutex unusable.
    recv_ok(&guarded);
}

#[test]
fn mlock_failure_is_best_effort() {
    clear();
    fail_next(FaultPoint::Mlock);
    let guarded = GuardedSecret::new(&mut [0x77; 32]).unwrap();
    recv_ok(&guarded);
}

#[test]
fn stream_scratch_allocation_failure_is_reported_and_recovers() {
    clear();
    let key = DerivedKey::from_bytes([0x5A; 32]).unwrap();
    let data = vec![0xAB; STREAM_CHUNK_SIZE + 17];

    fail_next(FaultPoint::Mmap);
    let mut encrypted = Vec::new();
    assert_eq!(
        seal_stream(&key, Cursor::new(&data), &mut encrypted, b"otter:fault").err(),
        Some(CryptoError::OperationFailed)
    );

    // Retry cleanly; the failure must not leave global state behind.
    let mut encrypted = Vec::new();
    seal_stream(&key, Cursor::new(&data), &mut encrypted, b"otter:fault").unwrap();
    let mut decrypted = Vec::new();
    open_stream(
        &key,
        Cursor::new(&encrypted),
        &mut decrypted,
        b"otter:fault",
    )
    .unwrap();
    assert_eq!(decrypted, data);
}

#[test]
fn stream_mlock_failure_still_roundtrips() {
    clear();
    let key = DerivedKey::from_bytes([0x6B; 32]).unwrap();
    let data = vec![0xCD; 1024];
    fail_next(FaultPoint::Mlock);
    let mut encrypted = Vec::new();
    seal_stream(&key, Cursor::new(&data), &mut encrypted, b"otter:fault").unwrap();
    let mut decrypted = Vec::new();
    open_stream(
        &key,
        Cursor::new(&encrypted),
        &mut decrypted,
        b"otter:fault",
    )
    .unwrap();
    assert_eq!(decrypted, data);
}
