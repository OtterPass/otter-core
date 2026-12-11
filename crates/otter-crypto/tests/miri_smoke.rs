//! Miri-only smoke tests for the pure logic paths.
//!
//! `mmap`/`mprotect` are not modeled by Miri; `GuardedSecret` compiles a mutex-backed
//! fallback under `cfg(miri)`, so these tests still exercise the secret-handling state
//! machine, OT1 formatting, Shamir arithmetic, and Merkle proof logic under the
//! interpreter.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
#![cfg(miri)]

use std::panic::{catch_unwind, AssertUnwindSafe};

use otter_crypto::{
    ct_eq, merkle_leaf_hash, reconstruct_secret_key, split_with_coeffs, verify_inclusion,
    DerivedKey, GuardedSecret, MerkleTree, SecretKey, ShamirShare,
};

#[test]
fn ot1_roundtrip_under_miri() {
    let raw = [0x2A; 16];
    let sk = SecretKey::from_bytes(raw).unwrap();
    let encoded = sk.to_ot1_stack().unwrap();
    let parsed = SecretKey::parse_ot1(encoded.as_str()).unwrap();
    assert!(parsed.expose_read(|b| ct_eq(b, &raw)).unwrap());

    let mut mutated = encoded.as_bytes().to_vec();
    mutated[6] = if mutated[6] == b'A' { b'B' } else { b'A' };
    assert!(SecretKey::parse_ot1(std::str::from_utf8(&mutated).unwrap()).is_err());
}

#[test]
fn shamir_arithmetic_under_miri() {
    let sk = SecretKey::from_bytes([0x9C; 16]).unwrap();
    let coeffs = [0x11u8; 32];
    let shares = split_with_coeffs(&sk, 3, 5, &coeffs).unwrap();

    let subset: Vec<ShamirShare> = [0usize, 2, 4]
        .into_iter()
        .map(|i| {
            let encoded = shares[i].to_ot1s_stack().unwrap();
            ShamirShare::parse_ot1s(encoded.as_str()).unwrap()
        })
        .collect();
    let recovered = reconstruct_secret_key(&subset).unwrap();
    assert!(recovered
        .expose_read(|r| sk.expose_read(|s| ct_eq(r, s)).unwrap())
        .unwrap());
}

#[test]
fn merkle_proofs_under_miri() {
    let key = DerivedKey::from_bytes([0x4E; 32]).unwrap();
    let leaves: Vec<[u8; 32]> = (0..5)
        .map(|i| merkle_leaf_hash(&key, format!("item-{i}").as_bytes(), i, &[0x11; 16]).unwrap())
        .collect();
    let tree = MerkleTree::build(&key, &leaves).unwrap();
    for (idx, leaf) in leaves.iter().enumerate() {
        let proof = tree.prove_inclusion(idx).unwrap();
        assert!(verify_inclusion(&key, &tree.root(), leaf, &proof).unwrap());
    }
}

#[test]
fn guarded_poison_recovery_under_miri() {
    let guarded = GuardedSecret::new(&mut [0x5A; 32]).unwrap();
    let result = catch_unwind(AssertUnwindSafe(|| {
        let _ = guarded.expose_read(|_| -> () { panic!("miri panic window") });
    }));
    assert!(result.is_err());
    guarded
        .expose_read(|bytes| assert_eq!(bytes, &[0x5A; 32]))
        .unwrap();
}
