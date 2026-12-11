#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::hint::black_box;

use criterion::{criterion_group, criterion_main, Criterion};
use otter_crypto::{
    compute_session_verifier, derive_master_keys_2skd, merkle_leaf_hash, opaque_client_login_start,
    opaque_client_register_start, open_aes256_gcm_in_place, open_kc_aes256_gcm,
    reconstruct_secret_key, respond_hybrid_pairing, seal_aes256_gcm_in_place, seal_kc_aes256_gcm,
    split_secret_key, verify_inclusion, verify_session_password, with_aes256_gcm_session,
    DerivedKey, GuardedSecret, HybridPairingInitiator, KdfConfig, MerkleTree, OpaqueServerKeypair,
    SecretKey,
};

fn bench_otter_crypto(c: &mut Criterion) {
    let sk = SecretKey::from_bytes([0x42; 16]).unwrap();
    let ot1 = sk.to_ot1_stack().unwrap();
    let salt = [0x11; 16];
    let key = DerivedKey::from_bytes([0x7E; 32]).unwrap();
    let aad = b"otter:item:vault-1:item-1:1";
    let mut payload = vec![0xAB; 512];
    let nonce = seal_aes256_gcm_in_place(&key, &mut payload, aad).unwrap();

    c.bench_function("ot1_typo_check_zero_alloc_damm_gf32", |b| {
        b.iter(|| SecretKey::verify_ot1_format(black_box(ot1.as_str())).unwrap());
    });

    c.bench_function("ot1_parse_guarded_page_damm_gf32", |b| {
        b.iter(|| SecretKey::parse_ot1(black_box(ot1.as_str())).unwrap());
    });

    let mut raw_secret = [0xA7; 32];
    let guarded = GuardedSecret::new(&mut raw_secret).unwrap();
    c.bench_function("guarded_secret_expose_read", |b| {
        b.iter(|| guarded.expose_read(|sec| black_box(sec[0])).unwrap());
    });

    let session_verifier = compute_session_verifier(&key, "otter-correct-horse-battery").unwrap();
    c.bench_function("session_verify_password_fast_path", |b| {
        b.iter(|| {
            verify_session_password(
                black_box(&key),
                black_box(&session_verifier),
                black_box("otter-correct-horse-battery"),
            )
            .unwrap()
        });
    });

    let shares = split_secret_key(&sk, 3, 5).unwrap();
    c.bench_function("shamir_gf256_3of5_reconstruct", |b| {
        b.iter(|| reconstruct_secret_key(black_box(&shares[..3])).unwrap());
    });

    c.bench_function("aes256_gcm_in_place_open_512b", |b| {
        b.iter(|| {
            let mut scratch = payload.clone();
            open_aes256_gcm_in_place(black_box(&key), &mut scratch, nonce, black_box(aad)).unwrap();
        });
    });

    let kc_box = seal_kc_aes256_gcm(&key, &[0xAB; 512], aad).unwrap();
    c.bench_function("kc_aes256_gcm_open_512b", |b| {
        b.iter(|| open_kc_aes256_gcm(black_box(&key), black_box(&kc_box), black_box(aad)).unwrap());
    });

    c.bench_function("aes256_gcm_session_batch_100_open", |b| {
        let mut items: Vec<Vec<u8>> = (0..100).map(|_| payload.clone()).collect();
        b.iter(|| {
            with_aes256_gcm_session(black_box(&key), |sess| {
                for item in &mut items {
                    item.clear();
                    item.extend_from_slice(&payload);
                    sess.open_in_place(item, nonce, black_box(aad))?;
                }
                Ok(())
            })
            .unwrap();
        });
    });

    let leaves: Vec<[u8; 32]> = (0..1000)
        .map(|i| merkle_leaf_hash(&key, format!("item-{i}").as_bytes(), 1, &[0x11; 16]).unwrap())
        .collect();
    let tree = MerkleTree::build(&key, &leaves).unwrap();
    let root = tree.root();
    let proof = tree.prove_inclusion(512).unwrap();
    c.bench_function("blake3_merkle_build_1000_leaves", |b| {
        b.iter(|| MerkleTree::build(black_box(&key), black_box(&leaves)).unwrap());
    });
    c.bench_function("blake3_merkle_verify_inclusion", |b| {
        b.iter(|| verify_inclusion(black_box(&key), &root, &leaves[512], &proof).unwrap());
    });

    let srv = OpaqueServerKeypair::generate().unwrap();
    let auth_root = DerivedKey::from_bytes([0x3C; 32]).unwrap();
    let (reg_st, reg_req) = opaque_client_register_start(&auth_root).unwrap();
    let reg_resp = srv.start_registration(&reg_req, b"u1").unwrap();
    let (reg_up, _) = reg_st.finish(&auth_root, &reg_resp).unwrap();
    let pw_file = OpaqueServerKeypair::finish_registration(&reg_up).unwrap();
    c.bench_function("opaque_rfc9807_full_login_handshake", |b| {
        b.iter(|| {
            let (cst, creq) = opaque_client_login_start(&auth_root).unwrap();
            let (sst, cresp) = srv.start_login(Some(&pw_file), &creq, b"u1").unwrap();
            let out = cst.finish(&auth_root, &cresp).unwrap();
            sst.finish(&out.finalization).unwrap()
        });
    });

    c.bench_function("pq_hybrid_mlkem768_x25519_handshake", |b| {
        b.iter(|| {
            let init = HybridPairingInitiator::generate().unwrap();
            let pub_bundle = init.public_bundle();
            let (ct, _, _) = respond_hybrid_pairing(&pub_bundle, b"bench-nonce").unwrap();
            init.complete(&ct, b"bench-nonce").unwrap()
        });
    });

    let mut kdf_group = c.benchmark_group("kdf_2skd");
    kdf_group.sample_size(10);
    kdf_group.bench_function("2skd_650k_pbkdf2_sha256", |b| {
        b.iter(|| {
            derive_master_keys_2skd(
                black_box("otter-correct-horse-battery"),
                black_box(&sk),
                black_box(&salt),
                b"vault-1",
                b"slot-1",
                KdfConfig::default(),
            )
            .unwrap()
        });
    });
    kdf_group.finish();
}

criterion_group!(benches, bench_otter_crypto);
criterion_main!(benches);
