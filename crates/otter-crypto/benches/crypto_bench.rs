use std::hint::black_box;

use criterion::{criterion_group, criterion_main, Criterion};
use otter_crypto::{
    derive_master_keys_2skd, open_aes256_gcm, reconstruct_secret_key, respond_hybrid_pairing,
    seal_aes256_gcm, split_secret_key, DerivedKey, HybridPairingInitiator, KdfConfig, SecretKey,
};

fn bench_otter_crypto(c: &mut Criterion) {
    let sk = SecretKey::from_bytes([0x42; 16]);
    let ot1 = sk.to_ot1_string();
    let salt = [0x11; 16];
    let key = DerivedKey::from_bytes([0x7E; 32]);
    let aad = b"otter:item:vault-1:item-1:1";
    let payload = vec![0xAB; 512];
    let sealed = seal_aes256_gcm(&key, &payload, aad).unwrap();

    c.bench_function("ot1_parse_and_damm_gf32", |b| {
        b.iter(|| SecretKey::parse_ot1(black_box(&ot1)).unwrap());
    });

    let shares = split_secret_key(&sk, 3, 5).unwrap();
    c.bench_function("shamir_gf256_3of5_reconstruct", |b| {
        b.iter(|| reconstruct_secret_key(black_box(&shares[..3])).unwrap());
    });

    c.bench_function("aes256_gcm_seal_512b", |b| {
        b.iter(|| seal_aes256_gcm(black_box(&key), black_box(&payload), black_box(aad)).unwrap());
    });

    c.bench_function("aes256_gcm_open_512b", |b| {
        b.iter(|| open_aes256_gcm(black_box(&key), black_box(&sealed), black_box(aad)).unwrap());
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
