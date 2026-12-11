//! Statistical timing checks for secret-dependent comparison paths.
//!
//! These are `#[ignore]` tests because CI runners are noisy. Run them on a quiet machine
//! in release mode:
//!
//! ```text
//! cargo test --release -p otter-crypto --test timing -- --ignored --test-threads=1
//! ```
//!
//! The harness interleaves batches from two classes and applies Welch's t-test to the
//! per-batch means. A large |t| is evidence of a data-dependent timing difference; it is
//! not a proof of constant time. Set `OTTER_TIMING_T` to change the threshold (default 15).

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::hint::black_box;
use std::time::Instant;

use otter_crypto::{
    compute_session_verifier, derive_vault_subkeys, verify_session_password, CryptoError,
    DerivedKey, SecretKey,
};

const WARMUP_BATCHES: usize = 150;
const SAMPLES: usize = 500;

fn mean(values: &[f64]) -> f64 {
    values.iter().sum::<f64>() / values.len() as f64
}

fn variance(values: &[f64], mean: f64) -> f64 {
    values
        .iter()
        .map(|value| (value - mean).powi(2))
        .sum::<f64>()
        / (values.len() as f64 - 1.0)
}

fn welch_t(a: &[f64], b: &[f64]) -> f64 {
    let mean_a = mean(a);
    let mean_b = mean(b);
    let var_a = variance(a, mean_a);
    let var_b = variance(b, mean_b);
    let denominator = (var_a / a.len() as f64 + var_b / b.len() as f64).sqrt();
    if denominator == 0.0 {
        0.0
    } else {
        (mean_a - mean_b) / denominator
    }
}

fn time_batch(f: &mut impl FnMut(), batch: usize) -> f64 {
    let start = Instant::now();
    for _ in 0..batch {
        f();
    }
    start.elapsed().as_nanos() as f64 / batch as f64
}

fn assert_no_large_delta(
    name: &str,
    batch: usize,
    mut class_a: impl FnMut(),
    mut class_b: impl FnMut(),
) {
    for _ in 0..WARMUP_BATCHES {
        black_box(time_batch(&mut class_a, batch));
        black_box(time_batch(&mut class_b, batch));
    }

    let mut samples_a = Vec::with_capacity(SAMPLES);
    let mut samples_b = Vec::with_capacity(SAMPLES);
    for _ in 0..SAMPLES {
        samples_a.push(time_batch(&mut class_a, batch));
        samples_b.push(time_batch(&mut class_b, batch));
    }

    let mean_a = mean(&samples_a);
    let mean_b = mean(&samples_b);
    let t = welch_t(&samples_a, &samples_b).abs();
    let threshold = std::env::var("OTTER_TIMING_T")
        .ok()
        .and_then(|value| value.parse::<f64>().ok())
        .unwrap_or(15.0);

    println!(
        "{name}: class_a={mean_a:.2}ns class_b={mean_b:.2}ns |t|={t:.2} (threshold {threshold})"
    );
    assert!(
        t < threshold,
        "{name}: |t|={t:.2} exceeds threshold {threshold}; investigate a data-dependent path"
    );
}

#[test]
#[ignore = "statistical timing test; run in release on a quiet machine"]
fn timing_ct_eq_equal_vs_differing() {
    let a = [0x5A; 32];
    let equal = [0x5A; 32];
    let differing = [0x5B; 32];
    assert_no_large_delta(
        "ct_eq(equal) vs ct_eq(differing)",
        2_000,
        || {
            black_box(otter_crypto::ct_eq(black_box(&a), black_box(&equal)));
        },
        || {
            black_box(otter_crypto::ct_eq(black_box(&a), black_box(&differing)));
        },
    );
}

#[test]
#[ignore = "statistical timing test; run in release on a quiet machine"]
fn timing_ot1_checksum_valid_vs_invalid() {
    let sk = SecretKey::from_bytes([0x42; 16]).unwrap();
    let valid = sk.to_ot1_string().unwrap();
    let mut chars: Vec<char> = valid.chars().collect();
    let last = chars.len() - 1;
    chars[last] = if chars[last] == '0' { '1' } else { '0' };
    let invalid: String = chars.into_iter().collect();
    assert_eq!(
        SecretKey::verify_ot1_format(&invalid).err(),
        Some(CryptoError::InvalidChecksum)
    );

    assert_no_large_delta(
        "OT1 verify(valid) vs verify(bad checksum)",
        500,
        || {
            black_box(SecretKey::verify_ot1_format(black_box(valid.as_str())).is_ok());
        },
        || {
            black_box(SecretKey::verify_ot1_format(black_box(&invalid)).is_ok());
        },
    );
}

#[test]
#[ignore = "statistical timing test; run in release on a quiet machine"]
fn timing_session_verifier_right_vs_wrong_password() {
    let subkeys = derive_vault_subkeys(&DerivedKey::from_bytes([0x3C; 32]).unwrap()).unwrap();
    let verifier =
        compute_session_verifier(&subkeys.session_verify_key, "correct horse battery").unwrap();
    let wrong = "correct horse batterz";
    assert!(verify_session_password(
        &subkeys.session_verify_key,
        &verifier,
        "correct horse battery"
    )
    .unwrap());
    assert!(!verify_session_password(&subkeys.session_verify_key, &verifier, wrong).unwrap());

    assert_no_large_delta(
        "session verifier(right) vs verifier(wrong)",
        500,
        || {
            black_box(
                verify_session_password(
                    black_box(&subkeys.session_verify_key),
                    black_box(&verifier),
                    black_box("correct horse battery"),
                )
                .unwrap(),
            );
        },
        || {
            black_box(
                verify_session_password(
                    black_box(&subkeys.session_verify_key),
                    black_box(&verifier),
                    black_box(wrong),
                )
                .unwrap(),
            );
        },
    );
}
