#![no_main]

use libfuzzer_sys::fuzz_target;
use otter_crypto::SecretKey;

fuzz_target!(|data: &[u8]| {
    if let Ok(text) = std::str::from_utf8(data) {
        if let Ok(key) = SecretKey::parse_ot1(text) {
            let _ = key.to_ot1_stack();
        }
    }
});
