#![no_main]

use std::io::Cursor;

use libfuzzer_sys::fuzz_target;
use otter_crypto::{open_stream, DerivedKey};

fuzz_target!(|data: &[u8]| {
    if data.len() < 33 {
        return;
    }
    let key_bytes: [u8; 32] = match data[..32].try_into() {
        Ok(b) => b,
        Err(_) => return,
    };
    if let Ok(key) = DerivedKey::from_bytes(key_bytes) {
        let mut out = Vec::new();
        let _ = open_stream(
            &key,
            Cursor::new(&data[32..]),
            &mut out,
            b"otter:fuzz-stream",
        );
    }
});
