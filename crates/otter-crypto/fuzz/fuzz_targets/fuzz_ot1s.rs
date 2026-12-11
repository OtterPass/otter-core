#![no_main]

use libfuzzer_sys::fuzz_target;
use otter_crypto::ShamirShare;

fuzz_target!(|data: &[u8]| {
    if let Ok(text) = std::str::from_utf8(data) {
        if let Ok(share) = ShamirShare::parse_ot1s(text) {
            let _ = share.to_ot1s_string();
        }
    }
});
