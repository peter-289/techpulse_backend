#![no_main]

use libfuzzer_sys::fuzz_target;
use scanner_runner_core::HostPolicy;

fuzz_target!(|input: &[u8]| {
    if let Ok(document) = std::str::from_utf8(input) {
        let _ = HostPolicy::parse_toml(document);
    }
});
