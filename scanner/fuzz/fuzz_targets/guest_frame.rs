#![no_main]

use libfuzzer_sys::fuzz_target;
use scanner_guest_proto::{decode_guest_message, decode_host_message};

fuzz_target!(|input: &[u8]| {
    let _ = decode_guest_message(input);
    let _ = decode_host_message(input);
});
