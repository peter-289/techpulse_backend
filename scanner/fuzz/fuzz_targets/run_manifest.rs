#![no_main]

use libfuzzer_sys::fuzz_target;
use scanner_runner_core::RunManifest;

fuzz_target!(|input: &[u8]| {
    if let Ok(manifest) = serde_json::from_slice::<RunManifest>(input) {
        let _ = manifest.validate(&[]);
    }
});
