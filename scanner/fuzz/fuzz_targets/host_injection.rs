#![no_main]

use libfuzzer_sys::fuzz_target;
use scanner_guest_proto::{
    HostInjectionSession, HostMessage, InjectBegin, InjectChunk, InjectionMode,
    MAX_INJECTION_CHUNK_BYTES,
};

fuzz_target!(|input: &[u8]| {
    let payload = if input.is_empty() {
        &[0_u8][..]
    } else {
        input
            .get(..MAX_INJECTION_CHUNK_BYTES)
            .unwrap_or(input)
    };
    let payload_size = match u64::try_from(payload.len()) {
        Ok(size) => size,
        Err(_) => return,
    };
    let expected_sha256 = [0x42; 32];
    let mut valid_session = match HostInjectionSession::new(payload_size, expected_sha256) {
        Ok(session) => session,
        Err(_) => return,
    };
    let begin = HostMessage::InjectBegin(InjectBegin {
        size: payload_size,
        sha256: expected_sha256,
        mode: InjectionMode::Artifact,
    });
    if valid_session.accept(&begin).is_ok() {
        let chunk = HostMessage::InjectChunk(InjectChunk {
            sequence: 0,
            bytes: payload.to_vec(),
        });
        if valid_session.accept(&chunk).is_ok() {
            let _ = valid_session.accept(&HostMessage::InjectEnd);
        }
    }

    let mut adversarial_session = match HostInjectionSession::new(payload_size, expected_sha256) {
        Ok(session) => session,
        Err(_) => return,
    };
    if adversarial_session.accept(&begin).is_ok() {
        let sequence = input.first().copied().map(u32::from).unwrap_or(1);
        let chunk = HostMessage::InjectChunk(InjectChunk {
            sequence,
            bytes: payload.to_vec(),
        });
        let _ = adversarial_session.accept(&chunk);
    }

    let mut hash_mismatch_session =
        match HostInjectionSession::new(payload_size, expected_sha256) {
            Ok(session) => session,
            Err(_) => return,
        };
    let mismatched_begin = HostMessage::InjectBegin(InjectBegin {
        size: payload_size,
        sha256: [0x24; 32],
        mode: InjectionMode::Artifact,
    });
    let _ = hash_mismatch_session.accept(&mismatched_begin);
});
