#![forbid(unsafe_code)]
#![deny(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use ed25519_dalek::{Signature, Verifier, VerifyingKey};
use scanner_core::{EventKind, SyscallEvent, Telemetry};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use thiserror::Error;

pub const TESTKIT_SCHEMA_VERSION: &str = "1.0.0";
pub const MAX_SIGNED_SIMULATOR_BYTES: usize = 1_048_576;
pub const MAX_SIMULATOR_EVENTS: usize = 10_000;
pub const MAX_SIMULATOR_DURATION_MS: u32 = 300_000;
pub const MAX_LABEL_BYTES: usize = 128;
pub const MAX_PATH_BYTES: usize = 1_024;
const SIGNATURE_DOMAIN: &[u8] = b"techpulse-testkit-simulator-v1\0";

#[derive(Debug, Error)]
pub enum TestkitError {
    #[error("invalid testkit trust configuration")]
    InvalidTrustConfiguration,
    #[error("signed simulator exceeds the size limit")]
    ArtifactTooLarge,
    #[error("signed simulator envelope is malformed")]
    InvalidEnvelope,
    #[error("simulator signing key is not trusted")]
    UntrustedKey,
    #[error("simulator payload hash does not match")]
    HashMismatch,
    #[error("simulator signature is invalid")]
    InvalidSignature,
    #[error("simulator payload is invalid")]
    InvalidProgram,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct SignedSimulatorEnvelope {
    schema_version: String,
    key_id: String,
    payload_sha256: String,
    payload: String,
    signature: String,
}

#[derive(Clone, Debug, Deserialize, Serialize, Eq, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct SimulatorProgram {
    pub schema_version: String,
    pub simulator_id: String,
    pub events: Vec<SimulatedEvent>,
}

impl SimulatorProgram {
    pub fn validate(&self) -> Result<(), TestkitError> {
        if self.schema_version != TESTKIT_SCHEMA_VERSION
            || !valid_identifier(&self.simulator_id, 64)
            || self.events.len() > MAX_SIMULATOR_EVENTS
        {
            return Err(TestkitError::InvalidProgram);
        }
        let mut previous_time = 0;
        for event in &self.events {
            event.validate()?;
            if event.at_ms < previous_time {
                return Err(TestkitError::InvalidProgram);
            }
            previous_time = event.at_ms;
        }
        Ok(())
    }
}

#[derive(Clone, Copy, Debug, Deserialize, Serialize, Eq, PartialEq)]
#[serde(rename_all = "snake_case")]
pub enum SimulatedEventKind {
    Syscall,
    FileChange,
    Process,
    NetworkAttempt,
}

#[derive(Clone, Debug, Deserialize, Serialize, Eq, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct SimulatedEvent {
    pub at_ms: u32,
    pub kind: SimulatedEventKind,
    pub label: String,
    pub path: Option<String>,
}

impl SimulatedEvent {
    fn validate(&self) -> Result<(), TestkitError> {
        if self.at_ms > MAX_SIMULATOR_DURATION_MS
            || !valid_text(&self.label, MAX_LABEL_BYTES)
            || self
                .path
                .as_deref()
                .is_some_and(|path| !valid_simulator_path(path))
        {
            return Err(TestkitError::InvalidProgram);
        }
        Ok(())
    }
}

pub struct TestkitVerifier {
    trusted_keys: BTreeMap<String, VerifyingKey>,
}

impl TestkitVerifier {
    pub fn new(
        trusted_keys: impl IntoIterator<Item = (String, VerifyingKey)>,
    ) -> Result<Self, TestkitError> {
        let mut keys = BTreeMap::new();
        for (key_id, key) in trusted_keys {
            if !valid_identifier(&key_id, 64) || keys.insert(key_id, key).is_some() {
                return Err(TestkitError::InvalidTrustConfiguration);
            }
        }
        if keys.is_empty() {
            return Err(TestkitError::InvalidTrustConfiguration);
        }
        Ok(Self { trusted_keys: keys })
    }

    pub fn verify(&self, encoded: &[u8]) -> Result<VerifiedSimulator, TestkitError> {
        if encoded.is_empty() || encoded.len() > MAX_SIGNED_SIMULATOR_BYTES {
            return Err(TestkitError::ArtifactTooLarge);
        }
        let envelope: SignedSimulatorEnvelope =
            serde_json::from_slice(encoded).map_err(|_| TestkitError::InvalidEnvelope)?;
        let canonical_envelope =
            serde_json::to_vec(&envelope).map_err(|_| TestkitError::InvalidEnvelope)?;
        if canonical_envelope != encoded {
            return Err(TestkitError::InvalidEnvelope);
        }
        if envelope.schema_version != TESTKIT_SCHEMA_VERSION
            || !valid_identifier(&envelope.key_id, 64)
            || !valid_sha256(&envelope.payload_sha256)
        {
            return Err(TestkitError::InvalidEnvelope);
        }
        let key = self
            .trusted_keys
            .get(&envelope.key_id)
            .ok_or(TestkitError::UntrustedKey)?;
        let payload = URL_SAFE_NO_PAD
            .decode(envelope.payload.as_bytes())
            .map_err(|_| TestkitError::InvalidEnvelope)?;
        if payload.is_empty() || payload.len() > MAX_SIGNED_SIMULATOR_BYTES {
            return Err(TestkitError::ArtifactTooLarge);
        }
        if URL_SAFE_NO_PAD.encode(&payload) != envelope.payload {
            return Err(TestkitError::InvalidEnvelope);
        }
        let payload_hash = format!("{:x}", Sha256::digest(&payload));
        if !payload_hash.eq_ignore_ascii_case(&envelope.payload_sha256) {
            return Err(TestkitError::HashMismatch);
        }
        let signature_bytes = URL_SAFE_NO_PAD
            .decode(envelope.signature.as_bytes())
            .map_err(|_| TestkitError::InvalidSignature)?;
        if URL_SAFE_NO_PAD.encode(&signature_bytes) != envelope.signature {
            return Err(TestkitError::InvalidSignature);
        }
        let signature =
            Signature::from_slice(&signature_bytes).map_err(|_| TestkitError::InvalidSignature)?;
        key.verify(
            &signature_message(&envelope.key_id, &payload_hash),
            &signature,
        )
        .map_err(|_| TestkitError::InvalidSignature)?;

        let program: SimulatorProgram =
            serde_json::from_slice(&payload).map_err(|_| TestkitError::InvalidProgram)?;
        let canonical_program =
            serde_json::to_vec(&program).map_err(|_| TestkitError::InvalidProgram)?;
        if canonical_program != payload {
            return Err(TestkitError::InvalidProgram);
        }
        program.validate()?;
        Ok(VerifiedSimulator {
            key_id: envelope.key_id,
            payload_sha256: payload_hash,
            program,
        })
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct VerifiedSimulator {
    key_id: String,
    payload_sha256: String,
    program: SimulatorProgram,
}

impl VerifiedSimulator {
    pub fn key_id(&self) -> &str {
        &self.key_id
    }

    pub fn payload_sha256(&self) -> &str {
        &self.payload_sha256
    }

    pub fn program(&self) -> &SimulatorProgram {
        &self.program
    }

    pub fn to_telemetry(&self) -> Result<Telemetry, TestkitError> {
        let mut events = Vec::with_capacity(self.program.events.len());
        for event in &self.program.events {
            let monotonic_ns = u64::from(event.at_ms)
                .checked_add(1)
                .and_then(|at_ms| at_ms.checked_mul(1_000_000))
                .ok_or(TestkitError::InvalidProgram)?;
            let kind = match event.kind {
                SimulatedEventKind::Syscall => EventKind::Syscall,
                SimulatedEventKind::FileChange => EventKind::FileChange,
                SimulatedEventKind::Process => EventKind::Process,
                SimulatedEventKind::NetworkAttempt => EventKind::NetworkAttempt,
            };
            let normalized = SyscallEvent::new_with_details(
                monotonic_ns,
                1,
                0,
                kind,
                event.label.clone(),
                event.path.clone(),
            )
            .map_err(|_| TestkitError::InvalidProgram)?;
            events.push(normalized);
        }
        Telemetry::new(events, 0, self.program.events.is_empty())
            .map_err(|_| TestkitError::InvalidProgram)
    }
}

fn signature_message(key_id: &str, payload_sha256: &str) -> Vec<u8> {
    let mut message = Vec::new();
    message.extend_from_slice(SIGNATURE_DOMAIN);
    message.extend_from_slice(key_id.as_bytes());
    message.push(0);
    message.extend_from_slice(payload_sha256.as_bytes());
    message
}

fn valid_identifier(value: &str, max_bytes: usize) -> bool {
    !value.is_empty()
        && value.len() <= max_bytes
        && value
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || b"._-".contains(&byte))
}

fn valid_text(value: &str, max_bytes: usize) -> bool {
    !value.is_empty() && value.len() <= max_bytes && !value.chars().any(char::is_control)
}

fn valid_simulator_path(path: &str) -> bool {
    !path.is_empty()
        && path.len() <= MAX_PATH_BYTES
        && !path.starts_with('/')
        && !path.contains('\\')
        && !path.contains(':')
        && !path.chars().any(char::is_control)
        && path
            .split('/')
            .all(|part| !part.is_empty() && part != "." && part != "..")
}

fn valid_sha256(value: &str) -> bool {
    value.len() == 64 && value.bytes().all(|byte| byte.is_ascii_hexdigit())
}

#[cfg(test)]
mod tests {
    use super::*;
    use base64::Engine;
    use ed25519_dalek::{Signer, SigningKey};
    use rand_core::OsRng;

    fn program_json() -> Result<Vec<u8>, serde_json::Error> {
        serde_json::to_vec(&SimulatorProgram {
            schema_version: TESTKIT_SCHEMA_VERSION.to_owned(),
            simulator_id: "benign-fixture".to_owned(),
            events: vec![SimulatedEvent {
                at_ms: 10,
                kind: SimulatedEventKind::NetworkAttempt,
                label: "dns-query".to_owned(),
                path: None,
            }],
        })
    }

    fn signed_simulator(
        signing_key: &SigningKey,
        key_id: &str,
        payload: &[u8],
    ) -> Result<Vec<u8>, serde_json::Error> {
        let payload_sha256 = format!("{:x}", Sha256::digest(payload));
        let signature = signing_key.sign(&signature_message(key_id, &payload_sha256));
        serde_json::to_vec(&SignedSimulatorEnvelope {
            schema_version: TESTKIT_SCHEMA_VERSION.to_owned(),
            key_id: key_id.to_owned(),
            payload_sha256,
            payload: URL_SAFE_NO_PAD.encode(payload),
            signature: URL_SAFE_NO_PAD.encode(signature.to_bytes()),
        })
    }

    #[test]
    fn verifier_accepts_only_a_valid_signed_simulator_program() {
        let signing_key = SigningKey::generate(&mut OsRng);
        let key_id = "ephemeral-testkit-key";
        let payload = program_json();
        assert!(payload.is_ok());
        if let Ok(payload) = payload {
            let encoded = signed_simulator(&signing_key, key_id, &payload);
            assert!(encoded.is_ok());
            if let Ok(encoded) = encoded {
                let verifier =
                    TestkitVerifier::new([(key_id.to_owned(), VerifyingKey::from(&signing_key))]);
                assert!(verifier.is_ok());
                if let Ok(verifier) = verifier {
                    let result = verifier.verify(&encoded);
                    assert!(result.is_ok());
                    if let Ok(simulator) = result {
                        assert_eq!(simulator.key_id(), key_id);
                        assert_eq!(simulator.program().events.len(), 1);
                        assert!(matches!(
                            simulator.to_telemetry(),
                            Ok(telemetry) if telemetry.events().len() == 1
                        ));
                    }
                }
            }
        }
    }

    #[test]
    fn verifier_rejects_tampering_untrusted_keys_and_unknown_program_fields() {
        let signing_key = SigningKey::generate(&mut OsRng);
        let key_id = "ephemeral-testkit-key";
        let payload =
            br#"{"schema_version":"1.0.0","simulator_id":"fixture","events":[],"command":"run"}"#;
        let encoded = signed_simulator(&signing_key, key_id, payload);
        assert!(encoded.is_ok());
        if let Ok(encoded) = encoded {
            let verifier =
                TestkitVerifier::new([(key_id.to_owned(), VerifyingKey::from(&signing_key))]);
            assert!(verifier.is_ok());
            if let Ok(verifier) = verifier {
                assert!(matches!(
                    verifier.verify(&encoded),
                    Err(TestkitError::InvalidProgram)
                ));
                let untrusted = TestkitVerifier::new([(
                    "other-key".to_owned(),
                    VerifyingKey::from(&SigningKey::generate(&mut OsRng)),
                )]);
                assert!(untrusted.is_ok());
                if let Ok(untrusted) = untrusted {
                    assert!(matches!(
                        untrusted.verify(&encoded),
                        Err(TestkitError::UntrustedKey)
                    ));
                }
            }
        }
    }

    #[test]
    fn verifier_rejects_noncanonical_envelopes_and_programs() {
        let signing_key = SigningKey::generate(&mut OsRng);
        let key_id = "ephemeral-testkit-key";
        let payload = program_json();
        assert!(payload.is_ok());
        if let Ok(payload) = payload {
            let encoded = signed_simulator(&signing_key, key_id, &payload);
            assert!(encoded.is_ok());
            if let Ok(encoded) = encoded {
                let verifier =
                    TestkitVerifier::new([(key_id.to_owned(), VerifyingKey::from(&signing_key))]);
                assert!(verifier.is_ok());
                if let Ok(verifier) = verifier {
                    let mut noncanonical_envelope = vec![b' '];
                    noncanonical_envelope.extend_from_slice(&encoded);
                    assert!(matches!(
                        verifier.verify(&noncanonical_envelope),
                        Err(TestkitError::InvalidEnvelope)
                    ));

                    let noncanonical_payload =
                        br#"{ "schema_version":"1.0.0","simulator_id":"benign-fixture","events":[{"at_ms":10,"kind":"network_attempt","label":"dns-query","path":null}]}"#;
                    let encoded = signed_simulator(&signing_key, key_id, noncanonical_payload);
                    assert!(encoded.is_ok());
                    if let Ok(encoded) = encoded {
                        assert!(matches!(
                            verifier.verify(&encoded),
                            Err(TestkitError::InvalidProgram)
                        ));
                    }
                }
            }
        }
    }

    #[test]
    fn verified_simulator_events_become_normalized_telemetry() {
        let signing_key = SigningKey::generate(&mut OsRng);
        let key_id = "ephemeral-testkit-key";
        let program = SimulatorProgram {
            schema_version: TESTKIT_SCHEMA_VERSION.to_owned(),
            simulator_id: "benign-fixture".to_owned(),
            events: vec![
                SimulatedEvent {
                    at_ms: 0,
                    kind: SimulatedEventKind::Syscall,
                    label: "open".to_owned(),
                    path: Some("tmp/sample.bin".to_owned()),
                },
                SimulatedEvent {
                    at_ms: 1,
                    kind: SimulatedEventKind::FileChange,
                    label: "write".to_owned(),
                    path: Some("tmp/sample.bin".to_owned()),
                },
                SimulatedEvent {
                    at_ms: 2,
                    kind: SimulatedEventKind::Process,
                    label: "spawn".to_owned(),
                    path: None,
                },
                SimulatedEvent {
                    at_ms: 3,
                    kind: SimulatedEventKind::NetworkAttempt,
                    label: "dns-query".to_owned(),
                    path: None,
                },
            ],
        };
        let payload = serde_json::to_vec(&program);
        assert!(payload.is_ok());
        if let Ok(payload) = payload {
            let encoded = signed_simulator(&signing_key, key_id, &payload);
            assert!(encoded.is_ok());
            if let Ok(encoded) = encoded {
                let verifier =
                    TestkitVerifier::new([(key_id.to_owned(), VerifyingKey::from(&signing_key))]);
                assert!(verifier.is_ok());
                if let Ok(verifier) = verifier {
                    let simulator = verifier.verify(&encoded);
                    assert!(simulator.is_ok());
                    if let Ok(simulator) = simulator {
                        let telemetry = simulator.to_telemetry();
                        assert!(telemetry.is_ok());
                        if let Ok(telemetry) = telemetry {
                            assert_eq!(telemetry.events().len(), 4);
                            assert_eq!(
                                telemetry
                                    .events()
                                    .iter()
                                    .map(SyscallEvent::kind)
                                    .collect::<Vec<_>>(),
                                vec![
                                    EventKind::Syscall,
                                    EventKind::FileChange,
                                    EventKind::Process,
                                    EventKind::NetworkAttempt,
                                ]
                            );
                            let first_event = telemetry.events().first();
                            assert!(first_event.is_some());
                            if let Some(first_event) = first_event {
                                assert_eq!(first_event.monotonic_ns(), 1_000_000);
                                assert_eq!(first_event.path(), Some("tmp/sample.bin"));
                            }
                        }
                    }
                }
            }
        }
    }

    #[test]
    fn simulator_program_rejects_unsafe_paths_and_unsorted_events() {
        let program = SimulatorProgram {
            schema_version: TESTKIT_SCHEMA_VERSION.to_owned(),
            simulator_id: "fixture".to_owned(),
            events: vec![SimulatedEvent {
                at_ms: 1,
                kind: SimulatedEventKind::FileChange,
                label: "write".to_owned(),
                path: Some("../outside".to_owned()),
            }],
        };
        assert!(matches!(
            program.validate(),
            Err(TestkitError::InvalidProgram)
        ));

        for path in [
            "/etc/passwd",
            "C:/Windows/system.ini",
            "folder\\file",
            "folder//file",
            "./file",
        ] {
            let program = SimulatorProgram {
                schema_version: TESTKIT_SCHEMA_VERSION.to_owned(),
                simulator_id: "fixture".to_owned(),
                events: vec![SimulatedEvent {
                    at_ms: 1,
                    kind: SimulatedEventKind::FileChange,
                    label: "write".to_owned(),
                    path: Some(path.to_owned()),
                }],
            };
            assert!(matches!(
                program.validate(),
                Err(TestkitError::InvalidProgram)
            ));
        }

        let program = SimulatorProgram {
            schema_version: TESTKIT_SCHEMA_VERSION.to_owned(),
            simulator_id: "fixture".to_owned(),
            events: vec![
                SimulatedEvent {
                    at_ms: 2,
                    kind: SimulatedEventKind::Process,
                    label: "second".to_owned(),
                    path: None,
                },
                SimulatedEvent {
                    at_ms: 1,
                    kind: SimulatedEventKind::Process,
                    label: "first".to_owned(),
                    path: None,
                },
            ],
        };
        assert!(matches!(
            program.validate(),
            Err(TestkitError::InvalidProgram)
        ));
    }
}
