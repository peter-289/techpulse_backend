#![forbid(unsafe_code)]
#![deny(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::io::Write;
use thiserror::Error;

pub const PROTOCOL_VERSION: u16 = 1;
pub const MAX_FRAME_BYTES: usize = 65_536;
pub const MAX_CHUNK_BYTES: usize = 32_768;
pub const MAX_ENCODED_CHUNK_BYTES: usize = 43_691;
pub const MAX_INJECTION_BYTES: u64 = 5_368_709_120;
pub const MAX_INJECTION_CHUNKS: u32 = 163_840;
pub const MAX_EVENTS_PER_BATCH: usize = 512;
pub const MAX_EVENT_NAME_BYTES: usize = 128;
pub const MAX_EVENT_PATH_BYTES: usize = 1_024;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Direction {
    HostToGuest,
    GuestToHost,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Frame {
    pub protocol_version: u16,
    pub message_id: u64,
    pub message: Message,
}

impl Frame {
    pub fn validate(&self) -> Result<(), ProtocolError> {
        if self.protocol_version != PROTOCOL_VERSION || self.message_id == 0 {
            return Err(ProtocolError::InvalidFrame);
        }
        self.message.validate()
    }

    pub fn validate_direction(&self, direction: Direction) -> Result<(), ProtocolError> {
        self.validate()?;
        if self.message.direction() != direction {
            return Err(ProtocolError::WrongDirection);
        }
        Ok(())
    }
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Message {
    Hello(Hello),
    InjectChunk(InjectionChunk),
    Run(Run),
    EventBatch(EventBatch),
    Heartbeat(Heartbeat),
    Exit(Exit),
}

impl Message {
    fn validate(&self) -> Result<(), ProtocolError> {
        match self {
            Self::Hello(message) => message.validate(),
            Self::InjectChunk(message) => message.validate(),
            Self::Run(message) => message.validate(),
            Self::EventBatch(message) => message.validate(),
            Self::Heartbeat(message) => message.validate(),
            Self::Exit(message) => message.validate(),
        }
    }

    fn direction(&self) -> Direction {
        match self {
            Self::InjectChunk(_) | Self::Run(_) => Direction::HostToGuest,
            Self::Hello(_) | Self::EventBatch(_) | Self::Heartbeat(_) | Self::Exit(_) => {
                Direction::GuestToHost
            }
        }
    }
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Hello {
    pub agent_version: String,
    pub base_image_id: String,
}

impl Hello {
    fn validate(&self) -> Result<(), ProtocolError> {
        if !valid_text(&self.agent_version, 1, 128) || !valid_text(&self.base_image_id, 1, 256) {
            return Err(ProtocolError::InvalidMessage);
        }
        Ok(())
    }
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum InjectionKind {
    Artifact,
    RunManifest,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct InjectionChunk {
    pub kind: InjectionKind,
    pub sequence: u32,
    pub total_chunks: u32,
    pub overall_sha256: String,
    pub chunk_sha256: String,
    #[serde(with = "base64_bytes")]
    pub bytes: Vec<u8>,
}

impl InjectionChunk {
    pub fn validate(&self) -> Result<(), ProtocolError> {
        if self.total_chunks == 0
            || self.total_chunks > MAX_INJECTION_CHUNKS
            || self.sequence >= self.total_chunks
            || !valid_sha256(&self.overall_sha256)
            || !valid_sha256(&self.chunk_sha256)
            || self.bytes.is_empty()
            || self.bytes.len() > MAX_CHUNK_BYTES
        {
            return Err(ProtocolError::InvalidInjectionChunk);
        }
        let actual_hash = sha256_hex(&self.bytes);
        if !actual_hash.eq_ignore_ascii_case(&self.chunk_sha256) {
            return Err(ProtocolError::ChunkHashMismatch);
        }
        Ok(())
    }
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Run {
    pub manifest_sha256: String,
}

impl Run {
    fn validate(&self) -> Result<(), ProtocolError> {
        if !valid_sha256(&self.manifest_sha256) {
            return Err(ProtocolError::InvalidMessage);
        }
        Ok(())
    }
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct EventBatch {
    pub sequence: u64,
    pub events_dropped: u64,
    pub events: Vec<GuestEvent>,
}

impl EventBatch {
    pub fn validate(&self) -> Result<(), ProtocolError> {
        if self.sequence == 0 || self.events.len() > MAX_EVENTS_PER_BATCH {
            return Err(ProtocolError::InvalidEventBatch);
        }
        if self.events.iter().any(|event| event.validate().is_err()) {
            return Err(ProtocolError::InvalidEventBatch);
        }
        let monotonic = self
            .events
            .iter()
            .zip(self.events.iter().skip(1))
            .all(|(previous, current)| previous.monotonic_ns <= current.monotonic_ns);
        if !monotonic {
            return Err(ProtocolError::InvalidEventBatch);
        }
        Ok(())
    }
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum GuestEventKind {
    Syscall,
    FileChange,
    Process,
    NetworkAttempt,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct GuestEvent {
    pub monotonic_ns: u64,
    pub process_id: u32,
    pub parent_process_id: u32,
    pub kind: GuestEventKind,
    pub name: String,
    pub path: Option<String>,
}

impl GuestEvent {
    fn validate(&self) -> Result<(), ProtocolError> {
        if self.monotonic_ns == 0
            || self.process_id == 0
            || !valid_text(&self.name, 1, MAX_EVENT_NAME_BYTES)
            || self
                .path
                .as_deref()
                .is_some_and(|path| !valid_text(path, 1, MAX_EVENT_PATH_BYTES))
        {
            return Err(ProtocolError::InvalidEventBatch);
        }
        Ok(())
    }
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Heartbeat {
    pub sequence: u64,
}

impl Heartbeat {
    fn validate(&self) -> Result<(), ProtocolError> {
        if self.sequence == 0 {
            return Err(ProtocolError::InvalidMessage);
        }
        Ok(())
    }
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Exit {
    pub exit_code: Option<i32>,
    pub signal: Option<i32>,
}

impl Exit {
    fn validate(&self) -> Result<(), ProtocolError> {
        if self.exit_code.is_some() && self.signal.is_some() {
            return Err(ProtocolError::InvalidMessage);
        }
        Ok(())
    }
}

#[derive(Debug, Error)]
pub enum ProtocolError {
    #[error("invalid protocol frame")]
    InvalidFrame,
    #[error("message is invalid for this protocol direction")]
    WrongDirection,
    #[error("invalid protocol message")]
    InvalidMessage,
    #[error("invalid injection chunk")]
    InvalidInjectionChunk,
    #[error("injection chunk hash mismatch")]
    ChunkHashMismatch,
    #[error("injection sequence or size limit exceeded")]
    InjectionLimitExceeded,
    #[error("injection is incomplete or its final hash mismatches")]
    InjectionHashMismatch,
    #[error("invalid event batch")]
    InvalidEventBatch,
    #[error("frame is malformed or exceeds the size limit")]
    InvalidFrameLength,
    #[error("frame serialization failed")]
    Serialization,
    #[error("could not write an injected chunk")]
    WriteFailed(#[source] std::io::Error),
}

pub fn encode_frame(frame: &Frame) -> Result<Vec<u8>, ProtocolError> {
    frame.validate()?;
    let payload = serde_json::to_vec(frame).map_err(|_| ProtocolError::Serialization)?;
    if payload.is_empty() || payload.len() > MAX_FRAME_BYTES {
        return Err(ProtocolError::InvalidFrameLength);
    }
    let length = u32::try_from(payload.len()).map_err(|_| ProtocolError::InvalidFrameLength)?;
    let mut encoded = Vec::with_capacity(payload.len().saturating_add(4));
    encoded.extend_from_slice(&length.to_be_bytes());
    encoded.extend_from_slice(&payload);
    Ok(encoded)
}

pub fn decode_frame(bytes: &[u8]) -> Result<Frame, ProtocolError> {
    let (length_bytes, payload) = bytes
        .split_at_checked(4)
        .ok_or(ProtocolError::InvalidFrameLength)?;
    let length_bytes: [u8; 4] = length_bytes
        .try_into()
        .map_err(|_| ProtocolError::InvalidFrameLength)?;
    let declared_length = usize::try_from(u32::from_be_bytes(length_bytes))
        .map_err(|_| ProtocolError::InvalidFrameLength)?;
    if declared_length == 0 || declared_length > MAX_FRAME_BYTES || payload.len() != declared_length
    {
        return Err(ProtocolError::InvalidFrameLength);
    }
    let frame: Frame = serde_json::from_slice(payload).map_err(|_| ProtocolError::InvalidFrame)?;
    frame.validate()?;
    Ok(frame)
}

pub struct InjectionVerifier {
    kind: InjectionKind,
    total_chunks: u32,
    next_sequence: u32,
    expected_sha256: String,
    expected_size: u64,
    received_bytes: u64,
    max_bytes: u64,
    hasher: Sha256,
}

impl InjectionVerifier {
    pub fn new(
        kind: InjectionKind,
        total_chunks: u32,
        expected_sha256: String,
        expected_size: u64,
        max_bytes: u64,
    ) -> Result<Self, ProtocolError> {
        let expected_total_chunks = expected_chunk_count(expected_size)?;
        if total_chunks == 0
            || total_chunks > MAX_INJECTION_CHUNKS
            || !valid_sha256(&expected_sha256)
            || total_chunks != expected_total_chunks
            || expected_size == 0
            || expected_size > max_bytes
            || max_bytes > MAX_INJECTION_BYTES
        {
            return Err(ProtocolError::InvalidInjectionChunk);
        }
        Ok(Self {
            kind,
            total_chunks,
            next_sequence: 0,
            expected_sha256,
            expected_size,
            received_bytes: 0,
            max_bytes,
            hasher: Sha256::new(),
        })
    }

    /// Writes each verified chunk to a fresh temporary destination. The caller
    /// must not make that destination executable or visible to the run plan
    /// until `finish` verifies the whole-object hash and exact size.
    pub fn accept<W: Write>(
        &mut self,
        chunk: &InjectionChunk,
        writer: &mut W,
    ) -> Result<(), ProtocolError> {
        chunk.validate()?;
        if chunk.kind != self.kind
            || chunk.sequence != self.next_sequence
            || chunk.total_chunks != self.total_chunks
            || !chunk
                .overall_sha256
                .eq_ignore_ascii_case(&self.expected_sha256)
            || (chunk.sequence < self.total_chunks.saturating_sub(1)
                && chunk.bytes.len() != MAX_CHUNK_BYTES)
        {
            return Err(ProtocolError::InjectionLimitExceeded);
        }
        let chunk_length =
            u64::try_from(chunk.bytes.len()).map_err(|_| ProtocolError::InjectionLimitExceeded)?;
        let next_length = self
            .received_bytes
            .checked_add(chunk_length)
            .ok_or(ProtocolError::InjectionLimitExceeded)?;
        if next_length > self.max_bytes {
            return Err(ProtocolError::InjectionLimitExceeded);
        }
        writer
            .write_all(&chunk.bytes)
            .map_err(ProtocolError::WriteFailed)?;
        self.hasher.update(&chunk.bytes);
        self.received_bytes = next_length;
        self.next_sequence = self
            .next_sequence
            .checked_add(1)
            .ok_or(ProtocolError::InjectionLimitExceeded)?;
        Ok(())
    }

    pub fn finish(self) -> Result<(), ProtocolError> {
        if self.next_sequence != self.total_chunks
            || self.received_bytes != self.expected_size
            || !format!("{:x}", self.hasher.finalize()).eq_ignore_ascii_case(&self.expected_sha256)
        {
            return Err(ProtocolError::InjectionHashMismatch);
        }
        Ok(())
    }
}

fn expected_chunk_count(expected_size: u64) -> Result<u32, ProtocolError> {
    let chunk_bytes =
        u64::try_from(MAX_CHUNK_BYTES).map_err(|_| ProtocolError::InvalidInjectionChunk)?;
    let total_chunks = expected_size.div_ceil(chunk_bytes);
    u32::try_from(total_chunks).map_err(|_| ProtocolError::InvalidInjectionChunk)
}

fn valid_text(value: &str, minimum: usize, maximum: usize) -> bool {
    !value.is_empty()
        && value.len() >= minimum
        && value.len() <= maximum
        && !value.chars().any(char::is_control)
}

fn valid_sha256(value: &str) -> bool {
    value.len() == 64 && value.bytes().all(|byte| byte.is_ascii_hexdigit())
}

fn sha256_hex(bytes: &[u8]) -> String {
    format!("{:x}", Sha256::digest(bytes))
}

mod base64_bytes {
    use super::{MAX_CHUNK_BYTES, MAX_ENCODED_CHUNK_BYTES, URL_SAFE_NO_PAD};
    use base64::Engine;
    use serde::{Deserialize, Deserializer, Serializer, de::Error};

    pub fn serialize<S>(bytes: &[u8], serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        if bytes.len() > MAX_CHUNK_BYTES {
            return Err(serde::ser::Error::custom("injection chunk exceeds limit"));
        }
        serializer.serialize_str(&URL_SAFE_NO_PAD.encode(bytes))
    }

    pub fn deserialize<'de, D>(deserializer: D) -> Result<Vec<u8>, D::Error>
    where
        D: Deserializer<'de>,
    {
        let encoded = String::deserialize(deserializer)?;
        if encoded.len() > MAX_ENCODED_CHUNK_BYTES {
            return Err(D::Error::custom("encoded injection chunk exceeds limit"));
        }
        let bytes = URL_SAFE_NO_PAD
            .decode(encoded.as_bytes())
            .map_err(D::Error::custom)?;
        if bytes.len() > MAX_CHUNK_BYTES {
            return Err(D::Error::custom("injection chunk exceeds limit"));
        }
        Ok(bytes)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn frame(message: Message, message_id: u64) -> Frame {
        Frame {
            protocol_version: PROTOCOL_VERSION,
            message_id,
            message,
        }
    }

    fn injection_chunk(
        sequence: u32,
        total_chunks: u32,
        overall_sha256: &str,
        bytes: &[u8],
    ) -> InjectionChunk {
        InjectionChunk {
            kind: InjectionKind::Artifact,
            sequence,
            total_chunks,
            overall_sha256: overall_sha256.to_owned(),
            chunk_sha256: sha256_hex(bytes),
            bytes: bytes.to_vec(),
        }
    }

    #[test]
    fn length_prefixed_frames_round_trip_and_reject_wrong_direction() {
        let value = frame(Message::Heartbeat(Heartbeat { sequence: 1 }), 1);
        let encoded = encode_frame(&value);
        assert!(encoded.is_ok());
        if let Ok(encoded) = encoded {
            assert!(decode_frame(&encoded).is_ok_and(|decoded| decoded == value));
            assert!(matches!(
                value.validate_direction(Direction::HostToGuest),
                Err(ProtocolError::WrongDirection)
            ));
            assert!(value.validate_direction(Direction::GuestToHost).is_ok());
        }
    }

    #[test]
    fn malformed_lengths_versions_and_unknown_fields_are_rejected() {
        assert!(matches!(
            decode_frame(&[0, 0, 0]),
            Err(ProtocolError::InvalidFrameLength)
        ));
        assert!(matches!(
            decode_frame(&[0, 0, 0, 2, b'{']),
            Err(ProtocolError::InvalidFrameLength)
        ));
        let json = br#"{"protocol_version":1,"message_id":1,"message":{"heartbeat":{"sequence":1}},"extra":true}"#;
        let frame_bytes = u32::try_from(json.len())
            .map(u32::to_be_bytes)
            .map(|length| length.to_vec());
        assert!(frame_bytes.is_ok());
        if let Ok(mut frame_bytes) = frame_bytes {
            frame_bytes.extend_from_slice(json);
            assert!(matches!(
                decode_frame(&frame_bytes),
                Err(ProtocolError::InvalidFrame)
            ));
        }
        assert!(encode_frame(&frame(Message::Heartbeat(Heartbeat { sequence: 0 }), 1,)).is_err());
    }

    #[test]
    fn injection_verifier_checks_chunk_order_and_complete_hash() {
        let first_bytes = vec![b'a'; MAX_CHUNK_BYTES];
        let second_bytes = b"end";
        let artifact = [first_bytes.as_slice(), second_bytes.as_slice()].concat();
        let digest = sha256_hex(&artifact);
        let first = injection_chunk(0, 2, &digest, &first_bytes);
        let second = injection_chunk(1, 2, &digest, second_bytes);
        let expected_size = u64::try_from(artifact.len());
        assert!(expected_size.is_ok());
        let expected_size = match expected_size {
            Ok(value) => value,
            Err(_) => return,
        };
        let verifier = InjectionVerifier::new(
            InjectionKind::Artifact,
            2,
            digest,
            expected_size,
            MAX_INJECTION_BYTES,
        );
        assert!(verifier.is_ok());
        let mut written = Vec::new();
        if let Ok(mut verifier) = verifier {
            assert!(verifier.accept(&first, &mut written).is_ok());
            assert!(verifier.accept(&second, &mut written).is_ok());
            assert!(verifier.finish().is_ok());
        }
        assert_eq!(written, artifact);
    }

    #[test]
    fn injection_verifier_rejects_reordered_and_tampered_chunks() {
        let artifact = vec![b'a'; MAX_CHUNK_BYTES.saturating_add(1)];
        let digest = sha256_hex(&artifact);
        let chunk = injection_chunk(1, 2, &digest, b"end");
        let expected_size = u64::try_from(artifact.len());
        assert!(expected_size.is_ok());
        let expected_size = match expected_size {
            Ok(value) => value,
            Err(_) => return,
        };
        let verifier = InjectionVerifier::new(
            InjectionKind::Artifact,
            2,
            digest,
            expected_size,
            MAX_INJECTION_BYTES,
        );
        assert!(verifier.is_ok());
        if let Ok(mut verifier) = verifier {
            assert!(matches!(
                verifier.accept(&chunk, &mut Vec::new()),
                Err(ProtocolError::InjectionLimitExceeded)
            ));
        }

        let tampered_bytes = b"benign simulator data";
        let mut invalid_chunk = injection_chunk(0, 1, &sha256_hex(tampered_bytes), tampered_bytes);
        invalid_chunk.chunk_sha256 = "0".repeat(64);
        assert!(matches!(
            invalid_chunk.validate(),
            Err(ProtocolError::ChunkHashMismatch)
        ));
    }

    #[test]
    fn event_batches_are_bounded_and_monotonic() {
        let event = |monotonic_ns| GuestEvent {
            monotonic_ns,
            process_id: 1,
            parent_process_id: 0,
            kind: GuestEventKind::Process,
            name: "exec".to_owned(),
            path: None,
        };
        assert!(
            EventBatch {
                sequence: 1,
                events_dropped: 0,
                events: vec![event(2), event(1)],
            }
            .validate()
            .is_err()
        );
    }
}
