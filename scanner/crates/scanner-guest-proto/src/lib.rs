#![forbid(unsafe_code)]
#![deny(missing_docs)]
#![deny(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

//! Strict host-side codec for the versioned Firecracker vsock protocol.
//!
//! This crate decodes bounded frames only. It does not open sockets, execute
//! payloads, or interpret the opaque guest event bytes.

use scanner_runner_core::RunManifest;
use serde::{Deserialize, Serialize, de::DeserializeOwned};
use std::io;
use std::time::Duration;
use thiserror::Error;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

/// Version of the host-to-guest wire protocol.
pub const PROTOCOL_VERSION: u8 = 1;
/// Maximum frame length after the four-byte prefix.
pub const MAX_FRAME_BYTES: usize = 1_048_576;
/// Maximum payload bytes in an injection chunk.
pub const MAX_INJECTION_CHUNK_BYTES: usize = 65_536;
/// Maximum opaque event bytes in one event frame.
pub const MAX_EVENT_FRAME_BYTES: usize = 262_144;
/// Maximum individual artifact size.
pub const MAX_ARTIFACT_BYTES: u64 = 5_368_709_120;
/// Maximum guest text field length in bytes.
pub const MAX_TEXT_BYTES: usize = 256;
/// Maximum protocol nonce length in bytes.
pub const MAX_NONCE_BYTES: usize = 64;

const HEADER_BYTES: usize = 6;

/// Wire message kind identifiers.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[repr(u8)]
pub enum MessageType {
    /// Guest handshake.
    Hello = 1,
    /// Host handshake acknowledgement.
    HelloAck = 2,
    /// Host starts artifact injection.
    InjectBegin = 3,
    /// Host sends one artifact chunk.
    InjectChunk = 4,
    /// Host ends artifact injection.
    InjectEnd = 5,
    /// Guest acknowledges the complete artifact digest.
    InjectOk = 6,
    /// Host sends the validated execution plan.
    Run = 7,
    /// Guest sends bounded opaque event bytes.
    EventBatch = 8,
    /// Guest liveness message.
    Heartbeat = 9,
    /// Guest process exit claim.
    Exit = 10,
    /// Guest fatal protocol/runtime error.
    GuestError = 11,
    /// Host best-effort shutdown request.
    Shutdown = 12,
}

impl TryFrom<u8> for MessageType {
    type Error = ProtocolError;

    fn try_from(value: u8) -> Result<Self, Self::Error> {
        match value {
            1 => Ok(Self::Hello),
            2 => Ok(Self::HelloAck),
            3 => Ok(Self::InjectBegin),
            4 => Ok(Self::InjectChunk),
            5 => Ok(Self::InjectEnd),
            6 => Ok(Self::InjectOk),
            7 => Ok(Self::Run),
            8 => Ok(Self::EventBatch),
            9 => Ok(Self::Heartbeat),
            10 => Ok(Self::Exit),
            11 => Ok(Self::GuestError),
            12 => Ok(Self::Shutdown),
            _ => Err(ProtocolError::UnknownMessageType),
        }
    }
}

/// Injection mode advertised by the host.
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[repr(u8)]
pub enum InjectionMode {
    /// Put the verified artifact in the guest's restricted staging area.
    Artifact = 1,
}

/// Guest exit status discriminator.
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[repr(u8)]
pub enum ExitKind {
    /// `value` is the payload exit code.
    Code = 1,
    /// `value` is the guest-reported terminating signal number.
    Signal = 2,
}

/// Closed set of guest-reported fatal errors.
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[repr(u8)]
pub enum GuestErrorCode {
    /// Guest rejected the validated manifest.
    ManifestRejected = 1,
    /// Guest could not inject the artifact.
    InjectionFailed = 2,
    /// Guest agent encountered an internal fatal error.
    AgentFailure = 3,
}

/// Message sent from runner host to guest.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub enum HostMessage {
    /// Acknowledge a valid guest hello.
    HelloAck(HelloAck),
    /// Begin injection of one artifact.
    InjectBegin(InjectBegin),
    /// Deliver one ordered injection chunk.
    InjectChunk(InjectChunk),
    /// Finish injection.
    InjectEnd,
    /// Start the payload with a validated manifest.
    Run(Run),
    /// Best-effort guest shutdown.
    Shutdown,
}

/// Message sent from guest to runner host.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub enum GuestMessage {
    /// Identify the guest agent and image.
    Hello(Hello),
    /// Acknowledge the injected artifact digest.
    InjectOk(InjectOk),
    /// Report opaque, bounded event bytes.
    EventBatch(EventBatch),
    /// Guest liveness message.
    Heartbeat(Heartbeat),
    /// Guest-reported payload exit.
    Exit(Exit),
    /// Fatal guest error.
    Error(GuestError),
}

/// Guest Hello body.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Hello {
    /// Guest agent version.
    pub agent_version: String,
    /// Image identifier from the host-selected image manifest.
    pub image_id: String,
    /// Bounded per-boot nonce; not an authentication credential.
    pub boot_nonce: Vec<u8>,
}

/// Host HelloAck body.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct HelloAck {
    /// Job UUID encoded as 16 raw bytes.
    pub job_id: [u8; 16],
    /// Agreed protocol version.
    pub protocol_version: u8,
    /// Host heartbeat interval in milliseconds.
    pub heartbeat_interval_ms: u32,
}

/// Host InjectBegin body.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct InjectBegin {
    /// Exact artifact size.
    pub size: u64,
    /// Expected SHA-256 as raw bytes.
    pub sha256: [u8; 32],
    /// Injection mode.
    pub mode: InjectionMode,
}

/// Host InjectChunk body.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct InjectChunk {
    /// Zero-based sequential chunk number.
    pub sequence: u32,
    /// Chunk bytes.
    pub bytes: Vec<u8>,
}

/// Host Run body.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Run {
    /// Strict, already validated execution plan.
    pub manifest: RunManifest,
}

/// Guest InjectOk body.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct InjectOk {
    /// Guest-reported artifact SHA-256, checked against the host digest.
    pub sha256: [u8; 32],
}

/// Guest EventBatch body.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct EventBatch {
    /// One-based sequence number.
    pub sequence: u64,
    /// Untrusted guest-reported count; never used to allocate.
    pub count: u32,
    /// Opaque guest event bytes, preserved without semantic parsing.
    pub bytes: Vec<u8>,
}

/// Guest Heartbeat body.
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Heartbeat {
    /// One-based monotonically increasing sequence number.
    pub sequence: u64,
}

/// Guest Exit body.
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Exit {
    /// Whether `value` is an exit code or signal.
    pub kind: ExitKind,
    /// Guest-reported exit code or signal number.
    pub value: i32,
    /// Guest-reported elapsed milliseconds; not authoritative.
    pub wall_ms: u32,
}

/// Guest Error body.
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct GuestError {
    /// Closed guest error code.
    pub code: GuestErrorCode,
}

/// Protocol codec errors.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Error)]
pub enum ProtocolError {
    /// Frame prefix or declared length is invalid.
    #[error("invalid frame length")]
    InvalidFrameLength,
    /// Protocol version is unknown.
    #[error("unsupported protocol version")]
    UnsupportedVersion,
    /// Message type is unknown.
    #[error("unknown message type")]
    UnknownMessageType,
    /// Message arrived in the wrong direction.
    #[error("message has the wrong direction")]
    WrongDirection,
    /// Postcard body is malformed or has trailing bytes.
    #[error("malformed or noncanonical message body")]
    InvalidBody,
    /// A field violates the protocol's bounds.
    #[error("message field is outside protocol bounds")]
    InvalidMessage,
    /// Postcard serialization failed.
    #[error("message serialization failed")]
    SerializationFailed,
}

/// Errors while reading or writing one bounded guest frame on an async stream.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Error)]
pub enum ProtocolStreamError {
    /// The caller supplied a zero-length deadline.
    #[error("frame read deadline must be nonzero")]
    InvalidDeadline,
    /// The complete frame was not received before the caller's deadline.
    #[error("guest frame read timed out")]
    TimedOut,
    /// The stream ended after only part of the frame was received.
    #[error("guest frame was truncated")]
    TruncatedFrame,
    /// A stream I/O operation failed.
    #[error("guest frame stream I/O failed: {0}")]
    Io(io::ErrorKind),
    /// The advertised frame length is invalid or exceeds the protocol maximum.
    #[error("guest frame length is invalid")]
    InvalidFrameLength,
    /// The bounded frame buffer could not be allocated.
    #[error("guest frame buffer allocation failed")]
    AllocationFailed,
    /// The channel was already discarded after an earlier failure or close.
    #[error("guest stream is closed")]
    StreamClosed,
    /// The complete frame failed protocol decoding.
    #[error("guest frame protocol decoding failed: {0}")]
    Protocol(ProtocolError),
}

/// Reads and decodes one guest message with a deadline for the entire frame.
///
/// The length prefix is checked against the protocol maximum before allocating
/// the frame buffer. A timeout or I/O error invalidates the stream for the
/// caller; this function does not attempt to resynchronize it.
pub async fn read_guest_message<R>(
    reader: &mut R,
    deadline: Duration,
) -> Result<GuestMessage, ProtocolStreamError>
where
    R: AsyncRead + Unpin,
{
    if deadline.is_zero() {
        return Err(ProtocolStreamError::InvalidDeadline);
    }
    let frame = tokio::time::timeout(deadline, read_guest_frame(reader))
        .await
        .map_err(|_| ProtocolStreamError::TimedOut)??;
    decode_guest_message(&frame).map_err(ProtocolStreamError::Protocol)
}

/// Deadline-bound protocol channel over an already-connected async byte stream.
///
/// The channel owns the stream and permanently discards it after any read/write
/// failure or timeout, because a partially consumed or transmitted frame cannot
/// be safely resynchronized. It does not create or configure a socket.
pub struct GuestStream<S> {
    stream: Option<S>,
    deadline: Duration,
}

impl<S> GuestStream<S>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    /// Wraps a connected stream with the per-frame deadline.
    pub fn new(stream: S, deadline: Duration) -> Result<Self, ProtocolStreamError> {
        if deadline.is_zero() {
            return Err(ProtocolStreamError::InvalidDeadline);
        }
        Ok(Self {
            stream: Some(stream),
            deadline,
        })
    }

    /// Returns whether the underlying stream has been discarded.
    pub const fn is_closed(&self) -> bool {
        self.stream.is_none()
    }

    /// Closes the protocol channel by dropping its stream.
    pub fn close(&mut self) {
        self.stream.take();
    }

    /// Encodes and sends one host-to-guest message within the frame deadline.
    pub async fn send(&mut self, message: &HostMessage) -> Result<(), ProtocolStreamError> {
        let frame = match encode_host_message(message) {
            Ok(frame) => frame,
            Err(error) => {
                self.stream.take();
                return Err(ProtocolStreamError::Protocol(error));
            }
        };
        let result = match self.stream.as_mut() {
            Some(stream) => tokio::time::timeout(self.deadline, stream.write_all(&frame)).await,
            None => return Err(ProtocolStreamError::StreamClosed),
        };
        match result {
            Ok(Ok(())) => Ok(()),
            Ok(Err(error)) => {
                self.stream.take();
                Err(ProtocolStreamError::Io(error.kind()))
            }
            Err(_) => {
                self.stream.take();
                Err(ProtocolStreamError::TimedOut)
            }
        }
    }

    /// Reads one guest-to-host message within the frame deadline.
    pub async fn receive(&mut self) -> Result<GuestMessage, ProtocolStreamError> {
        let result = match self.stream.as_mut() {
            Some(stream) => read_guest_message(stream, self.deadline).await,
            None => return Err(ProtocolStreamError::StreamClosed),
        };
        if result.is_err() {
            self.stream.take();
        }
        result
    }
}

async fn read_guest_frame<R>(reader: &mut R) -> Result<Vec<u8>, ProtocolStreamError>
where
    R: AsyncRead + Unpin,
{
    let mut prefix = [0_u8; 4];
    reader
        .read_exact(&mut prefix)
        .await
        .map_err(map_stream_io_error)?;
    let frame_length = usize::try_from(u32::from_le_bytes(prefix))
        .map_err(|_| ProtocolStreamError::InvalidFrameLength)?;
    if !(2..=MAX_FRAME_BYTES).contains(&frame_length) {
        return Err(ProtocolStreamError::InvalidFrameLength);
    }
    let total_length = frame_length
        .checked_add(prefix.len())
        .ok_or(ProtocolStreamError::InvalidFrameLength)?;
    let mut frame = Vec::new();
    frame
        .try_reserve_exact(total_length)
        .map_err(|_| ProtocolStreamError::AllocationFailed)?;
    frame.extend_from_slice(&prefix);
    frame.resize(total_length, 0);
    let body = frame
        .get_mut(prefix.len()..)
        .ok_or(ProtocolStreamError::InvalidFrameLength)?;
    reader.read_exact(body).await.map_err(map_stream_io_error)?;
    Ok(frame)
}

fn map_stream_io_error(error: io::Error) -> ProtocolStreamError {
    if error.kind() == io::ErrorKind::UnexpectedEof {
        ProtocolStreamError::TruncatedFrame
    } else {
        ProtocolStreamError::Io(error.kind())
    }
}

/// Host-side protocol lifecycle stage.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ProtocolPhase {
    /// Waiting for the first guest Hello.
    AwaitHello,
    /// Hello was accepted; host may begin artifact injection.
    ReadyForInjection,
    /// Host is sending injection chunks.
    Injecting,
    /// Host sent InjectEnd and awaits InjectOk.
    AwaitInjectOk,
    /// InjectOk matched; host may send Run.
    ReadyForRun,
    /// Run was sent; host accepts evidence, heartbeats, and one Exit.
    Running,
    /// Guest sent one valid Exit.
    Complete,
    /// Guest reported a fatal error.
    Failed,
}

/// A bounded notice returned while validating a guest message sequence.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ProtocolNotice {
    /// Guest Hello matched the selected image.
    HelloAccepted,
    /// InjectOk matched the host-computed digest.
    InjectionVerified,
    /// An event batch was accepted as opaque evidence.
    EventBatchAccepted {
        /// Missing event-batch sequence numbers before this batch.
        sequence_gaps: u64,
        /// Bytes accepted from this batch.
        bytes: u64,
    },
    /// An event batch was dropped after reaching the host evidence budget.
    EventBatchDropped {
        /// Missing event-batch sequence numbers before this batch.
        sequence_gaps: u64,
        /// Guest-reported events dropped from this batch.
        events_dropped: u64,
        /// Bytes rejected from this batch.
        bytes: u64,
    },
    /// A heartbeat sequence advanced correctly.
    HeartbeatAccepted,
    /// Guest Exit was accepted as a lifecycle claim.
    ExitAccepted(Exit),
    /// Guest sent a fatal error.
    GuestFailed(GuestErrorCode),
}

/// Stateful, strict guest protocol ordering and evidence-budget validator.
pub struct ProtocolSession {
    phase: ProtocolPhase,
    expected_image_id: String,
    expected_payload_sha256: [u8; 32],
    maximum_event_bytes: u64,
    event_bytes: u64,
    events_dropped: u64,
    event_sequence: u64,
    heartbeat_sequence: u64,
    sequence_gaps: u64,
}

impl ProtocolSession {
    /// Creates a per-job protocol session from host-verified values.
    pub fn new(
        expected_image_id: String,
        expected_payload_sha256: [u8; 32],
        maximum_event_bytes: u64,
    ) -> Result<Self, ProtocolError> {
        if !valid_text(&expected_image_id, 1, MAX_TEXT_BYTES) || maximum_event_bytes == 0 {
            return Err(ProtocolError::InvalidMessage);
        }
        Ok(Self {
            phase: ProtocolPhase::AwaitHello,
            expected_image_id,
            expected_payload_sha256,
            maximum_event_bytes,
            event_bytes: 0,
            events_dropped: 0,
            event_sequence: 0,
            heartbeat_sequence: 0,
            sequence_gaps: 0,
        })
    }

    /// Returns the current protocol phase.
    pub const fn phase(&self) -> ProtocolPhase {
        self.phase
    }

    /// Returns the total number of missing event sequence numbers observed.
    pub const fn sequence_gaps(&self) -> u64 {
        self.sequence_gaps
    }

    /// Returns the number of accepted opaque event bytes.
    pub const fn event_bytes(&self) -> u64 {
        self.event_bytes
    }

    /// Returns the bounded guest-reported dropped-event counter.
    pub const fn events_dropped(&self) -> u64 {
        self.events_dropped
    }

    /// Marks that the host has sent InjectBegin and is streaming chunks.
    pub fn begin_injection(&mut self) -> Result<(), ProtocolSessionError> {
        if self.phase != ProtocolPhase::ReadyForInjection {
            return Err(ProtocolSessionError::OutOfOrder);
        }
        self.phase = ProtocolPhase::Injecting;
        Ok(())
    }

    /// Marks that the host sent InjectEnd and is waiting for InjectOk.
    pub fn finish_injection(&mut self) -> Result<(), ProtocolSessionError> {
        if self.phase != ProtocolPhase::Injecting {
            return Err(ProtocolSessionError::OutOfOrder);
        }
        self.phase = ProtocolPhase::AwaitInjectOk;
        Ok(())
    }

    /// Marks that the host sent Run after the matching InjectOk.
    pub fn start_run(&mut self) -> Result<(), ProtocolSessionError> {
        if self.phase != ProtocolPhase::ReadyForRun {
            return Err(ProtocolSessionError::OutOfOrder);
        }
        self.phase = ProtocolPhase::Running;
        Ok(())
    }

    /// Validates one guest message against the protocol order and evidence budget.
    pub fn receive(
        &mut self,
        message: &GuestMessage,
    ) -> Result<ProtocolNotice, ProtocolSessionError> {
        match message {
            GuestMessage::Hello(hello) => {
                if self.phase != ProtocolPhase::AwaitHello {
                    return Err(ProtocolSessionError::OutOfOrder);
                }
                validate_hello(hello).map_err(|_| ProtocolSessionError::InvalidMessage)?;
                if hello.image_id != self.expected_image_id {
                    return Err(ProtocolSessionError::ImageMismatch);
                }
                self.phase = ProtocolPhase::ReadyForInjection;
                Ok(ProtocolNotice::HelloAccepted)
            }
            GuestMessage::InjectOk(acknowledgement) => {
                if self.phase != ProtocolPhase::AwaitInjectOk {
                    return Err(ProtocolSessionError::OutOfOrder);
                }
                if acknowledgement.sha256 != self.expected_payload_sha256 {
                    return Err(ProtocolSessionError::HashMismatch);
                }
                self.phase = ProtocolPhase::ReadyForRun;
                Ok(ProtocolNotice::InjectionVerified)
            }
            GuestMessage::EventBatch(batch) => {
                if self.phase != ProtocolPhase::Running {
                    return Err(ProtocolSessionError::OutOfOrder);
                }
                validate_event_batch(batch).map_err(|_| ProtocolSessionError::InvalidMessage)?;
                if batch.sequence <= self.event_sequence {
                    return Err(ProtocolSessionError::SequenceViolation);
                }
                let gap_count = batch
                    .sequence
                    .checked_sub(self.event_sequence)
                    .and_then(|distance| distance.checked_sub(1))
                    .ok_or(ProtocolSessionError::SequenceViolation)?;
                let next_gaps = self
                    .sequence_gaps
                    .checked_add(gap_count)
                    .ok_or(ProtocolSessionError::EvidenceBudgetExceeded)?;
                let byte_count = u64::try_from(batch.bytes.len())
                    .map_err(|_| ProtocolSessionError::EvidenceBudgetExceeded)?;
                let next_bytes = self
                    .event_bytes
                    .checked_add(byte_count)
                    .ok_or(ProtocolSessionError::EvidenceBudgetExceeded)?;
                self.event_sequence = batch.sequence;
                self.sequence_gaps = next_gaps;
                if next_bytes > self.maximum_event_bytes {
                    let dropped = u64::from(batch.count);
                    self.events_dropped = self
                        .events_dropped
                        .checked_add(dropped)
                        .ok_or(ProtocolSessionError::EvidenceBudgetExceeded)?;
                    return Ok(ProtocolNotice::EventBatchDropped {
                        sequence_gaps: gap_count,
                        events_dropped: dropped,
                        bytes: byte_count,
                    });
                }
                self.event_bytes = next_bytes;
                Ok(ProtocolNotice::EventBatchAccepted {
                    sequence_gaps: gap_count,
                    bytes: byte_count,
                })
            }
            GuestMessage::Heartbeat(heartbeat) => {
                if self.phase != ProtocolPhase::Running {
                    return Err(ProtocolSessionError::OutOfOrder);
                }
                let expected = self
                    .heartbeat_sequence
                    .checked_add(1)
                    .ok_or(ProtocolSessionError::SequenceViolation)?;
                if heartbeat.sequence != expected {
                    return Err(ProtocolSessionError::SequenceViolation);
                }
                self.heartbeat_sequence = heartbeat.sequence;
                Ok(ProtocolNotice::HeartbeatAccepted)
            }
            GuestMessage::Exit(exit) => {
                if self.phase != ProtocolPhase::Running
                    || exit.wall_ms == 0
                    || exit.wall_ms > 300_000
                    || (exit.kind == ExitKind::Signal && exit.value <= 0)
                {
                    return Err(ProtocolSessionError::OutOfOrder);
                }
                self.phase = ProtocolPhase::Complete;
                Ok(ProtocolNotice::ExitAccepted(*exit))
            }
            GuestMessage::Error(error) => {
                if matches!(
                    self.phase,
                    ProtocolPhase::AwaitHello | ProtocolPhase::Complete | ProtocolPhase::Failed
                ) {
                    return Err(ProtocolSessionError::OutOfOrder);
                }
                self.phase = ProtocolPhase::Failed;
                Ok(ProtocolNotice::GuestFailed(error.code))
            }
        }
    }
}

/// Guest protocol session errors.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Error)]
pub enum ProtocolSessionError {
    /// Message or host action was out of protocol order.
    #[error("guest protocol message is out of order")]
    OutOfOrder,
    /// Guest message failed structural validation.
    #[error("guest protocol message is invalid")]
    InvalidMessage,
    /// Guest-reported image ID differs from host image policy.
    #[error("guest image ID does not match the job")]
    ImageMismatch,
    /// Guest InjectOk digest differs from the host digest.
    #[error("guest injection hash does not match")]
    HashMismatch,
    /// Guest sequence is repeated, skipped where strict, or regressed.
    #[error("guest sequence is invalid")]
    SequenceViolation,
    /// Event bytes or counters exceed the host evidence budget.
    #[error("guest event evidence exceeds its budget")]
    EvidenceBudgetExceeded,
}

/// Lifecycle phase of the host-to-guest artifact injection stream.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum HostInjectionPhase {
    /// Waiting for the single InjectBegin message.
    AwaitBegin,
    /// Receiving sequential artifact chunks.
    Streaming,
    /// The exact artifact was sent and InjectEnd was accepted.
    Complete,
    /// A protocol error made the injection session unusable.
    Failed,
}

/// Stateful validation of the host-to-guest artifact injection stream.
pub struct HostInjectionSession {
    phase: HostInjectionPhase,
    expected_size: u64,
    expected_sha256: [u8; 32],
    received_size: u64,
    next_sequence: u32,
}

impl HostInjectionSession {
    /// Creates a validator from payload size and digest verified by the host-side stream.
    pub fn new(expected_size: u64, expected_sha256: [u8; 32]) -> Result<Self, HostInjectionError> {
        if expected_size == 0 || expected_size > MAX_ARTIFACT_BYTES {
            return Err(HostInjectionError::InvalidPayloadSize);
        }
        Ok(Self {
            phase: HostInjectionPhase::AwaitBegin,
            expected_size,
            expected_sha256,
            received_size: 0,
            next_sequence: 0,
        })
    }

    /// Returns the current injection phase.
    pub const fn phase(&self) -> HostInjectionPhase {
        self.phase
    }

    /// Returns the number of artifact bytes accepted so far.
    pub const fn received_size(&self) -> u64 {
        self.received_size
    }

    /// Validates and records one host message. Any invalid message fails the session closed.
    pub fn accept(&mut self, message: &HostMessage) -> Result<(), HostInjectionError> {
        let result = self.accept_inner(message);
        if result.is_err() {
            self.phase = HostInjectionPhase::Failed;
        }
        result
    }

    fn accept_inner(&mut self, message: &HostMessage) -> Result<(), HostInjectionError> {
        match message {
            HostMessage::InjectBegin(begin) if self.phase == HostInjectionPhase::AwaitBegin => {
                validate_inject_begin(begin).map_err(|_| HostInjectionError::InvalidMessage)?;
                if begin.size != self.expected_size {
                    return Err(HostInjectionError::PayloadSizeMismatch);
                }
                if begin.sha256 != self.expected_sha256 {
                    return Err(HostInjectionError::PayloadHashMismatch);
                }
                self.phase = HostInjectionPhase::Streaming;
                Ok(())
            }
            HostMessage::InjectChunk(chunk) if self.phase == HostInjectionPhase::Streaming => {
                validate_inject_chunk(chunk).map_err(|_| HostInjectionError::InvalidMessage)?;
                if chunk.sequence != self.next_sequence {
                    return Err(HostInjectionError::SequenceViolation);
                }
                let chunk_size = u64::try_from(chunk.bytes.len())
                    .map_err(|_| HostInjectionError::CounterOverflow)?;
                let remaining = self
                    .expected_size
                    .checked_sub(self.received_size)
                    .ok_or(HostInjectionError::CounterOverflow)?;
                let maximum_chunk_size = u64::try_from(MAX_INJECTION_CHUNK_BYTES)
                    .map_err(|_| HostInjectionError::CounterOverflow)?;
                if chunk_size > remaining
                    || (chunk_size < remaining && chunk_size != maximum_chunk_size)
                {
                    return Err(HostInjectionError::ChunkBoundaryViolation);
                }
                let received_size = self
                    .received_size
                    .checked_add(chunk_size)
                    .ok_or(HostInjectionError::CounterOverflow)?;
                let next_sequence = self
                    .next_sequence
                    .checked_add(1)
                    .ok_or(HostInjectionError::CounterOverflow)?;
                self.received_size = received_size;
                self.next_sequence = next_sequence;
                Ok(())
            }
            HostMessage::InjectEnd if self.phase == HostInjectionPhase::Streaming => {
                if self.received_size != self.expected_size {
                    return Err(HostInjectionError::IncompleteArtifact);
                }
                self.phase = HostInjectionPhase::Complete;
                Ok(())
            }
            _ => Err(HostInjectionError::OutOfOrder),
        }
    }
}

/// Errors while validating host-to-guest artifact injection.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Error)]
pub enum HostInjectionError {
    /// The configured artifact size is outside protocol limits.
    #[error("payload size is invalid")]
    InvalidPayloadSize,
    /// The host message is structurally invalid.
    #[error("host injection message is invalid")]
    InvalidMessage,
    /// InjectBegin declared a different payload size than host policy.
    #[error("injection payload size differs from host policy")]
    PayloadSizeMismatch,
    /// InjectBegin declared a different digest than the host-verified payload.
    #[error("injection payload hash differs from host verification")]
    PayloadHashMismatch,
    /// Chunk sequence was duplicated, skipped, or reordered.
    #[error("injection chunk sequence is invalid")]
    SequenceViolation,
    /// Chunk length does not match the declared artifact boundary.
    #[error("injection chunk boundary is invalid")]
    ChunkBoundaryViolation,
    /// InjectEnd arrived before the declared payload was completely sent.
    #[error("injection ended before the complete artifact was sent")]
    IncompleteArtifact,
    /// A checked byte or sequence counter overflowed.
    #[error("injection counter overflowed")]
    CounterOverflow,
    /// A host message arrived in the wrong injection phase.
    #[error("host injection message is out of order")]
    OutOfOrder,
}

/// Encodes one host-to-guest message with the v1 frame header.
pub fn encode_host_message(message: &HostMessage) -> Result<Vec<u8>, ProtocolError> {
    match message {
        HostMessage::HelloAck(value) => {
            validate_hello_ack(value)?;
            encode_message(MessageType::HelloAck, value)
        }
        HostMessage::InjectBegin(value) => {
            validate_inject_begin(value)?;
            encode_message(MessageType::InjectBegin, value)
        }
        HostMessage::InjectChunk(value) => {
            validate_inject_chunk(value)?;
            encode_message(MessageType::InjectChunk, value)
        }
        HostMessage::InjectEnd => encode_message(MessageType::InjectEnd, &()),
        HostMessage::Run(value) => {
            validate_manifest_shape(&value.manifest)?;
            encode_message(MessageType::Run, value)
        }
        HostMessage::Shutdown => encode_message(MessageType::Shutdown, &()),
    }
}

/// Decodes and validates one guest-to-host frame.
pub fn decode_guest_message(frame: &[u8]) -> Result<GuestMessage, ProtocolError> {
    let (kind, body) = parse_frame(frame)?;
    match kind {
        MessageType::Hello => decode_body::<Hello>(body).and_then(|value| {
            validate_hello(&value)?;
            Ok(GuestMessage::Hello(value))
        }),
        MessageType::InjectOk => decode_body::<InjectOk>(body).map(GuestMessage::InjectOk),
        MessageType::EventBatch => decode_body::<EventBatch>(body).and_then(|value| {
            validate_event_batch(&value)?;
            Ok(GuestMessage::EventBatch(value))
        }),
        MessageType::Heartbeat => decode_body::<Heartbeat>(body).and_then(|value| {
            if value.sequence == 0 {
                return Err(ProtocolError::InvalidMessage);
            }
            Ok(GuestMessage::Heartbeat(value))
        }),
        MessageType::Exit => decode_body::<Exit>(body).and_then(|value| {
            if value.wall_ms == 0 || (value.kind == ExitKind::Signal && value.value <= 0) {
                return Err(ProtocolError::InvalidMessage);
            }
            Ok(GuestMessage::Exit(value))
        }),
        MessageType::GuestError => decode_body::<GuestError>(body).map(GuestMessage::Error),
        _ => Err(ProtocolError::WrongDirection),
    }
}

/// Decodes and validates one host-to-guest frame.
pub fn decode_host_message(frame: &[u8]) -> Result<HostMessage, ProtocolError> {
    let (kind, body) = parse_frame(frame)?;
    match kind {
        MessageType::HelloAck => decode_body::<HelloAck>(body).and_then(|value| {
            validate_hello_ack(&value)?;
            Ok(HostMessage::HelloAck(value))
        }),
        MessageType::InjectBegin => decode_body::<InjectBegin>(body).and_then(|value| {
            validate_inject_begin(&value)?;
            Ok(HostMessage::InjectBegin(value))
        }),
        MessageType::InjectChunk => decode_body::<InjectChunk>(body).and_then(|value| {
            validate_inject_chunk(&value)?;
            Ok(HostMessage::InjectChunk(value))
        }),
        MessageType::InjectEnd => {
            decode_unit(body)?;
            Ok(HostMessage::InjectEnd)
        }
        MessageType::Run => decode_body::<Run>(body).and_then(|value| {
            validate_manifest_shape(&value.manifest)?;
            Ok(HostMessage::Run(value))
        }),
        MessageType::Shutdown => {
            decode_unit(body)?;
            Ok(HostMessage::Shutdown)
        }
        _ => Err(ProtocolError::WrongDirection),
    }
}

fn encode_message<T: Serialize>(kind: MessageType, message: &T) -> Result<Vec<u8>, ProtocolError> {
    let body = postcard::to_allocvec(message).map_err(|_| ProtocolError::SerializationFailed)?;
    let length = HEADER_BYTES
        .checked_sub(4)
        .and_then(|header| header.checked_add(body.len()))
        .filter(|length| *length <= MAX_FRAME_BYTES)
        .ok_or(ProtocolError::InvalidFrameLength)?;
    if kind == MessageType::EventBatch && length > MAX_EVENT_FRAME_BYTES {
        return Err(ProtocolError::InvalidFrameLength);
    }
    let encoded_length = u32::try_from(length).map_err(|_| ProtocolError::InvalidFrameLength)?;
    let total_capacity = length
        .checked_add(4)
        .ok_or(ProtocolError::InvalidFrameLength)?;
    let mut frame = Vec::with_capacity(total_capacity);
    frame.extend_from_slice(&encoded_length.to_le_bytes());
    frame.push(PROTOCOL_VERSION);
    frame.push(kind as u8);
    frame.extend_from_slice(&body);
    Ok(frame)
}

fn parse_frame(frame: &[u8]) -> Result<(MessageType, &[u8]), ProtocolError> {
    let prefix = frame.get(..4).ok_or(ProtocolError::InvalidFrameLength)?;
    let prefix: [u8; 4] = prefix
        .try_into()
        .map_err(|_| ProtocolError::InvalidFrameLength)?;
    let declared = usize::try_from(u32::from_le_bytes(prefix))
        .map_err(|_| ProtocolError::InvalidFrameLength)?;
    let body_frame = frame.get(4..).ok_or(ProtocolError::InvalidFrameLength)?;
    if !(2..=MAX_FRAME_BYTES).contains(&declared) || body_frame.len() != declared {
        return Err(ProtocolError::InvalidFrameLength);
    }
    let version = body_frame
        .first()
        .copied()
        .ok_or(ProtocolError::InvalidFrameLength)?;
    if version != PROTOCOL_VERSION {
        return Err(ProtocolError::UnsupportedVersion);
    }
    let kind = body_frame
        .get(1)
        .copied()
        .ok_or(ProtocolError::InvalidFrameLength)?;
    let kind = MessageType::try_from(kind)?;
    let body = body_frame
        .get(2..)
        .ok_or(ProtocolError::InvalidFrameLength)?;
    if kind == MessageType::EventBatch && declared > MAX_EVENT_FRAME_BYTES {
        return Err(ProtocolError::InvalidFrameLength);
    }
    Ok((kind, body))
}

fn decode_body<T: DeserializeOwned>(body: &[u8]) -> Result<T, ProtocolError> {
    let (value, remaining) =
        postcard::take_from_bytes(body).map_err(|_| ProtocolError::InvalidBody)?;
    if !remaining.is_empty() {
        return Err(ProtocolError::InvalidBody);
    }
    Ok(value)
}

fn decode_unit(body: &[u8]) -> Result<(), ProtocolError> {
    let _: () = decode_body(body)?;
    Ok(())
}

fn validate_hello(value: &Hello) -> Result<(), ProtocolError> {
    if !valid_text(&value.agent_version, 1, MAX_TEXT_BYTES)
        || !valid_text(&value.image_id, 1, MAX_TEXT_BYTES)
        || !(16..=MAX_NONCE_BYTES).contains(&value.boot_nonce.len())
    {
        return Err(ProtocolError::InvalidMessage);
    }
    Ok(())
}

fn validate_hello_ack(value: &HelloAck) -> Result<(), ProtocolError> {
    if value.job_id.iter().all(|byte| *byte == 0)
        || value.protocol_version != PROTOCOL_VERSION
        || value.heartbeat_interval_ms == 0
        || value.heartbeat_interval_ms > 60_000
    {
        return Err(ProtocolError::InvalidMessage);
    }
    Ok(())
}

fn validate_inject_begin(value: &InjectBegin) -> Result<(), ProtocolError> {
    if value.size == 0 || value.size > MAX_ARTIFACT_BYTES {
        return Err(ProtocolError::InvalidMessage);
    }
    Ok(())
}

fn validate_inject_chunk(value: &InjectChunk) -> Result<(), ProtocolError> {
    if value.bytes.is_empty() || value.bytes.len() > MAX_INJECTION_CHUNK_BYTES {
        return Err(ProtocolError::InvalidMessage);
    }
    Ok(())
}

fn validate_event_batch(value: &EventBatch) -> Result<(), ProtocolError> {
    if value.sequence == 0
        || value.count == 0
        || value.count > 10_000
        || value.bytes.is_empty()
        || value.bytes.len() > MAX_EVENT_FRAME_BYTES
    {
        return Err(ProtocolError::InvalidMessage);
    }
    Ok(())
}

fn validate_manifest_shape(manifest: &RunManifest) -> Result<(), ProtocolError> {
    if manifest.schema_version != 1
        || !valid_relative_path(&manifest.entrypoint)
        || manifest.args.len() > 128
        || manifest.environment.len() > 64
        || manifest
            .args
            .iter()
            .any(|arg| arg.len() > 4_096 || arg.chars().any(char::is_control))
        || manifest
            .working_directory
            .as_deref()
            .is_some_and(|path| !valid_relative_path(path))
    {
        return Err(ProtocolError::InvalidMessage);
    }
    let mut previous_name: Option<&str> = None;
    for variable in &manifest.environment {
        if !valid_environment_name(&variable.name)
            || variable.value.len() > 1_024
            || variable.value.chars().any(char::is_control)
            || previous_name.is_some_and(|previous| previous >= variable.name.as_str())
        {
            return Err(ProtocolError::InvalidMessage);
        }
        previous_name = Some(&variable.name);
    }
    Ok(())
}

fn valid_relative_path(path: &str) -> bool {
    !path.is_empty()
        && path.len() <= 512
        && !path.starts_with('/')
        && !path.contains('\\')
        && !path.contains(':')
        && !path.chars().any(char::is_control)
        && path
            .split('/')
            .all(|part| !part.is_empty() && part != "." && part != "..")
}

fn valid_environment_name(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 64
        && name.bytes().enumerate().all(|(index, byte)| match index {
            0 => byte.is_ascii_alphabetic() || byte == b'_',
            _ => byte.is_ascii_alphanumeric() || byte == b'_',
        })
}

fn valid_text(value: &str, minimum: usize, maximum: usize) -> bool {
    value.len() >= minimum
        && value.len() <= maximum
        && !value.is_empty()
        && !value.chars().any(char::is_control)
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    fn frame(kind: MessageType, body: &[u8]) -> Vec<u8> {
        let length = u32::try_from(body.len().saturating_add(2));
        let mut bytes = match length {
            Ok(length) => length.to_le_bytes().to_vec(),
            Err(_) => return Vec::new(),
        };
        bytes.push(PROTOCOL_VERSION);
        bytes.push(kind as u8);
        bytes.extend_from_slice(body);
        bytes
    }

    fn golden_frame(length: u8, message_type: u8, body: &[u8]) -> Vec<u8> {
        let mut bytes = vec![length, 0, 0, 0, 1, message_type];
        bytes.extend_from_slice(body);
        bytes
    }

    fn encode_guest_for_test(message: &GuestMessage) -> Result<Vec<u8>, ProtocolError> {
        match message {
            GuestMessage::Hello(value) => postcard::to_allocvec(value)
                .map(|body| frame(MessageType::Hello, &body))
                .map_err(|_| ProtocolError::InvalidBody),
            GuestMessage::InjectOk(value) => postcard::to_allocvec(value)
                .map(|body| frame(MessageType::InjectOk, &body))
                .map_err(|_| ProtocolError::InvalidBody),
            GuestMessage::EventBatch(value) => postcard::to_allocvec(value)
                .map(|body| frame(MessageType::EventBatch, &body))
                .map_err(|_| ProtocolError::InvalidBody),
            GuestMessage::Heartbeat(value) => postcard::to_allocvec(value)
                .map(|body| frame(MessageType::Heartbeat, &body))
                .map_err(|_| ProtocolError::InvalidBody),
            GuestMessage::Exit(value) => postcard::to_allocvec(value)
                .map(|body| frame(MessageType::Exit, &body))
                .map_err(|_| ProtocolError::InvalidBody),
            GuestMessage::Error(value) => postcard::to_allocvec(value)
                .map(|body| frame(MessageType::GuestError, &body))
                .map_err(|_| ProtocolError::InvalidBody),
        }
    }

    #[test]
    fn host_frames_round_trip_and_direction_is_enforced() {
        let message = HostMessage::HelloAck(HelloAck {
            job_id: [7; 16],
            protocol_version: PROTOCOL_VERSION,
            heartbeat_interval_ms: 1_000,
        });
        let encoded = encode_host_message(&message);
        assert!(encoded.is_ok());
        if let Ok(encoded) = encoded {
            assert_eq!(decode_host_message(&encoded), Ok(message));
            assert_eq!(
                decode_guest_message(&encoded),
                Err(ProtocolError::WrongDirection)
            );
        }
    }

    #[tokio::test]
    async fn stream_reader_handles_fragmented_frames() {
        let expected = GuestMessage::Heartbeat(Heartbeat { sequence: 1 });
        let encoded = encode_guest_for_test(&expected);
        assert!(encoded.is_ok());
        if let Ok(encoded) = encoded {
            let (stream, mut writer) = tokio::io::duplex(16);
            let channel = GuestStream::new(stream, Duration::from_secs(1));
            assert!(channel.is_ok());
            if let Ok(mut channel) = channel {
                let writer_task = tokio::spawn(async move {
                    for byte in encoded {
                        if writer.write_all(&[byte]).await.is_err() {
                            return false;
                        }
                        tokio::task::yield_now().await;
                    }
                    true
                });
                let received = channel.receive().await;
                assert_eq!(received, Ok(expected));
                assert!(!channel.is_closed());
                assert!(matches!(writer_task.await, Ok(true)));
            }
        }
    }

    #[tokio::test]
    async fn guest_stream_sends_frames_and_discards_streams_after_failures() {
        let (stream, mut peer) = tokio::io::duplex(16);
        let channel = GuestStream::new(stream, Duration::from_secs(1));
        assert!(channel.is_ok());
        if let Ok(mut channel) = channel {
            let reader_task = tokio::spawn(async move {
                let mut received = [0_u8; 6];
                peer.read_exact(&mut received).await.map(|_| received)
            });
            assert_eq!(channel.send(&HostMessage::Shutdown).await, Ok(()));
            let received = reader_task.await;
            assert!(matches!(
                received,
                Ok(Ok([0x02, 0x00, 0x00, 0x00, 0x01, 0x0c]))
            ));
            assert!(!channel.is_closed());
        }

        let (stream, _peer) = tokio::io::duplex(1);
        let channel = GuestStream::new(stream, Duration::from_millis(5));
        assert!(channel.is_ok());
        if let Ok(mut channel) = channel {
            let message = HostMessage::InjectChunk(InjectChunk {
                sequence: 0,
                bytes: vec![0xaa; MAX_INJECTION_CHUNK_BYTES],
            });
            assert_eq!(
                channel.send(&message).await,
                Err(ProtocolStreamError::TimedOut)
            );
            assert!(channel.is_closed());
            assert_eq!(
                channel.send(&HostMessage::Shutdown).await,
                Err(ProtocolStreamError::StreamClosed)
            );
        }
    }

    #[tokio::test]
    async fn stream_reader_bounds_length_and_reports_truncation_and_timeout() {
        let (mut oversized_writer, mut oversized_reader) = tokio::io::duplex(8);
        assert!(
            oversized_writer
                .write_all(&[0x01, 0x00, 0x10, 0x00])
                .await
                .is_ok()
        );
        assert_eq!(
            read_guest_message(&mut oversized_reader, Duration::from_secs(1)).await,
            Err(ProtocolStreamError::InvalidFrameLength)
        );

        let (mut truncated_writer, mut truncated_reader) = tokio::io::duplex(8);
        assert!(
            truncated_writer
                .write_all(&[0x03, 0x00, 0x00, 0x00, PROTOCOL_VERSION])
                .await
                .is_ok()
        );
        drop(truncated_writer);
        assert_eq!(
            read_guest_message(&mut truncated_reader, Duration::from_secs(1)).await,
            Err(ProtocolStreamError::TruncatedFrame)
        );

        let (mut stalled_writer, mut stalled_reader) = tokio::io::duplex(8);
        assert!(
            stalled_writer
                .write_all(&[0x03, 0x00, 0x00, 0x00, PROTOCOL_VERSION])
                .await
                .is_ok()
        );
        assert_eq!(
            read_guest_message(&mut stalled_reader, Duration::from_millis(5)).await,
            Err(ProtocolStreamError::TimedOut)
        );
        assert_eq!(
            read_guest_message(&mut stalled_reader, Duration::ZERO).await,
            Err(ProtocolStreamError::InvalidDeadline)
        );
    }

    #[test]
    fn v1_golden_frames_cover_every_message_type() {
        let host_messages = [
            (
                HostMessage::HelloAck(HelloAck {
                    job_id: [1; 16],
                    protocol_version: PROTOCOL_VERSION,
                    heartbeat_interval_ms: 1_000,
                }),
                golden_frame(0x15, 0x02, &[&[0x01; 16][..], &[0x01, 0xe8, 0x07]].concat()),
            ),
            (
                HostMessage::InjectBegin(InjectBegin {
                    size: 3,
                    sha256: [0x11; 32],
                    mode: InjectionMode::Artifact,
                }),
                golden_frame(0x24, 0x03, &[&[0x03][..], &[0x11; 32], &[0x00]].concat()),
            ),
            (
                HostMessage::InjectChunk(InjectChunk {
                    sequence: 0,
                    bytes: vec![0xaa, 0xbb],
                }),
                golden_frame(0x06, 0x04, &[0x00, 0x02, 0xaa, 0xbb]),
            ),
            (HostMessage::InjectEnd, golden_frame(0x02, 0x05, &[])),
            (
                HostMessage::Run(Run {
                    manifest: RunManifest {
                        schema_version: 1,
                        entrypoint: "bin/a".to_owned(),
                        args: vec!["x".to_owned()],
                        environment: Vec::new(),
                        working_directory: None,
                    },
                }),
                golden_frame(
                    0x0e,
                    0x07,
                    &[
                        0x01, 0x05, b'b', b'i', b'n', b'/', b'a', 0x01, 0x01, b'x', 0x00, 0x00,
                    ],
                ),
            ),
            (HostMessage::Shutdown, golden_frame(0x02, 0x0c, &[])),
        ];
        for (message, expected) in host_messages {
            assert_eq!(encode_host_message(&message), Ok(expected.clone()));
            assert_eq!(decode_host_message(&expected), Ok(message));
        }

        let guest_messages = [
            (
                GuestMessage::Hello(Hello {
                    agent_version: "agent-v1".to_owned(),
                    image_id: "image-v1".to_owned(),
                    boot_nonce: vec![1; 16],
                }),
                golden_frame(
                    0x25,
                    0x01,
                    &[
                        &[
                            0x08, b'a', b'g', b'e', b'n', b't', b'-', b'v', b'1', 0x08, b'i', b'm',
                            b'a', b'g', b'e', b'-', b'v', b'1', 0x10,
                        ][..],
                        &[0x01; 16],
                    ]
                    .concat(),
                ),
            ),
            (
                GuestMessage::InjectOk(InjectOk { sha256: [0x22; 32] }),
                golden_frame(0x22, 0x06, &[0x22; 32]),
            ),
            (
                GuestMessage::EventBatch(EventBatch {
                    sequence: 1,
                    count: 2,
                    bytes: vec![0xaa, 0xbb],
                }),
                golden_frame(0x07, 0x08, &[0x01, 0x02, 0x02, 0xaa, 0xbb]),
            ),
            (
                GuestMessage::Heartbeat(Heartbeat { sequence: 1 }),
                golden_frame(0x03, 0x09, &[0x01]),
            ),
            (
                GuestMessage::Exit(Exit {
                    kind: ExitKind::Code,
                    value: 0,
                    wall_ms: 1,
                }),
                golden_frame(0x05, 0x0a, &[0x00, 0x00, 0x01]),
            ),
            (
                GuestMessage::Error(GuestError {
                    code: GuestErrorCode::AgentFailure,
                }),
                golden_frame(0x03, 0x0b, &[0x02]),
            ),
        ];
        for (message, expected) in guest_messages {
            assert_eq!(encode_guest_for_test(&message), Ok(expected.clone()));
            assert_eq!(decode_guest_message(&expected), Ok(message));
        }
    }

    #[test]
    fn host_injection_accepts_full_chunks_and_exact_final_chunk() {
        let payload_sha256 = [7; 32];
        let session = HostInjectionSession::new(65_537, payload_sha256);
        assert!(session.is_ok());
        if let Ok(mut session) = session {
            assert_eq!(session.phase(), HostInjectionPhase::AwaitBegin);
            assert_eq!(
                session.accept(&HostMessage::InjectBegin(InjectBegin {
                    size: 65_537,
                    sha256: payload_sha256,
                    mode: InjectionMode::Artifact,
                })),
                Ok(())
            );
            assert_eq!(session.phase(), HostInjectionPhase::Streaming);
            assert_eq!(
                session.accept(&HostMessage::InjectChunk(InjectChunk {
                    sequence: 0,
                    bytes: vec![0xaa; MAX_INJECTION_CHUNK_BYTES],
                })),
                Ok(())
            );
            assert_eq!(session.received_size(), 65_536);
            assert_eq!(
                session.accept(&HostMessage::InjectChunk(InjectChunk {
                    sequence: 1,
                    bytes: vec![0xbb],
                })),
                Ok(())
            );
            assert_eq!(session.received_size(), 65_537);
            assert_eq!(session.accept(&HostMessage::InjectEnd), Ok(()));
            assert_eq!(session.phase(), HostInjectionPhase::Complete);
            assert_eq!(
                session.accept(&HostMessage::InjectEnd),
                Err(HostInjectionError::OutOfOrder)
            );
            assert_eq!(session.phase(), HostInjectionPhase::Failed);
        }
    }

    #[test]
    fn host_injection_fails_closed_on_size_hash_sequence_and_boundary_errors() {
        assert_eq!(
            HostInjectionSession::new(0, [1; 32]).err(),
            Some(HostInjectionError::InvalidPayloadSize)
        );
        assert_eq!(
            HostInjectionSession::new(u64::MAX, [1; 32]).err(),
            Some(HostInjectionError::InvalidPayloadSize)
        );

        let mut size_mismatch = HostInjectionSession::new(3, [1; 32]);
        assert!(size_mismatch.is_ok());
        if let Ok(ref mut session) = size_mismatch {
            assert_eq!(
                session.accept(&HostMessage::InjectBegin(InjectBegin {
                    size: 4,
                    sha256: [1; 32],
                    mode: InjectionMode::Artifact,
                })),
                Err(HostInjectionError::PayloadSizeMismatch)
            );
            assert_eq!(session.phase(), HostInjectionPhase::Failed);
        }

        let mut hash_mismatch = HostInjectionSession::new(3, [1; 32]);
        assert!(hash_mismatch.is_ok());
        if let Ok(ref mut session) = hash_mismatch {
            assert_eq!(
                session.accept(&HostMessage::InjectBegin(InjectBegin {
                    size: 3,
                    sha256: [2; 32],
                    mode: InjectionMode::Artifact,
                })),
                Err(HostInjectionError::PayloadHashMismatch)
            );
            assert_eq!(session.phase(), HostInjectionPhase::Failed);
        }

        let mut incomplete = HostInjectionSession::new(3, [1; 32]);
        assert!(incomplete.is_ok());
        if let Ok(ref mut session) = incomplete {
            assert_eq!(
                session.accept(&HostMessage::InjectBegin(InjectBegin {
                    size: 3,
                    sha256: [1; 32],
                    mode: InjectionMode::Artifact,
                })),
                Ok(())
            );
            assert_eq!(
                session.accept(&HostMessage::InjectEnd),
                Err(HostInjectionError::IncompleteArtifact)
            );
            assert_eq!(session.phase(), HostInjectionPhase::Failed);
        }

        let mut short_nonfinal = HostInjectionSession::new(65_537, [1; 32]);
        assert!(short_nonfinal.is_ok());
        if let Ok(ref mut session) = short_nonfinal {
            assert_eq!(
                session.accept(&HostMessage::InjectBegin(InjectBegin {
                    size: 65_537,
                    sha256: [1; 32],
                    mode: InjectionMode::Artifact,
                })),
                Ok(())
            );
            assert_eq!(
                session.accept(&HostMessage::InjectChunk(InjectChunk {
                    sequence: 0,
                    bytes: vec![0xaa; MAX_INJECTION_CHUNK_BYTES - 1],
                })),
                Err(HostInjectionError::ChunkBoundaryViolation)
            );
            assert_eq!(session.phase(), HostInjectionPhase::Failed);
        }

        let mut wrong_sequence = HostInjectionSession::new(1, [1; 32]);
        assert!(wrong_sequence.is_ok());
        if let Ok(ref mut session) = wrong_sequence {
            assert_eq!(
                session.accept(&HostMessage::InjectBegin(InjectBegin {
                    size: 1,
                    sha256: [1; 32],
                    mode: InjectionMode::Artifact,
                })),
                Ok(())
            );
            assert_eq!(
                session.accept(&HostMessage::InjectChunk(InjectChunk {
                    sequence: 1,
                    bytes: vec![0xaa],
                })),
                Err(HostInjectionError::SequenceViolation)
            );
            assert_eq!(session.phase(), HostInjectionPhase::Failed);
        }
    }

    #[test]
    fn rejects_bad_lengths_versions_unknown_types_and_trailing_body_bytes() {
        assert_eq!(
            decode_guest_message(&[0, 0, 0]),
            Err(ProtocolError::InvalidFrameLength)
        );
        assert_eq!(
            decode_guest_message(&[2, 0, 0, 0, PROTOCOL_VERSION, 1]),
            Err(ProtocolError::InvalidBody)
        );
        assert_eq!(
            decode_guest_message(&[2, 0, 0, 0, 2, 1]),
            Err(ProtocolError::UnsupportedVersion)
        );
        assert_eq!(
            decode_guest_message(&[2, 0, 0, 0, PROTOCOL_VERSION, 255]),
            Err(ProtocolError::UnknownMessageType)
        );
        let hello = Hello {
            agent_version: "test".to_owned(),
            image_id: "fixture".to_owned(),
            boot_nonce: vec![1; 16],
        };
        let body = postcard::to_allocvec(&hello);
        assert!(body.is_ok());
        if let Ok(body) = body {
            let mut trailing = body;
            trailing.push(0);
            assert_eq!(
                decode_guest_message(&frame(MessageType::Hello, &trailing)),
                Err(ProtocolError::InvalidBody)
            );
        }
    }

    #[test]
    fn frame_length_limit_accepts_maximum_and_rejects_one_byte_over() {
        let mut maximum = vec![0; 1_048_580];
        let prefix = maximum.get_mut(..4);
        assert!(prefix.is_some());
        if let Some(prefix) = prefix {
            prefix.copy_from_slice(&[0x00, 0x00, 0x10, 0x00]);
        }
        let header = maximum.get_mut(4..6);
        assert!(header.is_some());
        if let Some(header) = header {
            header.copy_from_slice(&[PROTOCOL_VERSION, MessageType::Hello as u8]);
        }
        assert!(parse_frame(&maximum).is_ok());
        assert_eq!(
            decode_guest_message(&[0x01, 0x00, 0x10, 0x00]),
            Err(ProtocolError::InvalidFrameLength)
        );
    }

    #[test]
    fn rejects_oversized_and_empty_injection_chunks() {
        let oversized = HostMessage::InjectChunk(InjectChunk {
            sequence: 0,
            bytes: vec![0; MAX_INJECTION_CHUNK_BYTES.saturating_add(1)],
        });
        assert_eq!(
            encode_host_message(&oversized),
            Err(ProtocolError::InvalidMessage)
        );
        let empty = HostMessage::InjectChunk(InjectChunk {
            sequence: 0,
            bytes: Vec::new(),
        });
        assert_eq!(
            encode_host_message(&empty),
            Err(ProtocolError::InvalidMessage)
        );
    }

    #[test]
    fn guest_event_batches_are_bounded_and_keep_bytes_opaque() {
        let message = GuestMessage::EventBatch(EventBatch {
            sequence: 1,
            count: 1,
            bytes: vec![0xff, 0x00, 0x01],
        });
        let body = match &message {
            GuestMessage::EventBatch(value) => postcard::to_allocvec(value),
            _ => return,
        };
        assert!(body.is_ok());
        if let Ok(body) = body {
            assert_eq!(
                decode_guest_message(&frame(MessageType::EventBatch, &body)),
                Ok(message)
            );
        }
    }

    #[test]
    fn protocol_session_enforces_order_hash_and_event_budget_without_stopping_run() {
        let payload_hash = [7; 32];
        let session = ProtocolSession::new("image-v1".to_owned(), payload_hash, 3);
        assert!(session.is_ok());
        if let Ok(mut session) = session {
            let hello = GuestMessage::Hello(Hello {
                agent_version: "agent-v1".to_owned(),
                image_id: "image-v1".to_owned(),
                boot_nonce: vec![1; 16],
            });
            assert_eq!(session.receive(&hello), Ok(ProtocolNotice::HelloAccepted));
            assert!(session.finish_injection().is_err());
            assert!(session.begin_injection().is_ok());
            assert!(session.finish_injection().is_ok());

            let wrong_ack = GuestMessage::InjectOk(InjectOk { sha256: [8; 32] });
            assert_eq!(
                session.receive(&wrong_ack),
                Err(ProtocolSessionError::HashMismatch)
            );
            let correct_ack = GuestMessage::InjectOk(InjectOk {
                sha256: payload_hash,
            });
            assert_eq!(
                session.receive(&correct_ack),
                Ok(ProtocolNotice::InjectionVerified)
            );
            assert!(session.start_run().is_ok());

            let first_batch = GuestMessage::EventBatch(EventBatch {
                sequence: 2,
                count: 2,
                bytes: vec![1, 2],
            });
            assert_eq!(
                session.receive(&first_batch),
                Ok(ProtocolNotice::EventBatchAccepted {
                    sequence_gaps: 1,
                    bytes: 2,
                })
            );
            let over_budget_batch = GuestMessage::EventBatch(EventBatch {
                sequence: 3,
                count: 4,
                bytes: vec![3, 4],
            });
            assert_eq!(
                session.receive(&over_budget_batch),
                Ok(ProtocolNotice::EventBatchDropped {
                    sequence_gaps: 0,
                    events_dropped: 4,
                    bytes: 2,
                })
            );
            assert_eq!(session.event_bytes(), 2);
            assert_eq!(session.events_dropped(), 4);
            assert_eq!(session.sequence_gaps(), 1);
            assert_eq!(
                session.receive(&over_budget_batch),
                Err(ProtocolSessionError::SequenceViolation)
            );

            assert_eq!(
                session.receive(&GuestMessage::Heartbeat(Heartbeat { sequence: 1 })),
                Ok(ProtocolNotice::HeartbeatAccepted)
            );
            let exit = Exit {
                kind: ExitKind::Code,
                value: 0,
                wall_ms: 10,
            };
            assert_eq!(
                session.receive(&GuestMessage::Exit(exit)),
                Ok(ProtocolNotice::ExitAccepted(exit))
            );
            assert_eq!(session.phase(), ProtocolPhase::Complete);
            assert!(
                session
                    .receive(&GuestMessage::Heartbeat(Heartbeat { sequence: 2 }))
                    .is_err()
            );
        }
    }

    #[test]
    fn protocol_session_rejects_image_mismatch_and_bad_heartbeat_sequences() {
        let payload_hash = [9; 32];
        let mut wrong_image = ProtocolSession::new("image-v1".to_owned(), payload_hash, 16);
        assert!(wrong_image.is_ok());
        if let Ok(ref mut session) = wrong_image {
            let hello = GuestMessage::Hello(Hello {
                agent_version: "agent-v1".to_owned(),
                image_id: "other-image".to_owned(),
                boot_nonce: vec![1; 16],
            });
            assert_eq!(
                session.receive(&hello),
                Err(ProtocolSessionError::ImageMismatch)
            );
        }

        let mut session = ProtocolSession::new("image-v1".to_owned(), payload_hash, 16);
        assert!(session.is_ok());
        if let Ok(ref mut session) = session {
            let hello = GuestMessage::Hello(Hello {
                agent_version: "agent-v1".to_owned(),
                image_id: "image-v1".to_owned(),
                boot_nonce: vec![1; 16],
            });
            assert_eq!(session.receive(&hello), Ok(ProtocolNotice::HelloAccepted));
            assert!(session.begin_injection().is_ok());
            assert!(session.finish_injection().is_ok());
            assert_eq!(
                session.receive(&GuestMessage::InjectOk(InjectOk {
                    sha256: payload_hash,
                })),
                Ok(ProtocolNotice::InjectionVerified)
            );
            assert!(session.start_run().is_ok());

            assert_eq!(
                session.receive(&GuestMessage::Heartbeat(Heartbeat { sequence: 2 })),
                Err(ProtocolSessionError::SequenceViolation)
            );
            assert_eq!(
                session.receive(&GuestMessage::Heartbeat(Heartbeat { sequence: 1 })),
                Ok(ProtocolNotice::HeartbeatAccepted)
            );
            assert_eq!(
                session.receive(&GuestMessage::Heartbeat(Heartbeat { sequence: 1 })),
                Err(ProtocolSessionError::SequenceViolation)
            );
        }
    }
}
