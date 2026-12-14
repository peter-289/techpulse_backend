#![forbid(unsafe_code)]
#![deny(missing_docs)]
#![deny(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

//! Validated, host-independent types and policy for the scanner runner.
//!
//! This crate performs no privileged host operation and never executes a
//! payload. Production mode remains unavailable until host designation and
//! signed policy verification are implemented by the runner daemon.

use async_trait::async_trait;
use ed25519_dalek::{Signature, Verifier, VerifyingKey};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet};
use std::net::IpAddr;
use thiserror::Error;
use uuid::Uuid;

const POLICY_SCHEMA_VERSION: u16 = 1;
const MAX_VMS: u32 = 256;
const MAX_VCPUS: u32 = 64;
const MAX_MEMORY_MIB: u32 = 262_144;
const MAX_DISK_MIB: u32 = 1_048_576;
const MAX_WALL_SECONDS: u32 = 300;
const MAX_ENVIRONMENT: usize = 64;
const MAX_ARGUMENTS: usize = 128;
const MAX_ARGUMENT_BYTES: usize = 4_096;
const MAX_MANIFEST_BYTES: usize = 65_536;
const MAX_PAYLOAD_BYTES: u64 = 5_368_709_120;
const MAX_API_PAYLOAD_CHUNK_BYTES: usize = 1_048_576;
const MAX_API_PAYLOAD_CHUNKS: u32 = 5_120;
const PAYLOAD_SIGNATURE_DOMAIN: &[u8] = b"techpulse-runner-payload-v1\0";

/// Closed lifecycle outcome; it contains no malware or safety verdict.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum RunOutcome {
    /// Valid guest exit was observed and teardown completed.
    Completed(ExitStatus),
    /// Host wall-clock deadline expired.
    WallClockExceeded,
    /// A configured host resource limit was reached.
    ResourceLimitExceeded(ResourceLimitKind),
    /// Guest heartbeat deadline expired.
    GuestSilent,
    /// Host rejected guest protocol input.
    GuestProtocolViolation(ProtocolViolationKind),
    /// Firecracker or its jailer exited unexpectedly.
    VmCrashed,
    /// Payload guard, hash, type, or manifest validation failed.
    PayloadRejected(PayloadRejectionKind),
    /// Cancellation completed and teardown was verified.
    Cancelled,
    /// A host-side failure occurred.
    HostError(HostErrorKind),
}

/// Payload exit information reported by the guest and captured by the host.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ExitStatus {
    /// Payload reported a normal process exit.
    Code(i32),
    /// Payload reported termination by signal.
    Signal(i32),
}

/// Host resource limit categories.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ResourceLimitKind {
    /// CPU quota was exhausted.
    Cpu,
    /// Memory cgroup limit was reached.
    Memory,
    /// Writable disk limit was reached.
    Disk,
    /// Process count limit was reached.
    Processes,
    /// File descriptor limit was reached.
    FileDescriptors,
    /// I/O limit was reached.
    Io,
    /// Evidence byte limit was reached.
    Evidence,
}

/// Guest protocol violation categories.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ProtocolViolationKind {
    /// Frame length or header was invalid.
    Frame,
    /// Protocol version was unsupported.
    Version,
    /// Message direction was invalid.
    Direction,
    /// Message ordering was invalid.
    Order,
    /// Sequence was invalid.
    Sequence,
    /// Message schema was invalid.
    Schema,
    /// Hash verification failed.
    Hash,
    /// Message exceeded a budget.
    Budget,
}

/// Payload validation rejection categories.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum PayloadRejectionKind {
    /// Required simulator signature was missing, untrusted, or invalid.
    Guard,
    /// Payload size or hash did not match.
    Hash,
    /// Payload type was unsupported.
    Type,
    /// Run manifest was invalid.
    Manifest,
}

/// Host failure categories.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum HostErrorKind {
    /// Runner restarted while the job was active.
    RunnerRestarted,
    /// Teardown could not be verified.
    TeardownFailed,
    /// Image signature, digest, or manifest was invalid.
    ImageInvalid,
    /// Privileged launcher operation failed.
    LauncherFailed,
    /// Network capture helper failed.
    CaptureFailed,
    /// Restricted filesystem diff was unavailable.
    DiffUnavailable,
    /// Unclassified internal host failure.
    Internal,
}

/// Runner lifecycle states. These states do not represent analysis or verdicts.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum RunnerState {
    /// The job passed admission and owns a slot.
    Accepted,
    /// Host resources and the per-job VM configuration are being prepared.
    Preparing,
    /// The fresh Firecracker process is booting.
    Booting,
    /// The expected guest agent completed its handshake.
    AgentReady,
    /// The verified payload is being streamed into the guest.
    Injecting,
    /// The guest reports that the requested run is in progress.
    Running,
    /// Guest and host evidence are being finalized.
    Collecting,
    /// The VM and all per-job host resources are being destroyed.
    TearingDown,
    /// The run completed and teardown was verified.
    Completed,
    /// The run failed or teardown could not be verified.
    Failed,
    /// Cancellation completed and teardown was verified.
    Cancelled,
}

impl RunnerState {
    /// Returns the hard maximum duration for a non-terminal state.
    pub const fn max_duration(self) -> std::time::Duration {
        match self {
            Self::Accepted => std::time::Duration::from_secs(5),
            Self::Preparing => std::time::Duration::from_secs(60),
            Self::Booting => std::time::Duration::from_secs(60),
            Self::AgentReady => std::time::Duration::from_secs(30),
            Self::Injecting => std::time::Duration::from_secs(120),
            Self::Running => std::time::Duration::from_secs(300),
            Self::Collecting => std::time::Duration::from_secs(60),
            Self::TearingDown => std::time::Duration::from_secs(30),
            Self::Completed | Self::Failed | Self::Cancelled => std::time::Duration::ZERO,
        }
    }

    /// Returns whether this state has no further transitions.
    pub const fn is_terminal(self) -> bool {
        matches!(self, Self::Completed | Self::Failed | Self::Cancelled)
    }
}

/// Terminal disposition requested before teardown begins.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum TeardownDisposition {
    /// Complete only after a valid guest exit and successful teardown.
    Completed,
    /// Fail after cleanup, regardless of cleanup success.
    Failed,
    /// Cancel after cleanup, unless teardown itself fails.
    Cancelled,
}

/// A checked runner lifecycle state machine.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct RunnerStateMachine {
    state: RunnerState,
    teardown_disposition: Option<TeardownDisposition>,
    guest_exit_observed: bool,
}

impl RunnerStateMachine {
    /// Creates a state machine for an admitted job.
    pub const fn accepted() -> Self {
        Self {
            state: RunnerState::Accepted,
            teardown_disposition: None,
            guest_exit_observed: false,
        }
    }

    /// Returns the current state.
    pub const fn state(&self) -> RunnerState {
        self.state
    }

    /// Advances one normal lifecycle step.
    pub fn advance(&mut self, next: RunnerState) -> Result<(), StateError> {
        let allowed = matches!(
            (self.state, next),
            (RunnerState::Accepted, RunnerState::Preparing)
                | (RunnerState::Preparing, RunnerState::Booting)
                | (RunnerState::Booting, RunnerState::AgentReady)
                | (RunnerState::AgentReady, RunnerState::Injecting)
                | (RunnerState::Injecting, RunnerState::Running)
                | (RunnerState::Running, RunnerState::Collecting)
        );
        if !allowed {
            return Err(StateError::IllegalTransition {
                from: self.state,
                to: next,
            });
        }
        if next == RunnerState::Collecting && !self.guest_exit_observed {
            return Err(StateError::GuestExitRequired);
        }
        self.state = next;
        Ok(())
    }

    /// Records that a structurally valid guest Exit frame was received.
    ///
    /// This records a guest claim, not independent proof that a compromised
    /// guest executed the requested process honestly.
    pub fn observe_guest_exit(&mut self) -> Result<(), StateError> {
        if self.state != RunnerState::Running || self.guest_exit_observed {
            return Err(StateError::GuestExitOutOfOrder);
        }
        self.guest_exit_observed = true;
        Ok(())
    }

    /// Starts teardown for a failure, cancellation, or completed guest run.
    pub fn begin_teardown(&mut self, disposition: TeardownDisposition) -> Result<(), StateError> {
        if self.state.is_terminal() || self.state == RunnerState::TearingDown {
            return Err(StateError::IllegalTransition {
                from: self.state,
                to: RunnerState::TearingDown,
            });
        }
        if disposition == TeardownDisposition::Completed
            && (self.state != RunnerState::Collecting || !self.guest_exit_observed)
        {
            return Err(StateError::CompletionNotProven);
        }
        self.teardown_disposition = Some(disposition);
        self.state = RunnerState::TearingDown;
        Ok(())
    }

    /// Records whether teardown was verified and enters a terminal state.
    pub fn finish_teardown(&mut self, teardown_verified: bool) -> Result<(), StateError> {
        if self.state != RunnerState::TearingDown {
            return Err(StateError::TeardownNotStarted);
        }
        let disposition = self
            .teardown_disposition
            .take()
            .ok_or(StateError::TeardownNotStarted)?;
        self.state = if !teardown_verified {
            RunnerState::Failed
        } else {
            match disposition {
                TeardownDisposition::Completed => RunnerState::Completed,
                TeardownDisposition::Failed => RunnerState::Failed,
                TeardownDisposition::Cancelled => RunnerState::Cancelled,
            }
        };
        Ok(())
    }
}

/// State transition errors.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Error)]
pub enum StateError {
    /// The requested lifecycle transition is not permitted.
    #[error("illegal runner state transition from {from:?} to {to:?}")]
    IllegalTransition {
        /// State before the attempted transition.
        from: RunnerState,
        /// Requested state.
        to: RunnerState,
    },
    /// Completion was requested before the run reached evidence collection.
    #[error("completion cannot be reported before collection")]
    CompletionNotProven,
    /// Evidence collection started before a valid guest Exit frame.
    #[error("collection requires a valid guest exit frame")]
    GuestExitRequired,
    /// Guest Exit arrived outside Running or was repeated.
    #[error("guest exit arrived out of order")]
    GuestExitOutOfOrder,
    /// Teardown was not started or its disposition is missing.
    #[error("teardown has not started")]
    TeardownNotStarted,
}

/// Whether host policy permits only signed fixtures or production payloads.
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum PolicyMode {
    /// Accept only payloads signed by the pinned testkit key.
    SimulatorsOnly,
    /// Production mode; unavailable until signed host policy is implemented.
    Production,
}

fn default_policy_mode() -> PolicyMode {
    PolicyMode::SimulatorsOnly
}

/// Strict host policy configuration loaded from TOML.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct HostPolicyConfig {
    /// Configuration schema version.
    pub schema_version: u16,
    /// Runner policy mode; omitted values default to simulator-only.
    #[serde(default = "default_policy_mode")]
    pub mode: PolicyMode,
    /// Maximum simultaneously allocated VM slots.
    pub max_vms: u32,
    /// Maximum caller-selectable VM resource profile.
    pub profile_limits: ProfileLimits,
    /// Maximum evidence each submitted job may request.
    pub evidence_limits: EvidenceLimits,
    /// UID range reserved for isolated VM slots.
    pub uid_range: NumericRange,
    /// GID range reserved for isolated VM slots.
    pub gid_range: NumericRange,
    /// Absolute, root-owned, read-only image registry path.
    pub image_registry_dir: String,
    /// Absolute runner-owned job directory root.
    pub job_root: String,
    /// Absolute evidence directory root.
    pub results_root: String,
    /// Environment variable names allowed in run manifests.
    pub environment_allowlist: Vec<String>,
    /// Named sinkhole destinations resolved only from host configuration.
    pub network_profiles: BTreeMap<String, SinkholeProfile>,
}

/// Maximum resources allowed for one VM.
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct ProfileLimits {
    /// Maximum virtual CPUs.
    pub max_vcpus: u32,
    /// Maximum guest memory in MiB.
    pub max_memory_mib: u32,
    /// Maximum writable disk size in MiB.
    pub max_disk_mib: u32,
    /// Maximum wall-clock time in seconds.
    pub max_wall_clock_seconds: u32,
    /// Maximum guest process count.
    pub max_processes: u32,
}

/// Upper bound for each evidence class.
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct EvidenceLimits {
    /// Maximum raw guest event bytes.
    pub event_bytes: u64,
    /// Maximum serial console bytes.
    pub console_bytes: u64,
    /// Maximum host network capture bytes.
    pub capture_bytes: u64,
    /// Maximum filesystem diff bytes.
    pub diff_bytes: u64,
}

/// Inclusive numeric identifier range.
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct NumericRange {
    /// First allocatable identifier.
    pub first: u32,
    /// Last allocatable identifier.
    pub last: u32,
}

/// Host-configured sinkhole endpoint for a named network profile.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct SinkholeProfile {
    /// Sinkhole IP address; never accepted from a job request.
    pub address: String,
    /// Allowed destination ports.
    pub ports: Vec<u16>,
}

/// Resource limits requested by one job.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ResourceProfile {
    /// Requested virtual CPUs.
    pub vcpus: u32,
    /// Requested memory in MiB.
    pub memory_mib: u32,
    /// Requested writable disk size in MiB.
    pub writable_disk_mib: u32,
    /// Requested wall-clock time in seconds.
    pub wall_clock_seconds: u32,
    /// Requested maximum guest process count.
    pub max_processes: u32,
}

/// One environment variable in a literal guest run manifest.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct EnvironmentVariable {
    /// Variable name.
    pub name: String,
    /// Literal value; never inherited from the host.
    pub value: String,
}

/// A versioned, shell-free guest execution plan.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct RunManifest {
    /// Manifest schema version.
    pub schema_version: u16,
    /// Normalized relative entrypoint inside the staged artifact.
    pub entrypoint: String,
    /// Literal argv values.
    pub args: Vec<String>,
    /// Explicit environment variables in deterministic name order.
    pub environment: Vec<EnvironmentVariable>,
    /// Optional normalized relative working directory.
    pub working_directory: Option<String>,
}

impl RunManifest {
    /// Validates paths, sizes, environment names, and canonical encoding.
    pub fn validate(&self, allowed_environment: &[String]) -> Result<(), PolicyError> {
        if !valid_manifest(self, allowed_environment) || canonical_manifest_sha256(self).is_err() {
            return Err(PolicyError::InvalidJob);
        }
        Ok(())
    }
}

/// Payload identity and detached simulator signature.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct PayloadDescriptor {
    /// Exact expected payload size.
    pub size_bytes: u64,
    /// Expected SHA-256 as 64 hexadecimal characters.
    pub sha256: String,
    /// Testkit key identifier; required in simulator-only mode.
    pub signing_key_id: Option<String>,
    /// Raw 64-byte Ed25519 signature; required in simulator-only mode.
    pub signature: Option<Vec<u8>>,
}

/// Untrusted job fields validated against a host policy.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct RunnerJobSpec {
    /// Idempotency and control-plane job identifier.
    pub job_id: Uuid,
    /// Requested resource limits.
    pub profile: ResourceProfile,
    /// Image registry identifier, never a path.
    pub image_id: String,
    /// Shell-free run plan.
    pub run_manifest: RunManifest,
    /// Expected streamed payload identity and signature.
    pub payload: PayloadDescriptor,
    /// Named host-configured network profile.
    pub network_profile: String,
    /// Requested evidence maxima.
    pub evidence_limits: EvidenceLimits,
}

/// A job specification that passed structural and host-policy validation.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ValidatedJob {
    spec: RunnerJobSpec,
    payload_sha256: [u8; 32],
}

impl ValidatedJob {
    /// Returns the validated specification.
    pub fn spec(&self) -> &RunnerJobSpec {
        &self.spec
    }

    /// Returns the expected payload digest as raw bytes.
    pub const fn payload_sha256(&self) -> &[u8; 32] {
        &self.payload_sha256
    }
}

/// Validated host policy that can admit simulator-only jobs.
#[derive(Clone, Debug)]
pub struct HostPolicy {
    config: HostPolicyConfig,
}

impl HostPolicy {
    /// Parses and validates a strict TOML policy document.
    ///
    /// Production mode is deliberately rejected until a signed policy and a
    /// designated-host identity provider are implemented.
    pub fn parse_toml(input: &str) -> Result<Self, PolicyError> {
        let config: HostPolicyConfig =
            toml::from_str(input).map_err(|_| PolicyError::InvalidConfiguration)?;
        validate_config(&config)?;
        if config.mode != PolicyMode::SimulatorsOnly {
            return Err(PolicyError::ProductionAuthorizationUnavailable);
        }
        Ok(Self { config })
    }

    /// Returns the active policy mode.
    pub const fn mode(&self) -> PolicyMode {
        self.config.mode
    }

    /// Returns the maximum VM capacity.
    pub const fn max_vms(&self) -> u32 {
        self.config.max_vms
    }

    /// Validates a job and returns an opaque validated form.
    pub fn validate_job(&self, spec: RunnerJobSpec) -> Result<ValidatedJob, PolicyError> {
        validate_job(&self.config, &spec)?;
        let payload_sha256 = parse_sha256(&spec.payload.sha256).ok_or(PolicyError::InvalidJob)?;
        Ok(ValidatedJob {
            spec,
            payload_sha256,
        })
    }

    /// Returns a host-configured sinkhole profile by its validated name.
    pub fn sinkhole_profile(&self, name: &str) -> Option<&SinkholeProfile> {
        self.config.network_profiles.get(name)
    }
}

/// Host policy and job validation errors.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Error)]
pub enum PolicyError {
    /// TOML is malformed, contains unknown fields, or violates a range.
    #[error("invalid runner host policy")]
    InvalidConfiguration,
    /// A job field is malformed, unsupported, or exceeds host policy.
    #[error("invalid runner job specification")]
    InvalidJob,
    /// Production host identity and signed policy are not implemented.
    #[error("production runner mode is unavailable")]
    ProductionAuthorizationUnavailable,
}

/// Allocates internal slot identifiers without using caller-provided names.
#[derive(Debug)]
pub struct SlotAllocator {
    allocated: Vec<bool>,
}

impl SlotAllocator {
    /// Creates a bounded allocator for the configured number of slots.
    pub fn new(max_slots: u32) -> Result<Self, SlotError> {
        if max_slots == 0 || max_slots > MAX_VMS {
            return Err(SlotError::InvalidCapacity);
        }
        let capacity = usize::try_from(max_slots).map_err(|_| SlotError::InvalidCapacity)?;
        Ok(Self {
            allocated: vec![false; capacity],
        })
    }

    /// Reserves an internal slot, or returns `None` when all slots are in use.
    pub fn allocate(&mut self) -> Option<SlotId> {
        let (index, slot) = self
            .allocated
            .iter_mut()
            .enumerate()
            .find(|(_, allocated)| !**allocated)?;
        let number = u32::try_from(index).ok()?;
        *slot = true;
        Some(SlotId(number))
    }

    /// Releases an allocated slot. Releasing an unknown slot is an error.
    pub fn release(&mut self, slot: SlotId) -> Result<(), SlotError> {
        let index = usize::try_from(slot.number()).map_err(|_| SlotError::UnknownSlot)?;
        let allocated = self
            .allocated
            .get_mut(index)
            .ok_or(SlotError::UnknownSlot)?;
        if !*allocated {
            return Err(SlotError::UnknownSlot);
        }
        *allocated = false;
        Ok(())
    }

    /// Returns the number of allocated slots.
    pub fn in_use(&self) -> usize {
        self.allocated
            .iter()
            .filter(|allocated| **allocated)
            .count()
    }
}

/// Opaque internal VM slot allocated by [`SlotAllocator`].
#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub struct SlotId(u32);

impl SlotId {
    /// Returns the internal slot number for trusted launcher IPC.
    pub const fn number(self) -> u32 {
        self.0
    }
}

/// Slot allocation errors.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Error)]
pub enum SlotError {
    /// Capacity is zero or above the implementation ceiling.
    #[error("invalid slot capacity")]
    InvalidCapacity,
    /// The slot is not currently allocated.
    #[error("unknown or already released slot")]
    UnknownSlot,
}

/// A narrowly typed host VM lifecycle backend.
#[async_trait]
pub trait VmBackend: Send + Sync {
    /// Prepares per-slot storage, cgroup, and network resources.
    async fn prepare(&self, slot: SlotId, job: &ValidatedJob) -> Result<(), BackendError>;

    /// Starts a fresh VM for the already prepared slot.
    async fn start(&self, slot: SlotId) -> Result<(), BackendError>;

    /// Kills the VM and verifies its process is gone.
    async fn kill(&self, slot: SlotId) -> Result<(), BackendError>;

    /// Idempotently tears down owned host resources for a slot.
    async fn teardown(&self, slot: SlotId) -> Result<(), BackendError>;

    /// Lists only resources positively identified as owned by this backend.
    async fn list_owned(&self) -> Result<Vec<SlotId>, BackendError>;
}

/// Typed failures from the host VM backend.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Error)]
pub enum BackendError {
    /// The requested slot is not in a valid backend state.
    #[error("backend slot state is invalid")]
    InvalidSlotState,
    /// A host resource operation failed.
    #[error("host resource operation failed")]
    OperationFailed,
    /// The resource could not be proven absent after teardown.
    #[error("host resource teardown could not be verified")]
    TeardownUnverified,
}

/// Verifies simulator-only payload signatures over payload identity and run plan.
pub struct PayloadVerifier {
    trusted_keys: BTreeMap<String, VerifyingKey>,
}

impl PayloadVerifier {
    /// Creates a verifier from a non-empty, duplicate-free testkit keyring.
    pub fn new(
        trusted_keys: impl IntoIterator<Item = (String, VerifyingKey)>,
    ) -> Result<Self, PayloadError> {
        let mut keys = BTreeMap::new();
        for (key_id, key) in trusted_keys {
            if !valid_identifier(&key_id, 64) || keys.insert(key_id, key).is_some() {
                return Err(PayloadError::InvalidKeyring);
            }
        }
        if keys.is_empty() {
            return Err(PayloadError::InvalidKeyring);
        }
        Ok(Self { trusted_keys: keys })
    }

    /// Verifies the pinned-key signature after the streamed payload hash matches.
    pub fn verify_signature(
        &self,
        job: &ValidatedJob,
        streamed_sha256: &VerifiedPayloadDigest,
    ) -> Result<(), PayloadError> {
        if streamed_sha256.as_bytes() != &job.payload_sha256 {
            return Err(PayloadError::HashMismatch);
        }
        let key_id = job
            .spec
            .payload
            .signing_key_id
            .as_deref()
            .ok_or(PayloadError::SignatureMissing)?;
        let signature_bytes = job
            .spec
            .payload
            .signature
            .as_deref()
            .ok_or(PayloadError::SignatureMissing)?;
        let key = self
            .trusted_keys
            .get(key_id)
            .ok_or(PayloadError::UntrustedKey)?;
        let signature =
            Signature::from_slice(signature_bytes).map_err(|_| PayloadError::InvalidSignature)?;
        let manifest_hash = canonical_manifest_sha256(&job.spec.run_manifest)?;
        let message = payload_signature_message(key_id, &job.payload_sha256, &manifest_hash)?;
        key.verify(&message, &signature)
            .map_err(|_| PayloadError::InvalidSignature)
    }
}

/// Incremental whole-payload SHA-256 and exact-size verifier.
pub struct PayloadStreamVerifier {
    expected_size: u64,
    expected_sha256: [u8; 32],
    received_size: u64,
    received_chunks: u32,
    hasher: Sha256,
}

/// Opaque proof that the streamed bytes matched the validated size and digest.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct VerifiedPayloadDigest([u8; 32]);

impl VerifiedPayloadDigest {
    /// Returns the verified raw SHA-256 digest.
    pub const fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }
}

impl PayloadStreamVerifier {
    /// Creates a bounded verifier from an already validated job.
    pub fn new(job: &ValidatedJob) -> Self {
        Self {
            expected_size: job.spec.payload.size_bytes,
            expected_sha256: job.payload_sha256,
            received_size: 0,
            received_chunks: 0,
            hasher: Sha256::new(),
        }
    }

    /// Hashes a chunk without retaining it and rejects bytes beyond the descriptor.
    pub fn update(&mut self, chunk: &[u8]) -> Result<(), PayloadError> {
        if chunk.is_empty() || chunk.len() > MAX_API_PAYLOAD_CHUNK_BYTES {
            return Err(PayloadError::InvalidChunk);
        }
        let next_chunks = self
            .received_chunks
            .checked_add(1)
            .ok_or(PayloadError::InvalidChunk)?;
        if next_chunks > MAX_API_PAYLOAD_CHUNKS {
            return Err(PayloadError::InvalidChunk);
        }
        let chunk_size = u64::try_from(chunk.len()).map_err(|_| PayloadError::SizeMismatch)?;
        let next_size = self
            .received_size
            .checked_add(chunk_size)
            .ok_or(PayloadError::SizeMismatch)?;
        if next_size > self.expected_size {
            return Err(PayloadError::SizeMismatch);
        }
        self.hasher.update(chunk);
        self.received_size = next_size;
        self.received_chunks = next_chunks;
        Ok(())
    }

    /// Checks exact size and hash, returning the verified raw digest.
    pub fn finish(self) -> Result<VerifiedPayloadDigest, PayloadError> {
        if self.received_size != self.expected_size {
            return Err(PayloadError::SizeMismatch);
        }
        let digest: [u8; 32] = self.hasher.finalize().into();
        if digest != self.expected_sha256 {
            return Err(PayloadError::HashMismatch);
        }
        Ok(VerifiedPayloadDigest(digest))
    }
}

/// Payload guard failures.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Error)]
pub enum PayloadError {
    /// The testkit keyring is empty, duplicated, or malformed.
    #[error("invalid payload verification keyring")]
    InvalidKeyring,
    /// The descriptor omitted a required detached signature or key ID.
    #[error("payload signature is missing")]
    SignatureMissing,
    /// The signature key is not pinned by host policy.
    #[error("payload signing key is not trusted")]
    UntrustedKey,
    /// Signature bytes are malformed or do not verify.
    #[error("payload signature is invalid")]
    InvalidSignature,
    /// Streamed byte count differs from the declared size.
    #[error("payload size does not match the descriptor")]
    SizeMismatch,
    /// A payload chunk is empty, oversized, or exceeds the chunk-count limit.
    #[error("payload chunk violates streaming limits")]
    InvalidChunk,
    /// Streamed SHA-256 differs from the declared digest.
    #[error("payload hash does not match the descriptor")]
    HashMismatch,
    /// Canonical manifest encoding failed or exceeded its limit.
    #[error("run manifest cannot be canonicalized")]
    InvalidManifest,
}

fn validate_config(config: &HostPolicyConfig) -> Result<(), PolicyError> {
    if config.schema_version != POLICY_SCHEMA_VERSION
        || config.max_vms == 0
        || config.max_vms > MAX_VMS
        || !valid_absolute_host_path(&config.image_registry_dir)
        || !valid_absolute_host_path(&config.job_root)
        || !valid_absolute_host_path(&config.results_root)
        || !range_fits(config.uid_range, config.max_vms)
        || !range_fits(config.gid_range, config.max_vms)
        || !valid_profile_limits(config.profile_limits)
        || !valid_evidence_limits(config.evidence_limits)
        || config.environment_allowlist.len() > MAX_ENVIRONMENT
    {
        return Err(PolicyError::InvalidConfiguration);
    }
    let mut environment_names = BTreeSet::new();
    if config
        .environment_allowlist
        .iter()
        .any(|name| !valid_environment_name(name) || !environment_names.insert(name))
    {
        return Err(PolicyError::InvalidConfiguration);
    }
    if config.network_profiles.is_empty()
        || config
            .network_profiles
            .iter()
            .any(|(name, profile)| !valid_identifier(name, 64) || !valid_sinkhole(profile))
    {
        return Err(PolicyError::InvalidConfiguration);
    }
    Ok(())
}

fn validate_job(config: &HostPolicyConfig, spec: &RunnerJobSpec) -> Result<(), PolicyError> {
    let payload_limit = u64::from(spec.profile.writable_disk_mib)
        .checked_mul(1_048_576)
        .ok_or(PolicyError::InvalidJob)?;
    if spec.job_id.is_nil()
        || !valid_identifier(&spec.image_id, 128)
        || !config.network_profiles.contains_key(&spec.network_profile)
        || !profile_within(spec.profile, config.profile_limits)
        || !evidence_within(spec.evidence_limits, config.evidence_limits)
        || spec.payload.size_bytes == 0
        || spec.payload.size_bytes > MAX_PAYLOAD_BYTES
        || spec.payload.size_bytes > payload_limit
        || parse_sha256(&spec.payload.sha256).is_none()
        || spec
            .run_manifest
            .validate(&config.environment_allowlist)
            .is_err()
        || spec
            .payload
            .signing_key_id
            .as_deref()
            .is_none_or(|key_id| !valid_identifier(key_id, 64))
        || spec
            .payload
            .signature
            .as_deref()
            .is_none_or(|signature| signature.len() != 64)
    {
        return Err(PolicyError::InvalidJob);
    }
    Ok(())
}

fn valid_profile_limits(limits: ProfileLimits) -> bool {
    limits.max_vcpus > 0
        && limits.max_vcpus <= MAX_VCPUS
        && limits.max_memory_mib >= 128
        && limits.max_memory_mib <= MAX_MEMORY_MIB
        && limits.max_disk_mib >= 64
        && limits.max_disk_mib <= MAX_DISK_MIB
        && limits.max_wall_clock_seconds > 0
        && limits.max_wall_clock_seconds <= MAX_WALL_SECONDS
        && limits.max_processes > 0
}

fn valid_evidence_limits(limits: EvidenceLimits) -> bool {
    limits.event_bytes > 0
        && limits.console_bytes > 0
        && limits.capture_bytes > 0
        && limits.diff_bytes > 0
}

fn profile_within(request: ResourceProfile, maximum: ProfileLimits) -> bool {
    request.vcpus > 0
        && request.vcpus <= maximum.max_vcpus
        && request.memory_mib >= 128
        && request.memory_mib <= maximum.max_memory_mib
        && request.writable_disk_mib >= 64
        && request.writable_disk_mib <= maximum.max_disk_mib
        && request.wall_clock_seconds > 0
        && request.wall_clock_seconds <= maximum.max_wall_clock_seconds
        && request.max_processes > 0
        && request.max_processes <= maximum.max_processes
}

fn evidence_within(request: EvidenceLimits, maximum: EvidenceLimits) -> bool {
    request.event_bytes <= maximum.event_bytes
        && request.console_bytes <= maximum.console_bytes
        && request.capture_bytes <= maximum.capture_bytes
        && request.diff_bytes <= maximum.diff_bytes
}

fn range_fits(range: NumericRange, slots: u32) -> bool {
    range.first > 0
        && range.last >= range.first
        && range
            .last
            .checked_sub(range.first)
            .and_then(|distance| distance.checked_add(1))
            .is_some_and(|count| count >= slots)
}

fn valid_sinkhole(profile: &SinkholeProfile) -> bool {
    let Ok(address) = profile.address.parse::<IpAddr>() else {
        return false;
    };
    let routable_unicast = !address.is_unspecified()
        && !address.is_loopback()
        && !address.is_multicast()
        && match address {
            IpAddr::V4(value) => {
                value.is_private()
                    && !value.is_link_local()
                    && value.octets() != [255, 255, 255, 255]
            }
            IpAddr::V6(value) => value.is_unique_local() && !value.is_unicast_link_local(),
        };
    routable_unicast
        && !profile.ports.is_empty()
        && profile.ports.iter().all(|port| *port > 0)
        && profile.ports.iter().collect::<BTreeSet<_>>().len() == profile.ports.len()
}

fn valid_absolute_host_path(path: &str) -> bool {
    path.starts_with('/')
        && path.len() > 1
        && !path.contains('\\')
        && !path.chars().any(char::is_control)
        && path
            .split('/')
            .skip(1)
            .all(|part| !part.is_empty() && part != "." && part != "..")
}

fn valid_manifest(manifest: &RunManifest, allowed_environment: &[String]) -> bool {
    if manifest.schema_version != 1
        || !valid_relative_path(&manifest.entrypoint, 512)
        || manifest.args.len() > MAX_ARGUMENTS
        || manifest.environment.len() > MAX_ENVIRONMENT
    {
        return false;
    }
    let args_size = manifest.args.iter().try_fold(0usize, |total, arg| {
        if arg.len() > MAX_ARGUMENT_BYTES || arg.chars().any(char::is_control) {
            return None;
        }
        total.checked_add(arg.len())
    });
    if args_size.is_none_or(|size| size > MAX_MANIFEST_BYTES) {
        return false;
    }
    if manifest
        .working_directory
        .as_deref()
        .is_some_and(|path| !valid_relative_path(path, 512))
    {
        return false;
    }
    let mut previous_name: Option<&str> = None;
    for variable in &manifest.environment {
        if !valid_environment_name(&variable.name)
            || !allowed_environment
                .iter()
                .any(|name| name == &variable.name)
            || variable.value.len() > 1_024
            || variable.value.chars().any(char::is_control)
            || previous_name.is_some_and(|previous| previous >= variable.name.as_str())
        {
            return false;
        }
        previous_name = Some(&variable.name);
    }
    true
}

fn valid_relative_path(path: &str, max_bytes: usize) -> bool {
    !path.is_empty()
        && path.len() <= max_bytes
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

fn valid_identifier(value: &str, max_bytes: usize) -> bool {
    !value.is_empty()
        && value.len() <= max_bytes
        && value
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || b"._-".contains(&byte))
}

fn parse_sha256(value: &str) -> Option<[u8; 32]> {
    if value.len() != 64 {
        return None;
    }
    let mut bytes = [0u8; 32];
    let mut input = value.bytes();
    for byte in &mut bytes {
        let high = input.next().and_then(hex_nibble)?;
        let low = input.next().and_then(hex_nibble)?;
        *byte = (high << 4) | low;
    }
    if input.next().is_some() {
        return None;
    }
    Some(bytes)
}

fn hex_nibble(byte: u8) -> Option<u8> {
    match byte {
        b'0'..=b'9' => byte.checked_sub(b'0'),
        b'a'..=b'f' => byte.checked_sub(b'a')?.checked_add(10),
        b'A'..=b'F' => byte.checked_sub(b'A')?.checked_add(10),
        _ => None,
    }
}

fn canonical_manifest_sha256(manifest: &RunManifest) -> Result<[u8; 32], PayloadError> {
    let value = serde_json::to_value(manifest).map_err(|_| PayloadError::InvalidManifest)?;
    let encoded = serde_json::to_vec(&value).map_err(|_| PayloadError::InvalidManifest)?;
    if encoded.len() > MAX_MANIFEST_BYTES {
        return Err(PayloadError::InvalidManifest);
    }
    Ok(Sha256::digest(encoded).into())
}

fn payload_signature_message(
    key_id: &str,
    payload_sha256: &[u8; 32],
    manifest_sha256: &[u8; 32],
) -> Result<Vec<u8>, PayloadError> {
    let key_id_length = u8::try_from(key_id.len()).map_err(|_| PayloadError::InvalidManifest)?;
    let capacity = PAYLOAD_SIGNATURE_DOMAIN
        .len()
        .checked_add(1)
        .and_then(|value| value.checked_add(key_id.len()))
        .and_then(|value| value.checked_add(64))
        .ok_or(PayloadError::InvalidManifest)?;
    let mut message = Vec::with_capacity(capacity);
    message.extend_from_slice(PAYLOAD_SIGNATURE_DOMAIN);
    message.push(key_id_length);
    message.extend_from_slice(key_id.as_bytes());
    message.extend_from_slice(payload_sha256);
    message.extend_from_slice(manifest_sha256);
    Ok(message)
}

/// Host-independent testkit signer input for verifying golden vectors.
#[cfg(test)]
fn test_signature_message(
    key_id: &str,
    payload_sha256: &[u8; 32],
    manifest_sha256: &[u8; 32],
) -> Result<Vec<u8>, PayloadError> {
    payload_signature_message(key_id, payload_sha256, manifest_sha256)
}

#[cfg(test)]
mod tests {
    use super::*;
    use ed25519_dalek::{Signer, SigningKey};
    use rand_core::OsRng;

    const CONFIG: &str = r#"
schema_version = 1
max_vms = 2
image_registry_dir = "/var/lib/techpulse/images"
job_root = "/var/lib/techpulse/jobs"
results_root = "/var/lib/techpulse/results"
environment_allowlist = ["LANG", "TZ"]

[profile_limits]
max_vcpus = 4
max_memory_mib = 4096
max_disk_mib = 8192
max_wall_clock_seconds = 120
max_processes = 128

[evidence_limits]
event_bytes = 1048576
console_bytes = 1048576
capture_bytes = 1048576
diff_bytes = 1048576

[uid_range]
first = 20000
last = 20001

[gid_range]
first = 30000
last = 30001

[network_profiles.default]
address = "10.77.0.1"
ports = [53, 80, 443]
"#;

    fn spec(key_id: &str, signature: Vec<u8>, payload: &[u8]) -> RunnerJobSpec {
        RunnerJobSpec {
            job_id: Uuid::from_u128(1),
            profile: ResourceProfile {
                vcpus: 1,
                memory_mib: 512,
                writable_disk_mib: 256,
                wall_clock_seconds: 30,
                max_processes: 32,
            },
            image_id: "linux-test-v1".to_owned(),
            run_manifest: RunManifest {
                schema_version: 1,
                entrypoint: "bin/simulator".to_owned(),
                args: vec!["--fixture".to_owned()],
                environment: vec![EnvironmentVariable {
                    name: "LANG".to_owned(),
                    value: "C".to_owned(),
                }],
                working_directory: None,
            },
            payload: PayloadDescriptor {
                size_bytes: u64::try_from(payload.len()).unwrap_or(0),
                sha256: format!("{:x}", Sha256::digest(payload)),
                signing_key_id: Some(key_id.to_owned()),
                signature: Some(signature),
            },
            network_profile: "default".to_owned(),
            evidence_limits: EvidenceLimits {
                event_bytes: 4096,
                console_bytes: 4096,
                capture_bytes: 4096,
                diff_bytes: 4096,
            },
        }
    }

    #[test]
    fn lifecycle_requires_verified_teardown_before_completion() {
        let mut state = RunnerStateMachine::accepted();
        for next in [
            RunnerState::Preparing,
            RunnerState::Booting,
            RunnerState::AgentReady,
            RunnerState::Injecting,
            RunnerState::Running,
        ] {
            assert!(state.advance(next).is_ok());
        }
        assert_eq!(
            state.advance(RunnerState::Collecting),
            Err(StateError::GuestExitRequired)
        );
        assert!(state.observe_guest_exit().is_ok());
        assert!(state.advance(RunnerState::Collecting).is_ok());
        assert!(state.begin_teardown(TeardownDisposition::Completed).is_ok());
        assert_eq!(state.state(), RunnerState::TearingDown);
        assert!(state.finish_teardown(false).is_ok());
        assert_eq!(state.state(), RunnerState::Failed);

        let mut premature = RunnerStateMachine::accepted();
        assert_eq!(
            premature.begin_teardown(TeardownDisposition::Completed),
            Err(StateError::CompletionNotProven)
        );
    }

    #[test]
    fn host_policy_is_strict_and_rejects_production_mode() {
        assert!(HostPolicy::parse_toml(CONFIG).is_ok());
        assert!(HostPolicy::parse_toml(&format!("{CONFIG}\nunknown = true\n")).is_err());
        let public_sinkhole = CONFIG.replace("10.77.0.1", "8.8.8.8");
        assert_eq!(
            HostPolicy::parse_toml(&public_sinkhole).err(),
            Some(PolicyError::InvalidConfiguration)
        );
        let production = CONFIG.replace(
            "schema_version = 1",
            "schema_version = 1\nmode = \"production\"",
        );
        assert_eq!(
            HostPolicy::parse_toml(&production).err(),
            Some(PolicyError::ProductionAuthorizationUnavailable)
        );
    }

    #[test]
    fn slots_are_bounded_and_never_derive_from_job_ids() {
        let allocator = SlotAllocator::new(1);
        assert!(allocator.is_ok());
        if let Ok(mut allocator) = allocator {
            let first = allocator.allocate();
            assert_eq!(first.map(SlotId::number), Some(0));
            assert!(allocator.allocate().is_none());
            if let Some(slot) = first {
                assert!(allocator.release(slot).is_ok());
                assert!(allocator.release(slot).is_err());
            }
        }
    }

    #[test]
    fn simulator_signature_binds_the_payload_and_canonical_manifest() {
        let signing_key = SigningKey::generate(&mut OsRng);
        let payload = b"benign signed simulator bytes";
        let manifest = RunManifest {
            schema_version: 1,
            entrypoint: "bin/simulator".to_owned(),
            args: vec!["--fixture".to_owned()],
            environment: vec![EnvironmentVariable {
                name: "LANG".to_owned(),
                value: "C".to_owned(),
            }],
            working_directory: None,
        };
        let payload_hash: [u8; 32] = Sha256::digest(payload).into();
        let manifest_hash = canonical_manifest_sha256(&manifest);
        assert!(manifest_hash.is_ok());
        if let Ok(manifest_hash) = manifest_hash {
            let key_id = "ephemeral-test-key";
            let message = test_signature_message(key_id, &payload_hash, &manifest_hash);
            assert!(message.is_ok());
            if let Ok(message) = message {
                let signature = signing_key.sign(&message).to_bytes().to_vec();
                let verified_spec = spec(key_id, signature, payload);
                let policy = HostPolicy::parse_toml(CONFIG);
                assert!(policy.is_ok());
                if let Ok(policy) = policy {
                    let job = policy.validate_job(verified_spec);
                    assert!(job.is_ok());
                    if let Ok(job) = job {
                        let verifier = PayloadVerifier::new([(
                            key_id.to_owned(),
                            VerifyingKey::from(&signing_key),
                        )]);
                        assert!(verifier.is_ok());
                        if let Ok(verifier) = verifier {
                            let mut stream = PayloadStreamVerifier::new(&job);
                            assert!(stream.update(b"benign signed").is_ok());
                            assert!(stream.update(b" simulator bytes").is_ok());
                            let digest = stream.finish();
                            assert_eq!(digest.map(|digest| *digest.as_bytes()), Ok(payload_hash));
                            if let Ok(digest) = digest {
                                assert!(verifier.verify_signature(&job, &digest).is_ok());
                                let wrong_digest = VerifiedPayloadDigest([0u8; 32]);
                                assert_eq!(
                                    verifier.verify_signature(&job, &wrong_digest),
                                    Err(PayloadError::HashMismatch)
                                );
                            }
                        }
                    }
                }
            }
        }
    }

    #[test]
    fn simulator_signature_rejects_manifest_tampering() {
        let signing_key = SigningKey::generate(&mut OsRng);
        let payload = b"benign signed simulator bytes";
        let key_id = "ephemeral-test-key";
        let payload_hash: [u8; 32] = Sha256::digest(payload).into();
        let original_manifest = spec(key_id, Vec::new(), payload).run_manifest;
        let manifest_hash = canonical_manifest_sha256(&original_manifest);
        assert!(manifest_hash.is_ok());
        if let Ok(manifest_hash) = manifest_hash {
            let message = test_signature_message(key_id, &payload_hash, &manifest_hash);
            assert!(message.is_ok());
            if let Ok(message) = message {
                let signature = signing_key.sign(&message).to_bytes().to_vec();
                let policy = HostPolicy::parse_toml(CONFIG);
                assert!(policy.is_ok());
                if let Ok(policy) = policy {
                    let job = policy.validate_job(spec(key_id, signature.clone(), payload));
                    assert!(job.is_ok());
                    let mut tampered_spec = spec(key_id, signature, payload);
                    tampered_spec.run_manifest.entrypoint = "bin/other".to_owned();
                    let tampered_job = policy.validate_job(tampered_spec);
                    assert!(tampered_job.is_ok());
                    if let (Ok(job), Ok(tampered_job)) = (job, tampered_job) {
                        let verifier = PayloadVerifier::new([(
                            key_id.to_owned(),
                            VerifyingKey::from(&signing_key),
                        )]);
                        assert!(verifier.is_ok());
                        if let Ok(verifier) = verifier {
                            let mut stream = PayloadStreamVerifier::new(&job);
                            assert!(stream.update(payload).is_ok());
                            let digest = stream.finish();
                            assert!(digest.is_ok());
                            if let Ok(digest) = digest {
                                assert_eq!(
                                    verifier.verify_signature(&tampered_job, &digest),
                                    Err(PayloadError::InvalidSignature)
                                );
                            }
                        }
                    }
                }
            }
        }
    }

    #[test]
    fn payload_stream_rejects_size_and_hash_mismatches() {
        let payload = b"fixture";
        let job = HostPolicy::parse_toml(CONFIG)
            .and_then(|policy| policy.validate_job(spec("test-key", vec![0; 64], payload)));
        assert!(job.is_ok());
        if let Ok(job) = job {
            let mut too_many = PayloadStreamVerifier::new(&job);
            assert_eq!(
                too_many.update(b"fixture!"),
                Err(PayloadError::SizeMismatch)
            );

            let mut empty_chunk = PayloadStreamVerifier::new(&job);
            assert_eq!(empty_chunk.update(&[]), Err(PayloadError::InvalidChunk));
            let mut oversized_chunk = PayloadStreamVerifier::new(&job);
            assert_eq!(
                oversized_chunk.update(&vec![0; MAX_API_PAYLOAD_CHUNK_BYTES + 1]),
                Err(PayloadError::InvalidChunk)
            );

            let mut too_few = PayloadStreamVerifier::new(&job);
            assert!(too_few.update(b"fix").is_ok());
            assert_eq!(too_few.finish(), Err(PayloadError::SizeMismatch));

            let mut wrong_hash = PayloadStreamVerifier::new(&job);
            assert!(wrong_hash.update(b"fixxure").is_ok());
            assert_eq!(wrong_hash.finish(), Err(PayloadError::HashMismatch));
        }
    }

    #[test]
    fn manifest_paths_environment_and_profile_limits_fail_closed() {
        let policy = HostPolicy::parse_toml(CONFIG);
        assert!(policy.is_ok());
        if let Ok(policy) = policy {
            let payload = b"fixture";
            let mut invalid = spec("test-key", vec![0; 64], payload);
            invalid.run_manifest.entrypoint = "../outside".to_owned();
            assert_eq!(policy.validate_job(invalid), Err(PolicyError::InvalidJob));

            let mut invalid = spec("test-key", vec![0; 64], payload);
            let environment = invalid.run_manifest.environment.first_mut();
            assert!(environment.is_some());
            if let Some(environment) = environment {
                environment.name = "PATH".to_owned();
            }
            assert_eq!(policy.validate_job(invalid), Err(PolicyError::InvalidJob));

            let mut invalid = spec("test-key", vec![0; 64], payload);
            invalid.profile.vcpus = 5;
            assert_eq!(policy.validate_job(invalid), Err(PolicyError::InvalidJob));
        }
    }
}
