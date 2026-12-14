#![forbid(unsafe_code)]
#![deny(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

use async_trait::async_trait;
use sha2::{Digest, Sha256};
use std::fmt;
use std::time::Duration;
use thiserror::Error;
use uuid::Uuid;

pub const MAX_EVENT_NAME_BYTES: usize = 128;
pub const MAX_EVENT_PATH_BYTES: usize = 1_024;
pub const MAX_EVENT_SOURCE_BYTES: usize = 16_384;
pub const MAX_TELEMETRY_EVENTS: usize = 10_000;
pub const MAX_OBJECT_KEY_BYTES: usize = 1_024;
pub const MAX_WALL_TIME_MS: u64 = 300_000;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum JobState {
    Received,
    Validating,
    Queued,
    Provisioning,
    Injecting,
    Executing,
    Collecting,
    Analyzing,
    Reporting,
    Completed,
    Rejected,
    Failed,
    TimedOut,
    Cancelled,
}

impl JobState {
    pub fn transition(self, next: Self) -> Result<Self, StateTransitionError> {
        let allowed = match self {
            Self::Received => matches!(next, Self::Validating | Self::Rejected | Self::Failed),
            Self::Validating => matches!(next, Self::Queued | Self::Rejected | Self::Failed),
            Self::Queued => matches!(
                next,
                Self::Provisioning | Self::Cancelled | Self::Failed | Self::TimedOut
            ),
            Self::Provisioning => matches!(
                next,
                Self::Injecting | Self::TimedOut | Self::Failed | Self::Cancelled
            ),
            Self::Injecting => matches!(
                next,
                Self::Executing | Self::TimedOut | Self::Failed | Self::Cancelled
            ),
            Self::Executing => matches!(
                next,
                Self::Collecting | Self::TimedOut | Self::Failed | Self::Cancelled
            ),
            Self::Collecting => matches!(
                next,
                Self::Analyzing | Self::TimedOut | Self::Failed | Self::Cancelled
            ),
            Self::Analyzing => matches!(
                next,
                Self::Reporting | Self::TimedOut | Self::Failed | Self::Cancelled
            ),
            Self::Reporting => matches!(next, Self::Failed | Self::Cancelled),
            Self::Completed | Self::Rejected | Self::Failed | Self::TimedOut | Self::Cancelled => {
                false
            }
        };
        if allowed {
            Ok(next)
        } else {
            Err(StateTransitionError {
                from: self,
                to: next,
            })
        }
    }
    pub fn is_terminal(self) -> bool {
        matches!(
            self,
            Self::Completed | Self::Rejected | Self::Failed | Self::TimedOut | Self::Cancelled
        )
    }

    pub fn max_duration(self) -> Duration {
        match self {
            Self::Received => Duration::from_secs(5),
            Self::Validating => Duration::from_secs(30),
            Self::Queued => Duration::from_secs(120),
            Self::Provisioning => Duration::from_secs(60),
            Self::Injecting => Duration::from_secs(15),
            Self::Executing => Duration::from_secs(120),
            Self::Collecting => Duration::from_secs(60),
            Self::Analyzing => Duration::from_secs(120),
            Self::Reporting => Duration::from_secs(30),
            Self::Completed | Self::Rejected | Self::Failed | Self::TimedOut | Self::Cancelled => {
                Duration::ZERO
            }
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Error)]
#[error("illegal scanner job transition from {from:?} to {to:?}")]
pub struct StateTransitionError {
    pub from: JobState,
    pub to: JobState,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct JobStateMachine {
    state: JobState,
    verdict: Option<ScanVerdict>,
}

impl JobStateMachine {
    pub const fn received() -> Self {
        Self {
            state: JobState::Received,
            verdict: None,
        }
    }

    pub const fn state(&self) -> JobState {
        self.state
    }

    pub const fn verdict(&self) -> Option<ScanVerdict> {
        self.verdict
    }

    pub fn advance(&mut self, next: JobState) -> Result<(), JobStateError> {
        if next == JobState::Completed {
            return Err(JobStateError::VerdictRequired);
        }
        self.state = self.state.transition(next)?;
        self.verdict = None;
        Ok(())
    }

    pub fn complete(&mut self, verdict: ScanVerdict) -> Result<(), JobStateError> {
        if self.state != JobState::Reporting {
            return Err(StateTransitionError {
                from: self.state,
                to: JobState::Completed,
            }
            .into());
        }
        self.state = JobState::Completed;
        self.verdict = Some(verdict);
        Ok(())
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Error)]
pub enum JobStateError {
    #[error("a verdict is required to complete a scan job")]
    VerdictRequired,
    #[error(transparent)]
    Transition(#[from] StateTransitionError),
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ScanVerdict {
    Safe,
    Suspicious,
    Malicious,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum EventKind {
    Syscall,
    FileChange,
    Process,
    NetworkAttempt,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct SyscallEvent {
    monotonic_ns: u64,
    process_id: u32,
    parent_process_id: u32,
    kind: EventKind,
    name: BoundedText,
    path: Option<BoundedText>,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct BoundedText {
    preview: String,
    sha256: String,
    truncated: bool,
}

impl BoundedText {
    fn new(full_value: &str, preview_value: &str, max_bytes: usize) -> Result<Self, EventError> {
        if full_value.is_empty()
            || full_value.len() > MAX_EVENT_SOURCE_BYTES
            || preview_value.is_empty()
            || preview_value.len() > MAX_EVENT_SOURCE_BYTES
        {
            return Err(EventError::InvalidField);
        }
        let mut preview = String::new();
        let mut truncated = false;
        for character in preview_value.chars() {
            let escaped = if character.is_control() {
                format!("\\u{{{:x}}}", u32::from(character))
            } else {
                character.to_string()
            };
            if preview.len().saturating_add(escaped.len()) > max_bytes {
                truncated = true;
                break;
            }
            preview.push_str(&escaped);
        }
        if preview.is_empty() {
            return Err(EventError::InvalidField);
        }
        Ok(Self {
            preview,
            sha256: format!("{:x}", Sha256::digest(full_value.as_bytes())),
            truncated,
        })
    }

    pub fn preview(&self) -> &str {
        &self.preview
    }

    pub fn sha256(&self) -> &str {
        &self.sha256
    }

    pub const fn truncated(&self) -> bool {
        self.truncated
    }
}

impl SyscallEvent {
    pub fn new(
        monotonic_ns: u64,
        process_id: u32,
        kind: EventKind,
        name: String,
    ) -> Result<Self, EventError> {
        Self::new_with_details(monotonic_ns, process_id, 0, kind, name, None)
    }

    pub fn new_with_details(
        monotonic_ns: u64,
        process_id: u32,
        parent_process_id: u32,
        kind: EventKind,
        name: String,
        path: Option<String>,
    ) -> Result<Self, EventError> {
        if monotonic_ns == 0 || process_id == 0 {
            return Err(EventError::InvalidField);
        }
        let bounded_name = BoundedText::new(&name, &name, MAX_EVENT_NAME_BYTES)?;
        let bounded_path = path
            .map(|path| {
                let normalized = normalize_guest_path(&path)?;
                BoundedText::new(&normalized, &normalized, MAX_EVENT_PATH_BYTES)
            })
            .transpose()?;
        Ok(Self {
            monotonic_ns,
            process_id,
            parent_process_id,
            kind,
            name: bounded_name,
            path: bounded_path,
        })
    }

    pub fn monotonic_ns(&self) -> u64 {
        self.monotonic_ns
    }

    pub fn process_id(&self) -> u32 {
        self.process_id
    }

    pub fn parent_process_id(&self) -> u32 {
        self.parent_process_id
    }

    pub fn kind(&self) -> EventKind {
        self.kind
    }

    pub fn name(&self) -> &str {
        self.name.preview()
    }

    pub fn name_sha256(&self) -> &str {
        self.name.sha256()
    }

    pub const fn name_truncated(&self) -> bool {
        self.name.truncated()
    }

    pub fn path(&self) -> Option<&str> {
        self.path.as_ref().map(BoundedText::preview)
    }

    pub fn path_sha256(&self) -> Option<&str> {
        self.path.as_ref().map(BoundedText::sha256)
    }

    pub const fn path_truncated(&self) -> Option<bool> {
        match &self.path {
            Some(path) => Some(path.truncated()),
            None => None,
        }
    }
}

fn normalize_guest_path(path: &str) -> Result<String, EventError> {
    if path.is_empty() || path.len() > MAX_EVENT_SOURCE_BYTES {
        return Err(EventError::InvalidField);
    }
    let absolute = path.starts_with('/');
    let mut components = Vec::new();
    for component in path.split('/') {
        if component.is_empty() || component == "." {
            continue;
        }
        if component == ".." {
            return Err(EventError::PathTraversal);
        }
        components.push(component);
    }
    let joined = components.join("/");
    let normalized = if absolute {
        format!("/{joined}")
    } else {
        joined
    };
    if normalized.is_empty() {
        return Err(EventError::InvalidField);
    }
    Ok(normalized)
}

#[derive(Debug, Eq, PartialEq, Error)]
pub enum EventError {
    #[error("invalid syscall event field")]
    InvalidField,
    #[error("guest path contains a parent-directory component")]
    PathTraversal,
}

#[derive(Clone, Debug)]
pub struct SandboxSpec {
    job_id: Uuid,
    object_key: String,
    expected_sha256: String,
    max_wall_time_ms: u64,
    max_processes: u32,
}

impl SandboxSpec {
    pub fn new(
        job_id: Uuid,
        object_key: String,
        expected_sha256: String,
        max_wall_time_ms: u64,
        max_processes: u32,
    ) -> Result<Self, SandboxSpecError> {
        if !valid_object_key(&object_key)
            || !is_sha256(&expected_sha256)
            || max_wall_time_ms == 0
            || max_wall_time_ms > MAX_WALL_TIME_MS
            || max_processes == 0
        {
            return Err(SandboxSpecError::InvalidField);
        }
        Ok(Self {
            job_id,
            object_key,
            expected_sha256: expected_sha256.to_ascii_lowercase(),
            max_wall_time_ms,
            max_processes,
        })
    }

    pub const fn job_id(&self) -> Uuid {
        self.job_id
    }

    pub fn object_key(&self) -> &str {
        &self.object_key
    }

    pub fn expected_sha256(&self) -> &str {
        &self.expected_sha256
    }

    pub const fn max_wall_time_ms(&self) -> u64 {
        self.max_wall_time_ms
    }

    pub const fn max_processes(&self) -> u32 {
        self.max_processes
    }
}

fn valid_object_key(key: &str) -> bool {
    !key.is_empty()
        && key.len() <= MAX_OBJECT_KEY_BYTES
        && !key.starts_with('/')
        && !key.contains('\\')
        && key
            .split('/')
            .all(|part| !part.is_empty() && part != "." && part != "..")
        && key
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || b"/_:.=-".contains(&byte))
}

fn is_sha256(value: &str) -> bool {
    value.len() == 64 && value.bytes().all(|byte| byte.is_ascii_hexdigit())
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Error)]
pub enum SandboxSpecError {
    #[error("invalid sandbox specification")]
    InvalidField,
}

#[derive(Clone, Debug, Default)]
pub struct Telemetry {
    events: Vec<SyscallEvent>,
    events_dropped: u64,
    guest_silent: bool,
}

impl Telemetry {
    pub fn new(
        events: Vec<SyscallEvent>,
        events_dropped: u64,
        guest_silent: bool,
    ) -> Result<Self, TelemetryError> {
        if events.len() > MAX_TELEMETRY_EVENTS {
            return Err(TelemetryError::TooManyEvents);
        }
        if events
            .iter()
            .zip(events.iter().skip(1))
            .any(|(previous, current)| previous.monotonic_ns > current.monotonic_ns)
        {
            return Err(TelemetryError::NonMonotonicEvents);
        }
        Ok(Self {
            events,
            events_dropped,
            guest_silent,
        })
    }

    pub fn events(&self) -> &[SyscallEvent] {
        &self.events
    }

    pub const fn events_dropped(&self) -> u64 {
        self.events_dropped
    }

    pub const fn guest_silent(&self) -> bool {
        self.guest_silent
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Error)]
pub enum TelemetryError {
    #[error("telemetry event limit exceeded")]
    TooManyEvents,
    #[error("telemetry events are not in monotonic timestamp order")]
    NonMonotonicEvents,
}

#[derive(Debug, Error)]
pub enum SandboxError {
    #[error("sandbox operation failed: {0}")]
    Operation(String),
    #[error("sandbox timed out")]
    TimedOut,
}

#[async_trait]
pub trait Sandbox: Send {
    async fn inject(&mut self, spec: &SandboxSpec) -> Result<(), SandboxError>;
    async fn execute(&mut self) -> Result<(), SandboxError>;
    async fn collect(&mut self) -> Result<Telemetry, SandboxError>;
    async fn destroy(&mut self) -> Result<(), SandboxError>;
    /// Performs idempotent cleanup that is safe during cancellation or unwinding.
    fn cleanup_now(&mut self);
}

#[async_trait]
pub trait SandboxFactory: Send + Sync {
    async fn provision(&self, spec: SandboxSpec) -> Result<Box<dyn Sandbox>, SandboxError>;
    /// Releases any partially provisioned resources after cancellation or failure.
    fn cleanup_provisioning_now(&self, job_id: Uuid) -> Result<(), SandboxError>;
}

#[derive(Debug, Error)]
pub enum EngineError {
    #[error("sandbox error: {0}")]
    Sandbox(#[from] SandboxError),
    #[error("invalid transition: {0}")]
    Transition(#[from] StateTransitionError),
    #[error("report unavailable")]
    ReportUnavailable,
    #[error("scan timed out")]
    TimedOut,
    #[error("sandbox operation panicked")]
    Panicked,
    #[error("scan failed ({primary}) and sandbox cleanup failed ({cleanup})")]
    CleanupFailed { primary: String, cleanup: String },
}

impl fmt::Display for EventKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "{}",
            match self {
                Self::Syscall => "syscall",
                Self::FileChange => "file_change",
                Self::Process => "process",
                Self::NetworkAttempt => "network_attempt",
            }
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn accepts_only_forward_pipeline_transitions() {
        assert_eq!(
            JobState::Received.transition(JobState::Validating),
            Ok(JobState::Validating)
        );
        assert!(JobState::Completed.transition(JobState::Received).is_err());
        assert!(
            JobState::Validating
                .transition(JobState::Completed)
                .is_err()
        );
    }

    #[test]
    fn terminal_transitions_and_completion_verdict_are_enforced() {
        assert!(JobState::Collecting.transition(JobState::Cancelled).is_ok());
        assert!(JobState::Completed.transition(JobState::Failed).is_err());
        assert!(JobState::Reporting.transition(JobState::Completed).is_err());
        let mut machine = JobStateMachine::received();
        assert_eq!(
            machine.advance(JobState::Completed),
            Err(JobStateError::VerdictRequired)
        );
        for state in [
            JobState::Validating,
            JobState::Queued,
            JobState::Provisioning,
            JobState::Injecting,
            JobState::Executing,
            JobState::Collecting,
            JobState::Analyzing,
            JobState::Reporting,
        ] {
            assert!(machine.advance(state).is_ok());
        }
        assert!(machine.complete(ScanVerdict::Safe).is_ok());
        assert_eq!(machine.verdict(), Some(ScanVerdict::Safe));
    }

    #[test]
    fn every_job_state_has_a_finite_deadline() {
        for state in [
            JobState::Received,
            JobState::Validating,
            JobState::Queued,
            JobState::Provisioning,
            JobState::Injecting,
            JobState::Executing,
            JobState::Collecting,
            JobState::Analyzing,
            JobState::Reporting,
            JobState::Completed,
            JobState::Rejected,
            JobState::Failed,
            JobState::TimedOut,
            JobState::Cancelled,
        ] {
            assert!(state.max_duration() <= Duration::from_secs(120));
        }
    }
    #[test]
    fn validates_event_fields() {
        assert!(SyscallEvent::new(0, 1, EventKind::Syscall, "read".into()).is_err());
        assert!(SyscallEvent::new(1, 1, EventKind::Syscall, "read".into()).is_ok());
    }

    #[test]
    fn bounds_event_text_and_hashes_full_values() {
        let name = "x".repeat(MAX_EVENT_NAME_BYTES.saturating_add(10));
        let event = SyscallEvent::new(1, 1, EventKind::Syscall, name.clone());
        assert!(event.is_ok());
        if let Ok(event) = event {
            assert_eq!(event.name().len(), MAX_EVENT_NAME_BYTES);
            assert!(event.name_truncated());
            assert_eq!(
                event.name_sha256(),
                format!("{:x}", Sha256::digest(name.as_bytes()))
            );
        }
    }

    #[test]
    fn normalizes_paths_and_rejects_parent_components() {
        let event = SyscallEvent::new_with_details(
            1,
            2,
            1,
            EventKind::FileChange,
            "write".to_owned(),
            Some("/var/./log//syslog".to_owned()),
        );
        assert!(event.is_ok());
        if let Ok(event) = event {
            assert_eq!(event.path(), Some("/var/log/syslog"));
        }
        assert_eq!(
            SyscallEvent::new_with_details(
                1,
                2,
                1,
                EventKind::FileChange,
                "write".to_owned(),
                Some("/var/log/../shadow".to_owned()),
            ),
            Err(EventError::PathTraversal)
        );
    }

    #[test]
    fn telemetry_rejects_non_monotonic_events() {
        let first = SyscallEvent::new(2, 1, EventKind::Syscall, "read".to_owned());
        let second = SyscallEvent::new(1, 1, EventKind::Syscall, "write".to_owned());
        assert!(first.is_ok());
        assert!(second.is_ok());
        if let (Ok(first), Ok(second)) = (first, second) {
            assert_eq!(
                Telemetry::new(vec![first, second], 0, false).map(|_| ()),
                Err(TelemetryError::NonMonotonicEvents)
            );
        }
    }

    #[test]
    fn rejects_invalid_object_keys_hashes_and_limits() {
        let job_id = Uuid::nil();
        assert!(
            SandboxSpec::new(
                job_id,
                "quarantine/package.bin".to_owned(),
                "a".repeat(64),
                1_000,
                8,
            )
            .is_ok()
        );
        assert!(
            SandboxSpec::new(
                job_id,
                "quarantine/../package.bin".to_owned(),
                "a".repeat(64),
                1_000,
                8,
            )
            .is_err()
        );
        assert!(
            SandboxSpec::new(
                job_id,
                "quarantine/package.bin".to_owned(),
                "z".repeat(64),
                MAX_WALL_TIME_MS.saturating_add(1),
                8,
            )
            .is_err()
        );
    }
}
