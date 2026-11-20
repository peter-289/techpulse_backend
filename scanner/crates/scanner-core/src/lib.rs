#![forbid(unsafe_code)]
#![deny(clippy::unwrap_used, clippy::expect_used, clippy::panic, clippy::indexing_slicing)]

use async_trait::async_trait;
use std::fmt;
use thiserror::Error;
use uuid::Uuid;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum JobState {
    Received, Validating, Queued, Provisioning, Injecting, Executing,
    Collecting, Analyzing, Reporting, Completed, Rejected, Failed,
    TimedOut, Cancelled,
}

impl JobState {
    pub fn transition(self, next: Self) -> Result<Self, StateTransitionError> {
        let allowed = matches!((self, next),
            (Self::Received, Self::Validating) |
            (Self::Validating, Self::Queued | Self::Rejected) |
            (Self::Queued, Self::Provisioning | Self::Cancelled | Self::Failed) |
            (Self::Provisioning, Self::Injecting | Self::TimedOut | Self::Failed | Self::Cancelled) |
            (Self::Injecting, Self::Executing | Self::TimedOut | Self::Failed | Self::Cancelled) |
            (Self::Executing, Self::Collecting | Self::TimedOut | Self::Failed | Self::Cancelled) |
            (Self::Collecting, Self::Analyzing | Self::TimedOut | Self::Failed) |
            (Self::Analyzing, Self::Reporting | Self::TimedOut | Self::Failed) |
            (Self::Reporting, Self::Completed | Self::Failed)
        );
        if allowed { Ok(next) } else { Err(StateTransitionError { from: self, to: next }) }
    }
    pub fn is_terminal(self) -> bool { matches!(self, Self::Completed | Self::Rejected | Self::Failed | Self::TimedOut | Self::Cancelled) }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Error)]
#[error("illegal scanner job transition from {from:?} to {to:?}")]
pub struct StateTransitionError { pub from: JobState, pub to: JobState }

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ScanVerdict { Safe, Suspicious, Malicious }

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum EventKind { Syscall, FileChange, Process, NetworkAttempt }

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct SyscallEvent {
    monotonic_ns: u64,
    process_id: u32,
    kind: EventKind,
    name: String,
}

impl SyscallEvent {
    pub fn new(monotonic_ns: u64, process_id: u32, kind: EventKind, name: String) -> Result<Self, EventError> {
        if monotonic_ns == 0 || process_id == 0 || name.is_empty() || name.len() > 128 {
            return Err(EventError::InvalidField);
        }
        if name.chars().any(char::is_control) { return Err(EventError::InvalidField); }
        Ok(Self { monotonic_ns, process_id, kind, name })
    }
    pub fn monotonic_ns(&self) -> u64 { self.monotonic_ns }
    pub fn process_id(&self) -> u32 { self.process_id }
    pub fn kind(&self) -> &EventKind { &self.kind }
    pub fn name(&self) -> &str { &self.name }
}

#[derive(Debug, Eq, PartialEq, Error)]
pub enum EventError { #[error("invalid syscall event field")] InvalidField }

#[derive(Clone, Debug)]
pub struct SandboxSpec { pub job_id: Uuid, pub object_key: String, pub expected_sha256: String, pub max_wall_time_ms: u64, pub max_processes: u32 }

#[derive(Clone, Debug, Default)]
pub struct Telemetry { pub events: Vec<SyscallEvent>, pub events_dropped: u64, pub guest_silent: bool }

#[derive(Debug, Error)]
pub enum SandboxError { #[error("sandbox operation failed: {0}")] Operation(String), #[error("sandbox timed out")] TimedOut }

#[async_trait]
pub trait Sandbox: Send {
    async fn inject(&mut self, spec: &SandboxSpec) -> Result<(), SandboxError>;
    async fn execute(&mut self) -> Result<(), SandboxError>;
    async fn collect(&mut self) -> Result<Telemetry, SandboxError>;
    async fn destroy(&mut self) -> Result<(), SandboxError>;
}

#[async_trait]
pub trait SandboxFactory: Send + Sync {
    async fn provision(&self, spec: SandboxSpec) -> Result<Box<dyn Sandbox>, SandboxError>;
}

#[derive(Debug, Error)]
pub enum EngineError { #[error("sandbox error: {0}")] Sandbox(#[from] SandboxError), #[error("invalid transition: {0}")] Transition(#[from] StateTransitionError), #[error("report unavailable")] ReportUnavailable }

impl fmt::Display for EventKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result { write!(f, "{}", match self { Self::Syscall => "syscall", Self::FileChange => "file_change", Self::Process => "process", Self::NetworkAttempt => "network_attempt" }) }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn accepts_only_forward_pipeline_transitions() {
        assert_eq!(JobState::Received.transition(JobState::Validating), Ok(JobState::Validating));
        assert!(JobState::Completed.transition(JobState::Received).is_err());
        assert!(JobState::Validating.transition(JobState::Completed).is_err());
    }
    #[test]
    fn validates_event_fields() {
        assert!(SyscallEvent::new(0, 1, EventKind::Syscall, "read".into()).is_err());
        assert!(SyscallEvent::new(1, 1, EventKind::Syscall, "read".into()).is_ok());
    }
}
