#![forbid(unsafe_code)]
#![deny(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

use scanner_core::{
    EventError, EventKind, MAX_TELEMETRY_EVENTS, SyscallEvent, Telemetry, TelemetryError,
};
use scanner_guest_agent::{EventBatch, GuestEvent, GuestEventKind, ProtocolError};
use std::collections::{BTreeMap, BTreeSet};
use thiserror::Error;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum EventDisposition {
    Accepted,
    Throttled,
}

pub struct TelemetryNormalizer {
    max_events: usize,
    per_kind_limit: usize,
    accepted_by_kind: [usize; 4],
    events: Vec<SyscallEvent>,
    events_dropped: u64,
    last_batch_sequence: u64,
}

impl TelemetryNormalizer {
    pub fn new(
        max_events: usize,
        per_kind_limit: usize,
        events_already_dropped: u64,
    ) -> Result<Self, TelemetryProcessingError> {
        if max_events == 0
            || max_events > MAX_TELEMETRY_EVENTS
            || per_kind_limit == 0
            || per_kind_limit > max_events
        {
            return Err(TelemetryProcessingError::InvalidBudget);
        }
        Ok(Self {
            max_events,
            per_kind_limit,
            accepted_by_kind: [0; 4],
            events: Vec::with_capacity(max_events),
            events_dropped: events_already_dropped,
            last_batch_sequence: 0,
        })
    }

    pub fn ingest_batch(
        &mut self,
        batch: &EventBatch,
    ) -> Result<Vec<EventDisposition>, TelemetryProcessingError> {
        batch.validate()?;
        let next_sequence = self
            .last_batch_sequence
            .checked_add(1)
            .ok_or(TelemetryProcessingError::InvalidBatchSequence)?;
        if batch.sequence != next_sequence {
            return Err(TelemetryProcessingError::InvalidBatchSequence);
        }

        let normalized_events = batch
            .events
            .iter()
            .map(normalize_event)
            .collect::<Result<Vec<_>, _>>()?;
        if let (Some(previous), Some(first)) = (self.events.last(), normalized_events.first()) {
            if first.monotonic_ns() < previous.monotonic_ns() {
                return Err(TelemetryProcessingError::NonMonotonicEvents);
            }
        }

        let dispositions = normalized_events
            .into_iter()
            .map(|event| self.push(event))
            .collect::<Result<Vec<_>, _>>()?;
        self.events_dropped = self.events_dropped.saturating_add(batch.events_dropped);
        self.last_batch_sequence = batch.sequence;
        Ok(dispositions)
    }

    pub fn push(
        &mut self,
        event: SyscallEvent,
    ) -> Result<EventDisposition, TelemetryProcessingError> {
        if self
            .events
            .last()
            .is_some_and(|previous| event.monotonic_ns() < previous.monotonic_ns())
        {
            return Err(TelemetryProcessingError::NonMonotonicEvents);
        }
        let total_limit_reached = self.events.len() >= self.max_events;
        let [syscalls, file_changes, processes, network_attempts] = &mut self.accepted_by_kind;
        let count = match event.kind() {
            EventKind::Syscall => syscalls,
            EventKind::FileChange => file_changes,
            EventKind::Process => processes,
            EventKind::NetworkAttempt => network_attempts,
        };
        if total_limit_reached || *count >= self.per_kind_limit {
            self.events_dropped = self.events_dropped.saturating_add(1);
            return Ok(EventDisposition::Throttled);
        }
        *count = count.saturating_add(1);
        self.events.push(event);
        Ok(EventDisposition::Accepted)
    }

    pub fn finish(self, guest_silent: bool) -> Result<Telemetry, TelemetryError> {
        Telemetry::new(self.events, self.events_dropped, guest_silent)
    }
}

fn normalize_event(event: &GuestEvent) -> Result<SyscallEvent, EventError> {
    SyscallEvent::new_with_details(
        event.monotonic_ns,
        event.process_id,
        event.parent_process_id,
        convert_kind(event.kind),
        event.name.clone(),
        event.path.clone(),
    )
}

fn convert_kind(kind: GuestEventKind) -> EventKind {
    match kind {
        GuestEventKind::Syscall => EventKind::Syscall,
        GuestEventKind::FileChange => EventKind::FileChange,
        GuestEventKind::Process => EventKind::Process,
        GuestEventKind::NetworkAttempt => EventKind::NetworkAttempt,
    }
}

#[derive(Debug, Error)]
pub enum TelemetryProcessingError {
    #[error("telemetry event budgets are invalid")]
    InvalidBudget,
    #[error(transparent)]
    Event(#[from] EventError),
    #[error(transparent)]
    Protocol(#[from] ProtocolError),
    #[error("telemetry batch sequence is invalid")]
    InvalidBatchSequence,
    #[error("telemetry timestamps are not monotonic")]
    NonMonotonicEvents,
    #[error("process tree contains conflicting parents")]
    ConflictingProcessParents,
    #[error("process tree contains a cycle")]
    ProcessTreeCycle,
    #[error("host evidence is malformed or exceeds its event budget")]
    InvalidHostEvidence,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ProcessTree {
    parents: BTreeMap<u32, Option<u32>>,
}

impl ProcessTree {
    pub fn rebuild(telemetry: &Telemetry) -> Result<Self, TelemetryProcessingError> {
        let mut parents = BTreeMap::new();
        for event in telemetry.events() {
            if event.kind() != EventKind::Process {
                continue;
            }
            let parent = (event.parent_process_id() != 0).then_some(event.parent_process_id());
            if let Some(existing) = parents.insert(event.process_id(), parent) {
                if existing != parent {
                    return Err(TelemetryProcessingError::ConflictingProcessParents);
                }
            }
        }

        let mut resolved = BTreeSet::new();
        for start in parents.keys() {
            let mut current = Some(*start);
            let mut path = Vec::new();
            let mut visiting = BTreeSet::new();
            while let Some(process_id) = current {
                if resolved.contains(&process_id) {
                    break;
                }
                if !visiting.insert(process_id) {
                    return Err(TelemetryProcessingError::ProcessTreeCycle);
                }
                path.push(process_id);
                current = parents.get(&process_id).copied().flatten();
            }
            resolved.extend(path);
        }
        Ok(Self { parents })
    }

    pub fn parent_of(&self, process_id: u32) -> Option<Option<u32>> {
        self.parents.get(&process_id).copied()
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct HostEvidence {
    network_attempts: u64,
    changed_path_sha256: BTreeSet<String>,
}

impl HostEvidence {
    pub fn new(
        network_attempts: u64,
        changed_path_sha256: Vec<String>,
    ) -> Result<Self, TelemetryProcessingError> {
        if changed_path_sha256.len() > MAX_TELEMETRY_EVENTS
            || changed_path_sha256.iter().any(|hash| !valid_sha256(hash))
        {
            return Err(TelemetryProcessingError::InvalidHostEvidence);
        }
        Ok(Self {
            network_attempts,
            changed_path_sha256: changed_path_sha256
                .into_iter()
                .map(|hash| hash.to_ascii_lowercase())
                .collect(),
        })
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ConsistencyReport {
    pub telemetry_mismatch: bool,
    pub host_network_attempts: u64,
    pub host_changed_path_sha256: Vec<String>,
}

pub fn cross_check(guest: &Telemetry, host: &HostEvidence) -> ConsistencyReport {
    let guest_network_attempts = guest
        .events()
        .iter()
        .filter(|event| event.kind() == EventKind::NetworkAttempt)
        .count() as u64;
    let guest_changed_paths = guest
        .events()
        .iter()
        .filter(|event| event.kind() == EventKind::FileChange)
        .filter_map(|event| event.path_sha256())
        .map(str::to_ascii_lowercase)
        .collect::<BTreeSet<_>>();
    let telemetry_mismatch = guest_network_attempts != host.network_attempts
        || guest_changed_paths != host.changed_path_sha256;
    ConsistencyReport {
        telemetry_mismatch,
        host_network_attempts: host.network_attempts,
        host_changed_path_sha256: host.changed_path_sha256.iter().cloned().collect(),
    }
}

fn valid_sha256(value: &str) -> bool {
    value.len() == 64 && value.bytes().all(|byte| byte.is_ascii_hexdigit())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn event(
        monotonic_ns: u64,
        process_id: u32,
        parent_process_id: u32,
        kind: EventKind,
        name: &str,
        path: Option<&str>,
    ) -> Result<SyscallEvent, EventError> {
        SyscallEvent::new_with_details(
            monotonic_ns,
            process_id,
            parent_process_id,
            kind,
            name.to_owned(),
            path.map(str::to_owned),
        )
    }

    #[test]
    fn normalizes_guest_batches_and_applies_per_kind_and_global_budgets() {
        let normalizer = TelemetryNormalizer::new(2, 1, 0);
        assert!(normalizer.is_ok());
        let first = EventBatch {
            sequence: 1,
            events_dropped: 0,
            events: vec![
                GuestEvent {
                    monotonic_ns: 1,
                    process_id: 1,
                    parent_process_id: 0,
                    kind: GuestEventKind::Process,
                    name: "exec".to_owned(),
                    path: None,
                },
                GuestEvent {
                    monotonic_ns: 2,
                    process_id: 1,
                    parent_process_id: 0,
                    kind: GuestEventKind::Process,
                    name: "fork".to_owned(),
                    path: None,
                },
                GuestEvent {
                    monotonic_ns: 3,
                    process_id: 1,
                    parent_process_id: 0,
                    kind: GuestEventKind::NetworkAttempt,
                    name: "connect".to_owned(),
                    path: None,
                },
            ],
        };
        if let Ok(mut normalizer) = normalizer {
            let result = normalizer.ingest_batch(&first);
            assert!(result.is_ok_and(|outcomes| {
                outcomes
                    == vec![
                        EventDisposition::Accepted,
                        EventDisposition::Throttled,
                        EventDisposition::Accepted,
                    ]
            }));
            let telemetry = normalizer.finish(false);
            assert!(telemetry.is_ok());
            if let Ok(telemetry) = telemetry {
                assert_eq!(telemetry.events().len(), 2);
                assert_eq!(telemetry.events_dropped(), 1);
            }
        }
    }

    #[test]
    fn guest_and_host_mismatches_are_explicit_and_host_evidence_wins() {
        let event = event(1, 2, 1, EventKind::NetworkAttempt, "connect", None);
        assert!(event.is_ok());
        let events = match event {
            Ok(event) => vec![event],
            Err(_) => return,
        };
        let guest = Telemetry::new(events, 0, false);
        assert!(guest.is_ok());
        let host = HostEvidence::new(2, Vec::new());
        assert!(host.is_ok());
        if let (Ok(guest), Ok(host)) = (guest, host) {
            let result = cross_check(&guest, &host);
            assert!(result.telemetry_mismatch);
            assert_eq!(result.host_network_attempts, 2);
        }
    }

    #[test]
    fn process_tree_rebuild_rejects_cycles() {
        let events = vec![
            event(1, 1, 2, EventKind::Process, "exec", None),
            event(2, 2, 1, EventKind::Process, "exec", None),
        ];
        assert!(events.iter().all(Result::is_ok));
        let events = events.into_iter().filter_map(Result::ok).collect();
        let telemetry = Telemetry::new(events, 0, false);
        assert!(telemetry.is_ok());
        if let Ok(telemetry) = telemetry {
            assert!(matches!(
                ProcessTree::rebuild(&telemetry),
                Err(TelemetryProcessingError::ProcessTreeCycle)
            ));
        }
    }
}
