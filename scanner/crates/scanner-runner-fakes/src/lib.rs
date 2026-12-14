#![forbid(unsafe_code)]
#![deny(missing_docs)]
#![deny(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

//! Fake host backend for non-KVM tests. It never creates host resources.

use async_trait::async_trait;
use scanner_runner_core::{BackendError, SlotId, ValidatedJob, VmBackend};
use std::collections::BTreeSet;
use std::sync::Mutex;

/// One operation recorded by the fake backend.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum FakeAction {
    /// Preparation was requested for a slot.
    Prepare(SlotId),
    /// VM start was requested for a slot.
    Start(SlotId),
    /// VM kill was requested for a slot.
    Kill(SlotId),
    /// Teardown was requested for a slot.
    Teardown(SlotId),
    /// Owned resource enumeration was requested.
    ListOwned,
}

#[derive(Default)]
struct FakeState {
    owned: BTreeSet<SlotId>,
    prepared: BTreeSet<SlotId>,
    started: BTreeSet<SlotId>,
    actions: Vec<FakeAction>,
    fail_next: Option<FakeAction>,
}

/// In-memory fake `VmBackend` for CI and unit tests.
///
/// The fake records typed operations and can inject one failure. It does not
/// open payloads, execute code, or perform host operations.
#[derive(Default)]
pub struct FakeVmBackend {
    state: Mutex<FakeState>,
}

impl FakeVmBackend {
    /// Creates an empty fake backend.
    pub fn new() -> Self {
        Self::default()
    }

    /// Makes the next matching operation fail.
    pub fn fail_next(&self, action: FakeAction) -> Result<(), FakeBackendError> {
        let mut state = self
            .state
            .lock()
            .map_err(|_| FakeBackendError::LockPoisoned)?;
        state.fail_next = Some(action);
        Ok(())
    }

    /// Returns a snapshot of recorded operations.
    pub fn actions(&self) -> Result<Vec<FakeAction>, FakeBackendError> {
        let state = self
            .state
            .lock()
            .map_err(|_| FakeBackendError::LockPoisoned)?;
        Ok(state.actions.clone())
    }

    fn record(state: &mut FakeState, action: FakeAction) -> Result<(), BackendError> {
        if state.actions.len() >= 10_000 {
            return Err(BackendError::OperationFailed);
        }
        state.actions.push(action);
        if state.fail_next == Some(action) {
            state.fail_next = None;
            return Err(BackendError::OperationFailed);
        }
        Ok(())
    }
}

/// Fake backend synchronization errors.
#[derive(Clone, Copy, Debug, Eq, PartialEq, thiserror::Error)]
pub enum FakeBackendError {
    /// A test mutex was poisoned.
    #[error("fake backend lock was poisoned")]
    LockPoisoned,
}

#[async_trait]
impl VmBackend for FakeVmBackend {
    async fn prepare(&self, slot: SlotId, job: &ValidatedJob) -> Result<(), BackendError> {
        let mut state = self
            .state
            .lock()
            .map_err(|_| BackendError::OperationFailed)?;
        Self::record(&mut state, FakeAction::Prepare(slot))?;
        if job.spec().job_id.is_nil() || !state.owned.insert(slot) {
            return Err(BackendError::InvalidSlotState);
        }
        state.prepared.insert(slot);
        Ok(())
    }

    async fn start(&self, slot: SlotId) -> Result<(), BackendError> {
        let mut state = self
            .state
            .lock()
            .map_err(|_| BackendError::OperationFailed)?;
        Self::record(&mut state, FakeAction::Start(slot))?;
        if !state.prepared.contains(&slot) || !state.started.insert(slot) {
            return Err(BackendError::InvalidSlotState);
        }
        Ok(())
    }

    async fn kill(&self, slot: SlotId) -> Result<(), BackendError> {
        let mut state = self
            .state
            .lock()
            .map_err(|_| BackendError::OperationFailed)?;
        Self::record(&mut state, FakeAction::Kill(slot))?;
        if !state.owned.contains(&slot) {
            return Err(BackendError::InvalidSlotState);
        }
        state.started.remove(&slot);
        Ok(())
    }

    async fn teardown(&self, slot: SlotId) -> Result<(), BackendError> {
        let mut state = self
            .state
            .lock()
            .map_err(|_| BackendError::OperationFailed)?;
        Self::record(&mut state, FakeAction::Teardown(slot))?;
        if state.started.contains(&slot) {
            return Err(BackendError::TeardownUnverified);
        }
        state.prepared.remove(&slot);
        state.owned.remove(&slot);
        Ok(())
    }

    async fn list_owned(&self) -> Result<Vec<SlotId>, BackendError> {
        let mut state = self
            .state
            .lock()
            .map_err(|_| BackendError::OperationFailed)?;
        Self::record(&mut state, FakeAction::ListOwned)?;
        Ok(state.owned.iter().copied().collect())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use scanner_runner_core::{
        EnvironmentVariable, EvidenceLimits, HostPolicy, PayloadDescriptor, ResourceProfile,
        RunManifest, RunnerJobSpec, SlotAllocator,
    };
    use uuid::Uuid;

    fn validated_job() -> Result<ValidatedJob, scanner_runner_core::PolicyError> {
        let config = r#"
schema_version = 1
max_vms = 1
image_registry_dir = "/var/lib/runner/images"
job_root = "/var/lib/runner/jobs"
results_root = "/var/lib/runner/results"
environment_allowlist = ["LANG"]

[profile_limits]
max_vcpus = 2
max_memory_mib = 1024
max_disk_mib = 1024
max_wall_clock_seconds = 60
max_processes = 32

[evidence_limits]
event_bytes = 4096
console_bytes = 4096
capture_bytes = 4096
diff_bytes = 4096

[uid_range]
first = 20000
last = 20000

[gid_range]
first = 30000
last = 30000

[network_profiles.default]
address = "10.77.0.1"
ports = [53, 80]
"#;
        let policy = HostPolicy::parse_toml(config)?;
        policy.validate_job(RunnerJobSpec {
            job_id: Uuid::from_u128(1),
            profile: ResourceProfile {
                vcpus: 1,
                memory_mib: 256,
                writable_disk_mib: 64,
                wall_clock_seconds: 10,
                max_processes: 8,
            },
            image_id: "fixture".to_owned(),
            run_manifest: RunManifest {
                schema_version: 1,
                entrypoint: "bin/test".to_owned(),
                args: Vec::new(),
                environment: vec![EnvironmentVariable {
                    name: "LANG".to_owned(),
                    value: "C".to_owned(),
                }],
                working_directory: None,
            },
            payload: PayloadDescriptor {
                size_bytes: 1,
                sha256: "a".repeat(64),
                signing_key_id: Some("fixture".to_owned()),
                signature: Some(vec![0; 64]),
            },
            network_profile: "default".to_owned(),
            evidence_limits: EvidenceLimits {
                event_bytes: 1024,
                console_bytes: 1024,
                capture_bytes: 1024,
                diff_bytes: 1024,
            },
        })
    }

    #[tokio::test]
    async fn fake_backend_records_only_bounded_typed_operations() {
        let fake = FakeVmBackend::new();
        assert_eq!(fake.list_owned().await, Ok(Vec::new()));
        assert_eq!(fake.actions(), Ok(vec![FakeAction::ListOwned]));
        assert!(fake.fail_next(FakeAction::ListOwned).is_ok());
        assert_eq!(fake.list_owned().await, Err(BackendError::OperationFailed));
    }

    #[tokio::test]
    async fn fake_vm_lifecycle_requires_prepare_and_kill_before_teardown() {
        let job = validated_job();
        assert!(job.is_ok());
        if let Ok(job) = job {
            let mut allocator = SlotAllocator::new(1);
            assert!(allocator.is_ok());
            if let Ok(ref mut allocator) = allocator {
                let slot = allocator.allocate();
                assert!(slot.is_some());
                if let Some(slot) = slot {
                    let fake = FakeVmBackend::new();
                    assert_eq!(fake.start(slot).await, Err(BackendError::InvalidSlotState));
                    assert!(fake.prepare(slot, &job).await.is_ok());
                    assert!(fake.start(slot).await.is_ok());
                    assert_eq!(
                        fake.teardown(slot).await,
                        Err(BackendError::TeardownUnverified)
                    );
                    assert!(fake.kill(slot).await.is_ok());
                    assert!(fake.teardown(slot).await.is_ok());
                    assert_eq!(fake.list_owned().await, Ok(Vec::new()));
                    assert!(allocator.release(slot).is_ok());
                }
            }
        }
    }
}
