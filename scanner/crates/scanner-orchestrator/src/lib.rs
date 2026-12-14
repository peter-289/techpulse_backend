#![forbid(unsafe_code)]
#![deny(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

use futures_util::FutureExt;
use scanner_core::SandboxError;
use scanner_core::{EngineError, JobState, SandboxFactory, SandboxSpec, Telemetry};
use scanner_sandbox::SandboxGuard;
use std::future::Future;
use std::panic::AssertUnwindSafe;
use std::time::Duration;
use tokio::time::timeout;

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct JobProgress {
    pub state: JobState,
    pub transitions: Vec<JobState>,
}

impl JobProgress {
    pub fn received() -> Self {
        Self {
            state: JobState::Received,
            transitions: vec![JobState::Received],
        }
    }

    fn advance(&mut self, next: JobState) -> Result<(), EngineError> {
        self.state = self.state.transition(next)?;
        self.transitions.push(next);
        Ok(())
    }

    fn fail(&mut self, timed_out: bool) {
        let terminal = if timed_out && self.state.transition(JobState::TimedOut).is_ok() {
            JobState::TimedOut
        } else {
            JobState::Failed
        };
        if let Ok(state) = self.state.transition(terminal) {
            self.state = state;
            self.transitions.push(state);
        }
    }
}

async fn run_step<T, F>(state: JobState, operation: F) -> Result<T, EngineError>
where
    F: Future<Output = Result<T, SandboxError>>,
{
    run_step_with_timeout(state.max_duration(), operation).await
}

async fn run_step_with_timeout<T, F>(duration: Duration, operation: F) -> Result<T, EngineError>
where
    F: Future<Output = Result<T, SandboxError>>,
{
    match timeout(duration, operation).await {
        Ok(Ok(value)) => Ok(value),
        Ok(Err(SandboxError::TimedOut)) | Err(_) => Err(EngineError::TimedOut),
        Ok(Err(error)) => Err(error.into()),
    }
}

/// Runs the control-plane lifecycle against an injected sandbox factory. The
/// factory owns the isolation boundary; this function never opens or executes
/// an object itself.
pub async fn run_mockable_scan<F>(
    factory: &F,
    spec: SandboxSpec,
) -> Result<(JobProgress, Telemetry), EngineError>
where
    F: SandboxFactory,
{
    let mut progress = JobProgress::received();
    progress.advance(JobState::Validating)?;
    progress.advance(JobState::Queued)?;
    progress.advance(JobState::Provisioning)?;
    let provision_result = AssertUnwindSafe(run_step(
        JobState::Provisioning,
        factory.provision(spec.clone()),
    ))
    .catch_unwind()
    .await;
    let mut sandbox = match provision_result {
        Ok(Ok(sandbox)) => SandboxGuard::new(sandbox),
        Ok(Err(error)) => {
            progress.fail(matches!(&error, EngineError::TimedOut));
            return match factory.cleanup_provisioning_now(spec.job_id()) {
                Ok(()) => Err(error),
                Err(cleanup) => Err(EngineError::CleanupFailed {
                    primary: error.to_string(),
                    cleanup: cleanup.to_string(),
                }),
            };
        }
        Err(_) => {
            progress.fail(false);
            return match factory.cleanup_provisioning_now(spec.job_id()) {
                Ok(()) => Err(EngineError::Panicked),
                Err(cleanup) => Err(EngineError::CleanupFailed {
                    primary: EngineError::Panicked.to_string(),
                    cleanup: cleanup.to_string(),
                }),
            };
        }
    };

    let run_result = AssertUnwindSafe(async {
        let sandbox = match sandbox.sandbox_mut() {
            Some(sandbox) => sandbox,
            None => {
                return Err(EngineError::Sandbox(SandboxError::Operation(
                    "sandbox unavailable".to_owned(),
                )));
            }
        };
        progress.advance(JobState::Injecting)?;
        run_step(JobState::Injecting, sandbox.inject(&spec)).await?;
        progress.advance(JobState::Executing)?;
        run_step(JobState::Executing, sandbox.execute()).await?;
        progress.advance(JobState::Collecting)?;
        let telemetry = run_step(JobState::Collecting, sandbox.collect()).await?;
        progress.advance(JobState::Analyzing)?;
        progress.advance(JobState::Reporting)?;
        Ok::<Telemetry, EngineError>(telemetry)
    })
    .catch_unwind()
    .await;
    let run_result = match run_result {
        Ok(result) => result,
        Err(_) => Err(EngineError::Panicked),
    };

    let destroy_result = match sandbox.sandbox_mut() {
        Some(sandbox) => match AssertUnwindSafe(sandbox.destroy()).catch_unwind().await {
            Ok(Ok(())) => Ok(()),
            Ok(Err(error)) => Err(error.into()),
            Err(_) => Err(EngineError::Panicked),
        },
        None => Ok(()),
    };
    match (run_result, destroy_result) {
        (Ok(telemetry), Ok(())) => Ok((progress, telemetry)),
        (Err(error), Ok(())) => {
            progress.fail(matches!(&error, EngineError::TimedOut));
            Err(error)
        }
        (Ok(_), Err(error)) => {
            progress.fail(matches!(&error, EngineError::TimedOut));
            Err(error)
        }
        (Err(primary), Err(cleanup)) => {
            progress.fail(matches!(&primary, EngineError::TimedOut));
            Err(EngineError::CleanupFailed {
                primary: primary.to_string(),
                cleanup: cleanup.to_string(),
            })
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use async_trait::async_trait;
    use scanner_core::{
        EventKind, Sandbox, SandboxError, SandboxSpecError, SyscallEvent, Telemetry,
    };
    use scanner_sandbox::MockSandboxFactory;
    use std::sync::{Arc, Mutex};
    use uuid::Uuid;

    fn spec() -> Result<SandboxSpec, SandboxSpecError> {
        SandboxSpec::new(
            Uuid::new_v4(),
            "quarantine/test.bin".into(),
            "a".repeat(64),
            1_000,
            8,
        )
    }

    #[tokio::test(flavor = "current_thread")]
    async fn mock_pipeline_stops_before_claiming_a_verdict() {
        let scan_spec = spec();
        assert!(scan_spec.is_ok());
        let scan_spec = match scan_spec {
            Ok(value) => value,
            Err(_) => return,
        };
        let result = run_mockable_scan(&MockSandboxFactory, scan_spec).await;
        assert!(result.is_ok());
        let (progress, telemetry) = match result {
            Ok(value) => value,
            Err(_) => return,
        };
        assert_eq!(progress.state, JobState::Reporting);
        assert_eq!(telemetry.events().len(), 1);
    }

    struct FailingFactory {
        destroyed: Arc<Mutex<bool>>,
    }
    struct FailingSandbox {
        destroyed: Arc<Mutex<bool>>,
    }

    #[async_trait]
    impl SandboxFactory for FailingFactory {
        async fn provision(&self, _spec: SandboxSpec) -> Result<Box<dyn Sandbox>, SandboxError> {
            Ok(Box::new(FailingSandbox {
                destroyed: Arc::clone(&self.destroyed),
            }))
        }

        fn cleanup_provisioning_now(&self, _job_id: Uuid) -> Result<(), SandboxError> {
            Ok(())
        }
    }

    #[async_trait]
    impl Sandbox for FailingSandbox {
        async fn inject(&mut self, _spec: &SandboxSpec) -> Result<(), SandboxError> {
            Ok(())
        }
        async fn execute(&mut self) -> Result<(), SandboxError> {
            Err(SandboxError::TimedOut)
        }
        async fn collect(&mut self) -> Result<Telemetry, SandboxError> {
            Ok(Telemetry::default())
        }
        async fn destroy(&mut self) -> Result<(), SandboxError> {
            let mut destroyed = self
                .destroyed
                .lock()
                .map_err(|_| SandboxError::Operation("lock poisoned".into()))?;
            *destroyed = true;
            Ok(())
        }

        fn cleanup_now(&mut self) {
            if let Ok(mut destroyed) = self.destroyed.lock() {
                *destroyed = true;
            }
        }
    }

    #[tokio::test(flavor = "current_thread")]
    async fn timeout_destroys_and_cleans_up_the_sandbox() {
        let destroyed = Arc::new(Mutex::new(false));
        let scan_spec = spec();
        assert!(scan_spec.is_ok());
        let result = run_mockable_scan(
            &FailingFactory {
                destroyed: Arc::clone(&destroyed),
            },
            match scan_spec {
                Ok(value) => value,
                Err(_) => return,
            },
        )
        .await;
        assert!(result.is_err());
        let destroyed_value = destroyed.lock().map(|value| *value).unwrap_or(false);
        assert!(destroyed_value);
    }

    struct PanickingSandbox {
        cleaned: Arc<Mutex<bool>>,
    }

    #[async_trait]
    impl Sandbox for PanickingSandbox {
        async fn inject(&mut self, _spec: &SandboxSpec) -> Result<(), SandboxError> {
            Ok(())
        }
        async fn execute(&mut self) -> Result<(), SandboxError> {
            std::panic::resume_unwind(Box::new("benign panic fixture"))
        }
        async fn collect(&mut self) -> Result<Telemetry, SandboxError> {
            Ok(Telemetry::default())
        }
        async fn destroy(&mut self) -> Result<(), SandboxError> {
            Ok(())
        }
        fn cleanup_now(&mut self) {
            if let Ok(mut cleaned) = self.cleaned.lock() {
                *cleaned = true;
            }
        }
    }

    struct PanickingFactory {
        cleaned: Arc<Mutex<bool>>,
    }

    #[async_trait]
    impl SandboxFactory for PanickingFactory {
        async fn provision(&self, _spec: SandboxSpec) -> Result<Box<dyn Sandbox>, SandboxError> {
            Ok(Box::new(PanickingSandbox {
                cleaned: Arc::clone(&self.cleaned),
            }))
        }

        fn cleanup_provisioning_now(&self, _job_id: Uuid) -> Result<(), SandboxError> {
            Ok(())
        }
    }

    #[tokio::test(flavor = "current_thread")]
    async fn panic_is_reported_and_triggers_synchronous_cleanup() {
        let cleaned = Arc::new(Mutex::new(false));
        let scan_spec = spec();
        assert!(scan_spec.is_ok());
        let result = run_mockable_scan(
            &PanickingFactory {
                cleaned: Arc::clone(&cleaned),
            },
            match scan_spec {
                Ok(value) => value,
                Err(_) => return,
            },
        )
        .await;
        assert!(matches!(result, Err(EngineError::Panicked)));
        assert!(cleaned.lock().map(|value| *value).unwrap_or(false));
    }

    #[tokio::test(flavor = "current_thread")]
    async fn stalled_sandbox_operations_time_out() {
        let result = run_step_with_timeout(
            Duration::from_millis(1),
            std::future::pending::<Result<(), SandboxError>>(),
        )
        .await;
        assert!(matches!(result, Err(EngineError::TimedOut)));
    }

    #[test]
    fn benign_fixture_events_use_the_validating_constructor() {
        assert!(SyscallEvent::new(1, 1, EventKind::Process, "fixture".into()).is_ok());
    }
}
