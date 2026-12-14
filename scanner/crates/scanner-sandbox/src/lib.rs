#![forbid(unsafe_code)]
use async_trait::async_trait;
use scanner_core::{
    EventKind, Sandbox, SandboxError, SandboxFactory, SandboxSpec, SyscallEvent, Telemetry,
};

/// Benign simulator only. It never opens, parses, or executes the referenced
/// object. Real detonation backends must be implemented separately on a
/// designated KVM host and must not be enabled by this crate.
pub struct MockSandboxFactory;

pub struct MockSandbox {
    destroyed: bool,
    events: Vec<SyscallEvent>,
}

#[async_trait]
impl SandboxFactory for MockSandboxFactory {
    async fn provision(&self, _spec: SandboxSpec) -> Result<Box<dyn Sandbox>, SandboxError> {
        Ok(Box::new(MockSandbox {
            destroyed: false,
            events: Vec::new(),
        }))
    }

    fn cleanup_provisioning_now(&self, _job_id: uuid::Uuid) -> Result<(), SandboxError> {
        Ok(())
    }
}

#[async_trait]
impl Sandbox for MockSandbox {
    async fn inject(&mut self, _spec: &SandboxSpec) -> Result<(), SandboxError> {
        Ok(())
    }
    async fn execute(&mut self) -> Result<(), SandboxError> {
        let event = SyscallEvent::new(1, 1, EventKind::Process, "benign_simulator".to_owned())
            .map_err(|error| SandboxError::Operation(error.to_string()))?;
        self.events.push(event);
        Ok(())
    }
    async fn collect(&mut self) -> Result<Telemetry, SandboxError> {
        Telemetry::new(self.events.clone(), 0, false)
            .map_err(|error| SandboxError::Operation(error.to_string()))
    }
    async fn destroy(&mut self) -> Result<(), SandboxError> {
        self.destroyed = true;
        Ok(())
    }
    fn cleanup_now(&mut self) {
        self.destroyed = true;
    }
}

/// Cleanup guard for the future orchestrator. The production implementation
/// must call `destroy` on every path, including timeout and cancellation.
pub struct SandboxGuard {
    sandbox: Option<Box<dyn Sandbox>>,
}

impl SandboxGuard {
    pub fn new(sandbox: Box<dyn Sandbox>) -> Self {
        Self {
            sandbox: Some(sandbox),
        }
    }
    pub fn sandbox_mut(&mut self) -> Option<&mut (dyn Sandbox + '_)> {
        match self.sandbox.as_mut() {
            Some(sandbox) => Some(sandbox.as_mut()),
            None => None,
        }
    }
}

impl Drop for SandboxGuard {
    fn drop(&mut self) {
        if let Some(sandbox) = self.sandbox_mut() {
            sandbox.cleanup_now();
        }
    }
}
