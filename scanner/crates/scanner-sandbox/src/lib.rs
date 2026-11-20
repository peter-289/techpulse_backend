#![forbid(unsafe_code)]
use async_trait::async_trait;
use scanner_core::{Sandbox, SandboxError, SandboxFactory, SandboxSpec, SyscallEvent, Telemetry, EventKind};

/// Benign simulator only. It never opens, parses, or executes the referenced
/// object. Real detonation backends must be implemented separately on a
/// designated KVM host and must not be enabled by this crate.
pub struct MockSandboxFactory;

pub struct MockSandbox { destroyed: bool, telemetry: Telemetry }

#[async_trait]
impl SandboxFactory for MockSandboxFactory {
    async fn provision(&self, _spec: SandboxSpec) -> Result<Box<dyn Sandbox>, SandboxError> {
        Ok(Box::new(MockSandbox { destroyed: false, telemetry: Telemetry::default() }))
    }
}

#[async_trait]
impl Sandbox for MockSandbox {
    async fn inject(&mut self, _spec: &SandboxSpec) -> Result<(), SandboxError> { Ok(()) }
    async fn execute(&mut self) -> Result<(), SandboxError> {
        let event = SyscallEvent::new(1, 1, EventKind::Process, "benign_simulator".to_owned())
            .map_err(|error| SandboxError::Operation(error.to_string()))?;
        self.telemetry.events.push(event);
        Ok(())
    }
    async fn collect(&mut self) -> Result<Telemetry, SandboxError> { Ok(self.telemetry.clone()) }
    async fn destroy(&mut self) -> Result<(), SandboxError> { self.destroyed = true; Ok(()) }
}

/// Cleanup guard for the future orchestrator. The production implementation
/// must call `destroy` on every path, including timeout and cancellation.
pub struct SandboxGuard { sandbox: Option<Box<dyn Sandbox>> }

impl SandboxGuard {
    pub fn new(sandbox: Box<dyn Sandbox>) -> Self { Self { sandbox: Some(sandbox) } }
    pub fn take(&mut self) -> Option<Box<dyn Sandbox>> { self.sandbox.take() }
}
