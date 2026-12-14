# Scanner Runner Gate 1 Findings

Status: Gate 1 design package committed; the user approved implementation of
non-privileged Phase 3 foundations. This document records the original
inspection and does not authorize privileged integration or real payload
execution.

Inspection date: 25 Nov 2026.

## Executive summary

The workspace has safety-oriented core types, a synthetic mock sandbox, a
partial orchestrator, a host-side guest protocol implementation, and scanner
design ADRs. It does not contain a Firecracker runner, a privileged launcher,
a Unix-socket gRPC service, durable runner journals, a reaper, or a runner
client. The only implemented sandbox is a mock that never opens the referenced
object and emits one synthetic event.

No Firecracker, jailer, KVM, network namespace, cgroup, image registry, or
restricted ext4-reader implementation is present. The current development
machine is Windows, and CI runs on `ubuntu-latest` without a designated KVM
host. No real-VM test or payload execution was performed or is appropriate at
this gate.

The runner prompt's fixed boundary is compatible with the repository's broad
goal of a separate micro-VM runner, but its detailed contracts do not match
the current traits or guest protocol. These mismatches must be decided before
implementation; a runner client cannot safely infer missing payload, manifest,
profile, evidence, and outcome data.

## Workspace and current implementation

| Area | Inspected state | Runner implication |
|---|---|---|
| Workspace | `scanner/` is a Rust 2024 workspace pinned to Rust 1.100.0. Workspace `rust-version` is 1.85. It has 13 existing crates; none is a runner daemon, launcher, protocol, fake-backend, or client crate. | New runner crates can be added without repurposing unrelated crates, subject to the gate. |
| Core state | `scanner-core` defines `JobState`, transition helpers, `JobStateMachine`, `SandboxSpec`, telemetry, and errors. The current states include `Received`, `Validating`, `Queued`, `Provisioning`, `Injecting`, `Executing`, `Collecting`, `Analyzing`, `Reporting`, and terminal states. | Runner lifecycle states requested by this prompt (`Accepted`, `Preparing`, `Booting`, `AgentReady`, `TearingDown`) do not exist. Use a runner-owned state machine or approve an explicit shared-state evolution. |
| Completion semantics | `JobStateMachine::complete` requires a `ScanVerdict` to transition from `Reporting` to `Completed`. The runner must not produce a verdict. | The runner must not use this completion API as-is. It needs a lifecycle-only result state, distinct from scanner analysis completion. |
| Sandbox contract | `SandboxFactory::provision(SandboxSpec)` returns `Box<dyn Sandbox>`; `cleanup_provisioning_now(job_id)` handles partial provisioning. `Sandbox` has `inject(&SandboxSpec)`, `execute()`, `collect() -> Telemetry`, `destroy()`, and synchronous `cleanup_now()`. | There is no payload reader/stream in this API. `inject` receives only a logical object key and hash; an adapter needs a trusted source that can stream the object to runnerd. |
| Sandbox specification | `SandboxSpec` contains only job UUID, object key, expected SHA-256, maximum wall time in milliseconds, and maximum process count. It validates key/hash and caps wall time at 300,000 ms. | It does not carry vCPU/memory/disk profile, image ID, run manifest, network profile, evidence limits, or payload signature. Host policy must resolve or obtain these without trusting caller-supplied host paths. |
| Result and errors | `SandboxError` has `Operation(String)` and `TimedOut`; `EngineError` adds timeout, panic, cleanup, transition, and report errors. `collect` returns only normalized `Telemetry`. | The runner's closed outcomes, state timings, limits hit, capture, overlay diff, cgroup stats, and evidence manifest cannot be represented losslessly. A typed runner result must remain available to the client or be mapped without collapsing security-relevant outcomes. |
| Mock sandbox | `scanner-sandbox` implements `MockSandboxFactory` and `MockSandbox`. It ignores the object reference, does not open or execute it, emits a synthetic `benign_simulator` process event, and has cleanup hooks. | This remains the only approved developer/CI sandbox. It is not evidence that a Firecracker runner works. |
| Orchestrator | `scanner-orchestrator` invokes the traits, applies per-step timeouts, catches panics, and destroys the sandbox. It advances through analysis/reporting but deliberately does not produce a verdict. | Cancellation, client disconnects, persistent recovery, runner outcome preservation, and an external privileged lifecycle are not implemented. Teardown must remain independent of API stream cancellation. |
| Guest codec | `scanner-guest-agent` is a host-side codec despite its name. It currently uses JSON, a big-endian `u32` length prefix, a `u16` protocol version and message ID, a 64 KiB frame cap, 32 KiB injection chunks, and a partial message set. | Appendix A specifies little-endian length, `u8` version/type, postcard, up to 1 MiB frames, 64 KiB chunks, a handshake, `InjectBegin/End/Ok`, `HelloAck`, `Error`, and `Shutdown`. This is a breaking protocol mismatch. The current codec must not be silently treated as Appendix A. |
| Testkit | `scanner-testkit` verifies bounded, canonical, Ed25519-signed simulator fixtures and maps their records into normalized telemetry. Its signature is over a testkit-specific domain, key ID, and payload digest. | It does not verify the runner-required signature over both payload SHA-256 and run manifest. Reuse requires a separately reviewed signature contract and pinned test key; current simulator support is not a production payload guard. |
| Other scanner crates | `scanner-api` and `scanner-exec` are placeholders. `scanner-telemetry` provides normalization and budgets, and `scanner-ebpf` is an empty crate. | The runner scope excludes eBPF programs and telemetry normalization; do not expand this task into those components. |
| Rust dependencies | The workspace currently has async-trait, serde/serde_json, SHA-256, Tokio with a minimal feature set, and other scanner dependencies. It does not declare tonic/prost, rtnetlink, postcard, tracing, fuzzing, or public-API tooling in the workspace manifest. | New dependencies require license, maintenance, feature, and supply-chain review. Tonic over Unix sockets and peer-credential enforcement need a concrete implementation choice. |
| Lints | Workspace forbids unsafe Rust and denies Clippy arithmetic-side-effect, expect, indexing, panic, and unwrap lint classes. `scanner-core` and `scanner-orchestrator` additionally deny panic/unwrap/indexing classes in source. | Keep these constraints; do not relax them to accommodate FFI or system operations. Any unavoidable unsafe system binding needs the separately reviewed exception allowed by the prompt. |
| CI | `.github/workflows/ci.yml` runs format, workspace tests, and Clippy on Ubuntu; Python tests and Alembic checks are separate. It does not run KVM, cargo-fuzz, `cargo-deny`, `cargo-audit`, SBOM generation, or a public-API check. | CI must remain fake-only. KVM and isolation suites need a separately designated host/workflow with explicit admission and simulator-only guardrails. |
| Existing ADRs | ADRs 0029–0034 are Proposed; they cover fresh guarded VMs, guest protocol and telemetry, sinkhole networking, scoring/signing, and a Kata evaluation. | The new runner ADRs should refine the runner-specific decisions without treating earlier proposed ADRs as implementation approval. |

## Contract gaps and proposed Gate 1 resolutions

1. **Payload source and client seam.** `SandboxSpec.object_key` is not a byte
   source. `SandboxFactory` has no storage reader, while `SubmitJob` requires
   streaming the payload. Review whether `scanner-runner-client` is configured
   with a private payload-reader port or whether the existing sandbox
   abstraction should gain a streaming source. Do not interpret the object key
   as a local path.
2. **Manifest and resource profiles.** The current specification does not
   carry the requested run manifest or detailed resource/evidence profile.
   Define which values are supplied by the control plane and which are
   resolved/clamped by signed host policy. The client must never supply image
   paths, namespace names, UIDs, interfaces, or sinkhole addresses.
3. **Outcome preservation.** Define how the runner's typed `RunResult` is
   exposed through the existing `Sandbox` trait without turning a timeout,
   crash, protocol fault, resource limit, or teardown failure into an
   ordinary `Telemetry` value. No outcome may be interpreted as a malware
   verdict.
4. **Lifecycle state ownership.** The existing state machine is an analysis
   pipeline and requires a verdict for `Completed`; the runner state machine
   must describe VM lifecycle only. Preserve an explicit mapping between the
   two rather than conflating them.
5. **Guest protocol versioning.** Appendix A conflicts with the existing JSON
   codec in framing, encoding, and message types. Approve a new
   `scanner-guest-proto` v1 as a breaking replacement, or version the existing
   codec separately. Fuzz and freeze only the reviewed wire format.
6. **Completion proof.** A guest `Exit` frame is hostile input after payload
   launch. Decide what independent host observations are required before
   reporting `Completed`; an agent's claim alone cannot prove that a
   compromised guest executed the requested process to completion. The runner
   reports lifecycle evidence only, never a verdict.
7. **Host-path identity.** The evidence contract says `results/<job_id>`, but
   host paths and identifiers must come from an internal slot allocator, never
   caller strings. Decide whether the physical directory is keyed by an
   internal slot/resource ID with a logical job-ID mapping.
8. **Signature canonicalization.** Define the exact signed bytes for payload
   SHA-256 plus run manifest, including key ID, domain separation, manifest
   version/canonical encoding, and testkit key rotation. Do not reuse the
   existing simulator signature as-is.

## Confirmations required

| Item | Confirmation needed before implementation |
|---|---|
| Firecracker/jailer | Exact supported version, artifact source, pinned digests, signing authority, and upgrade policy. |
| Host identity | Signed host-tag or instance-identity mechanism and the authority allowed to issue production-mode configuration. |
| OS and kernel | Base Linux distribution, kernel version/configuration, Firecracker prerequisites, and systemd baseline. |
| KVM validation | Designated test host, approved harmless simulator set, access owner, and isolated test window. No KVM validation is available on this Windows workstation. |
| UID/GID and network pools | Slot count and non-overlapping UID/GID ranges, private /30 pool, reserved addresses, and multi-host behavior. |
| Images | Image signer/key custody, kernel/rootfs build provenance, image manifest schema, supported agent versions, and rotation/revocation. |
| ext4 reader | Whether `ext4-view` is sufficiently mature and memory-safe for hostile images; candidate version, maintenance/security history, and whether an alternative userspace parser is required. |
| Evidence confidentiality | Filesystem, encryption-at-rest or ephemeral-key deletion design, retention TTL, group ownership, and what the control-plane user may read. |
| Metrics | Loopback port, scrape identity, data exposure and rate limits. |
| API | gRPC implementation/runtime, UDS peer-credential mechanism, chunk ceiling, request/stream timeouts, max concurrent streams, and whether health is available while admission is closed. |
| Signatures | Canonical manifest bytes and exact payload/manifest signature format; test and release key custody and rotation. |
| Sinkhole | Named network profiles, configured destination/ports, host routes, and independent sinkhole-health signal. The sinkhole implementation is out of scope. |
| Performance | Whether the proposed p95 boot/teardown targets apply to the selected host, image and concurrency profile; measure only on the designated KVM host. |

## Gate status and implementation boundary

The Gate 1 findings, threat model, proposed ADRs, protobuf, and guest protocol
were committed as design artifacts. Subsequent approval is limited to
non-privileged Phase 3 foundations: lifecycle and policy types, payload
stream/signature validation, the separate postcard protocol codec and
stateful guest protocol and outgoing injection validators, a deadline-bound
async stream channel, golden vectors for every v1 message type, a fake VM
backend, fuzz harnesses, and a CI smoke-fuzz job. These components do not
open sockets, launch VMs, or execute payloads.

The following are still absent and remain outside the approved implementation
boundary: Firecracker/jailer integration, privileged launcher or host service,
network namespace enforcement, filesystem image reader, socket transport,
production authorization, designated-host KVM tests, and real payload
execution. Production mode fails closed. Resolve the listed confirmations and
obtain the required subsequent review before expanding beyond these
non-privileged foundations.
