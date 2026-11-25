# ADR 0029: Run each submission in a fresh guarded micro-VM

- Status: Proposed
- Date: 2026-11-25
- Related: ADR 0020, ADR 0021, ADR 0027

## Context

The scanner control plane must not execute submissions. The production
detonation boundary is a dedicated KVM host and a hardware-isolated VM, while
developer machines and CI must not execute unknown binaries. The current
workspace has only a benign mock sandbox; it has no runner, signed simulator
guard, or designated detonation host.

## Decision

Run the sandbox runner as a separate hardened host service, not in the API
container. In production, the runner launches a fresh Firecracker micro-VM
under a jailer for every job. Do not reuse VMs, overlays, or snapshots across
jobs. Use a throwaway overlay and work directory, a dedicated tap, cgroup and
guest limits, and a wall-clock deadline. A teardown guard removes the VM,
processes, tap, cgroup, overlay, and job directory on every exit path; a
bounded-age reaper handles orphaned resources.

The runner exposes only a local Unix socket. It authenticates the
control-plane peer with OS peer credentials and rejects network listeners.
Host configuration is authenticated and bound to an explicitly tagged
detonation host. `simulators_only` is the default in every environment and
accepts only testkit artifacts signed by the testkit key. `production` mode is
available only with valid signed host configuration on an approved tagged
host. An environment variable or API request cannot enable it.

The guest has no cloud credentials or route except vsock and its per-job
sinkhole path. The runner receives no marketplace, payment, user, or published
storage credentials. A suspected host compromise causes isolation and host
replacement, not continued job processing.

## Rationale

A dedicated host service keeps VM-launch privileges out of the API container.
Fresh state per job limits cross-vendor contamination. A signed mode guard
makes accidental real-payload execution on developer and CI machines fail
closed. Firecracker remains the production default because the existing
decision prioritizes control over the VM boundary and telemetry.

## Consequences

- Real Firecracker tests require a designated Linux KVM host and signed
  simulators; no untrusted binary may be run on developer machines or CI.
- Production images, host tags/configuration, signer custody, resource
  profiles, and orphan reaping need implementation and security tests.
- Snapshot reuse remains deferred unless a separately reviewed decision
  addresses cross-job state leakage.
- Supported host instance types and signed-host-configuration ownership are
  unresolved Gate 1 inputs.
