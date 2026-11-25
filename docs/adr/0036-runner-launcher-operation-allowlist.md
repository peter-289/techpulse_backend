# ADR 0036: Give the launcher a closed operation allow-list

- Status: Proposed — Gate 1 review required
- Date: 2026-11-25
- Related: ADR 0035

## Context

The launcher requires host privileges for VM lifecycle and network setup.
Unrestricted command execution or path-bearing messages would turn it into a
root-capable deputy for a compromised runnerd.

## Decision

The private IPC protocol has a closed, versioned enum of operations:

- `AllocateSlot` / `ReleaseSlot`
- `PrepareNetwork` / `TeardownNetwork`
- `CreateCgroup` / `RemoveCgroup`
- `PrepareJobStorage` / `RemoveJobStorage`
- `StartVm`
- `KillVm` / `WaitVmGone`
- `StartCapture` / `StopCapture`
- `ReadCgroupStats`
- `ListOwned`
- `HealthCheck`

Requests contain only bounded scalar profile values and opaque internal slot
handles. The launcher allocates all UIDs, GIDs, namespaces, interfaces,
addresses, cgroups, directories, and process identities. It independently
validates every enum and numeric range against its own policy. It accepts no
caller-supplied host path, shell string, arbitrary executable, argument list,
environment variable, network destination, nftables fragment, or guest data.

The launcher invokes Firecracker and jailer by pinned absolute paths with
fixed arguments and a generated, strictly validated configuration. It does
not invoke a shell. Unknown operation versions, fields, handles, state, or
values fail closed.

## Rationale

A narrow allow-list limits the effect of compromised runnerd and makes
privileged behavior testable as a finite contract. Hostile-input parsing
remains in runnerd, not the launcher.

## Consequences

- Each operation needs idempotency rules, typed errors, and cleanup tests.
- Only the capabilities needed for the listed operations may be retained;
  the exact list depends on the selected OS/kernel and must be justified
  before implementation.
- `StartCapture` may require a separate helper with `CAP_NET_RAW`; that
  capability must not be granted to runnerd or the general launcher.
- Recovery may remove only resources proven to be runner-owned. Ambiguous
  ownership means quarantine and unhealthy status, not broad cleanup.
