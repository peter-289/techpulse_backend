# ADR 0040: Journal jobs and recover by teardown, never VM resume

- Status: Proposed — Gate 1 review required
- Date: 2026-11-25
- Related: ADR 0029, ADR 0035, ADR 0036, ADR 0039

## Context

runnerd, the launcher, Firecracker, or a helper may crash at any lifecycle
stage. Restarting a VM could reuse hostile guest state or create ambiguity
about whether an artifact ran and whether evidence is complete.

## Decision

Persist an atomic per-slot journal containing job ID, internal slot, state,
resource handles, process identities, image/policy IDs, timestamps, and
evidence status. Do not journal payload bytes, signing keys, or credentials.
The journal is written with a temporary file, fsync, atomic rename, and
directory fsync at each externally visible allocation/state boundary.

On startup, admission remains closed until runnerd and launcher reconcile
resources tagged as runner-owned. A VM is never resumed. Any job interrupted
by runner restart becomes `HostError(RunnerRestarted)` after cleanup. The
reaper repeats bounded ownership checks and removes only positively
identified runner resources. It never uses broad prefix deletion or removes
ambiguous resources.

Teardown is idempotent and independent of caller cancellation. Verify the
jailer process is gone before removing associated network, cgroup, disk, and
evidence resources. If teardown cannot be verified, quarantine the slot,
retain only bounded diagnostic evidence, stop admission when the configured
failure threshold is reached, and report unhealthy.

## Rationale

Failing interrupted work closed avoids treating uncertain execution as
success. Ownership-tagged reconciliation restores a known state without
resuming potentially compromised guests.

## Consequences

- Journal format/version, fsync assumptions, resource tags, failure threshold,
  and evidence retention after failed teardown require review.
- Crash injection must cover every allocation/teardown boundary, including
  SIGKILL of runnerd, launcher, and Firecracker.
- Recovery must be tested on a designated KVM host before production; fakes
  cannot prove absence of host resources.
- If ownership cannot be proven, safe automatic cleanup is impossible; the
  host must remain unhealthy for operator replacement.
