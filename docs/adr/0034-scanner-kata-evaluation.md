# ADR 0034: Evaluate Kata without changing the Firecracker boundary

- Status: Proposed
- Date: 2026-11-25
- Related: ADR 0021, ADR 0029, ADR 0030, ADR 0031

## Context

Firecracker micro-VMs provide the selected production isolation boundary but
require dedicated KVM hosts and a specialized runner. Kata Containers may
reduce operational integration cost, but its runtime and networking model may
offer less direct control over telemetry and packet capture.

## Decision

Keep Firecracker under a jailer as the production default. Evaluate Kata only
as a documented alternative on a designated KVM test host using signed
simulators. Compare isolation boundary, host attack surface, guest lifecycle,
per-VM network enforcement, host-side packet capture, filesystem-diff
availability, cleanup guarantees, telemetry fidelity, operational burden,
and ability to meet the same egress and fail-closed tests.

Do not switch the production backend, weaken the threat model, or enable
untrusted payload tests on developer/CI systems based on the evaluation.
Changing the default requires a new accepted ADR and Gate 1/security review.

## Rationale

An evaluation can measure operational trade-offs without changing the
approved security boundary or granting a candidate backend implicit approval.

## Consequences

- The evaluation is a design/measurement task, not part of initial runner
  implementation.
- Results must include reproducible test conditions and evidence for each
  comparison criterion.
- The current absence of a signed simulator guard and designated host blocks
  any real-VM evaluation.
