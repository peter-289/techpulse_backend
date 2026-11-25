# ADR 0039: Publish bounded, atomic runner evidence

- Status: Proposed — Gate 1 review required
- Date: 2026-11-25
- Related: ADR 0030, ADR 0035, ADR 0037, ADR 0038

## Context

The runner returns operational evidence to the control plane but must not
classify behavior. Guest event bytes, console output, packet captures, and
filesystem contents are untrusted and may be incomplete.

## Decision

For each terminal job, write these bounded files:

- `result.json`: canonical JSON encoding of the typed `RunResult`.
- `guest_events.bin`: raw guest event frames, in received order, with
  sequence gaps represented in result metadata.
- `host_network.pcap` or a versioned bounded flow-record format: captured by
  the separate capture helper, with payload truncation.
- `overlay_diff.json`: output from the restricted userspace filesystem
  reader.
- `cgroup_stats.json`: bounded CPU, memory peak, I/O, pids and OOM data.
- `console.log`: bounded raw serial bytes; never parsed or interpreted.
- `manifest.json`: exact file kinds, byte sizes, and SHA-256 digests, written
  last.

Each file is written to a unique temporary file, bounded while writing,
flushed, hashed, and atomically renamed. The manifest is emitted only after
all included files are durable. The manifest lists itself neither by size nor
digest, avoiding a recursive hash; the API returns the manifest's own digest
separately. Evidence is not visible to clients until teardown completes and
the manifest verifies. Files and directories use explicit runner/control
group ownership and restrictive modes; clients receive read-only access.
`ReleaseJob` deletes released evidence, and an unreleased TTL provides
bounded retention.

Guest-derived strings are never used as filenames. The result contains closed
outcome codes and bounded numeric metadata, not a verdict or an interpretation
of payload behavior.

## Rationale

Hashing and an atomic manifest make partial writes detectable and give the
control plane a stable retrieval contract. Typed file kinds and bounded
evidence prevent arbitrary host paths from crossing the API.

## Consequences

- The requested `results/<job_id>` path conflicts with the rule that physical
  host paths derive from internal slot IDs, not caller strings. Resolve this
  before implementation; the proposed physical directory is keyed by an
  internal slot/resource identifier, with job ID retained only as metadata.
- Pcap versus flow records, canonical JSON rules, fsync guarantees, evidence
  filesystem and encryption/deletion semantics, byte defaults, and TTL are
  unresolved Gate 1 confirmations.
- A local manifest does not prove authenticity if the host is compromised.
  Runner host compromise requires evidence quarantine and host replacement.
