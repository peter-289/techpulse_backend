# ADR 0030: Use a bounded guest protocol and host-verified telemetry

- Status: Proposed
- Date: 2026-11-25
- Related: ADR 0021, ADR 0022, ADR 0029

## Context

The guest runs attacker-controlled software. Its agent and telemetry are
therefore untrusted, especially after payload launch. The runner needs a
bounded way to inject a verified artifact, start a validated run plan, collect
events, and determine whether the guest completed cleanly.

## Decision

Use a host-initiated, versioned, length-prefixed protocol over vsock with a
strict schema, a hard frame-size ceiling, bounded item counts, and deadlines
on every read. Unknown fields, invalid state transitions, oversized frames,
hash mismatches, and missed heartbeats terminate the job with an integrity
note; they never produce a Safe result. Messages cover handshake, chunked
hash-verified injection, run, bounded event batches, heartbeat, and exit.

The small guest agent runs from a signed, versioned image. It validates the
run manifest, drops privileges, and launches the payload in its own PID,
mount, and network namespaces without shell interpolation. It has no secrets
and no communication path other than vsock. eBPF collection starts before
payload execution. Normalize accepted data into immutable, validated
`SyscallEvent` values with bounded strings and per-kind/global event budgets.

The host independently records tap traffic, sinkhole requests, overlay
filesystem changes, cgroup usage, and VM lifecycle. Host evidence wins when
guest and host evidence disagree. A mismatch, event loss, throttling,
unexpected silence, or protocol fault is preserved in the report. An
unresolved mismatch, missed heartbeat, protocol fault, or loss above the
approved threshold raises the minimum concern. Rebuild the process tree from
bounded event data.

## Rationale

Length and count limits constrain parser and memory exposure. Host-side
evidence prevents a compromised guest agent from being the sole authority
about network and file activity. Starting eBPF before launch captures events
from the beginning of execution, but does not make guest telemetry
tamper-proof.

## Consequences

- Protocol, event, and report schemas require explicit versions and
  compatibility tests; malformed input fails closed.
- A kernel exploit may blind or falsify guest eBPF. Host capture and overlay
  diff mitigate selected discrepancies but cannot prove complete observation.
- Event-budget drops and throttling are visible in reports and metrics.
- The protocol encoding and exact frame, event, and timeout budgets require
  implementation-level review before they are frozen.
