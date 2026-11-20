# ADR 0022: Treat guest telemetry as hostile

- Status: Accepted for design
- Date: 2026-11-20

## Decision

Guest telemetry is bounded, strictly parsed, and cross-checked with host-side
network capture, filesystem diff, and resource accounting. Guest silence,
inconsistency, throttling, and event loss are recorded and cannot improve a
verdict.

## Rationale

The sample can tamper with or flood an in-guest collector.

## Consequences

The report includes `events_dropped`, integrity notes, and host-side evidence.
The guest agent communicates only over a bounded vsock protocol.
