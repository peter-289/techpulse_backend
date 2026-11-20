# ADR 0024: Start with Linux artifacts

- Status: Accepted for design
- Date: 2026-11-20

## Decision

Phase one accepts Linux-oriented artifacts: ELF binaries, shell/script
packages, common archives, and supported Linux packages. Unsupported formats are
rejected explicitly and never marked Safe.

## Rationale

The first telemetry design uses Linux syscall/eBPF signals.

## Consequences

Windows and macOS require separate guest images, telemetry, rules, and review.
Their support remains an open product decision.
