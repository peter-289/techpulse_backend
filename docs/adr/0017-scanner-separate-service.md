# ADR 0017: Keep the scanner as a separate service

- Status: Accepted for design
- Date: 2026-11-20

## Decision

The scanner is a separate Rust service. The Python marketplace communicates
with it over a versioned HTTPS REST API. No PyO3 binding, FFI, subprocess, or
CLI shortcut is permitted.

## Rationale

Scanner parser failures, resource exhaustion, or sandbox failures must not
share a process, memory space, credentials, or host with the marketplace.
Independent deployment and scaling also make the boundary auditable.

## Consequences

The integration requires mTLS, timeouts, retries, circuit breaking, durable job
state, and contract tests. Local development uses a mock sandbox only.
