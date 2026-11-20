# ADR 0025: Pin the Rust implementation choices

- Status: Accepted for design
- Date: 2026-11-20

## Decision

The future engine uses stable Rust with a pinned toolchain; Tokio for async,
Axum for HTTP, Serde and Schemars or generated types for contracts, thiserror
for typed errors, tracing for structured logs, Aya in the isolated eBPF crate,
yara-x for static rules, sha2 for hashing, and ed25519-dalek for signatures.

## Rationale

These choices provide maintained, typed primitives that fit the approved
service boundary and schema-first contract.

## Consequences

Dependencies require cargo-deny, cargo-audit, pinned lockfiles, license/advisory
review, and a documented reason for each addition. Unsafe code is forbidden
outside the separately reviewed eBPF crate.
