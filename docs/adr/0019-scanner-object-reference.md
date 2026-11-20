# ADR 0019: Pass binaries by object reference

- Status: Accepted for design
- Date: 2026-11-20

## Decision

The marketplace stores uploads in a private quarantine store. Scan jobs carry
an object key and expected SHA-256; the engine reads with a scoped read-only
credential and recomputes the hash.

## Rationale

Binary data must not travel through the scanner API, and a second hash check
prevents a swap after the marketplace validates the upload.

## Consequences

Quarantine and published storage require separate credentials and policies. The
scanner cannot write quarantine or published objects.
