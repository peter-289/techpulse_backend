# ADR 0033: Sign reports with versioned KMS-backed keys

- Status: Proposed
- Date: 2026-11-25
- Related: ADR 0018, ADR 0019, ADR 0026, ADR 0028

## Context

The marketplace applies verdicts only after validating a report and matching
its binary hash. Report signatures must remain verifiable across key rotation
without exposing private key material to the scanner host, guest, repository,
or marketplace.

## Decision

Store canonical, schema-versioned JSON reports in the private reports store.
The signed report contains a `key_id`, report/schema version, job and
submission identity, binary SHA-256, verdict, score and evidence references,
scanner/rule/model/base-image versions, and integrity notes. Sign the canonical
report using an asymmetric KMS key; the private key is never exported.

Publish a versioned public-key set to the marketplace over the authenticated
private service boundary. During rotation, retain old public keys for
verification for at least the maximum report lifetime and operational
reconciliation window. The marketplace selects a key only by the report's
`key_id`, verifies the signature and report digest, and rejects unknown keys,
algorithms, schemas, or mismatches.

Prefer Ed25519 when supported by the selected KMS region and SDK. If unavailable,
stop for review and update the schema/contract through an explicit versioned
decision before using ECDSA P-256. Do not silently substitute algorithms or
move signing into the runner.

## Rationale

KMS-backed signing limits key exposure and allows independent marketplace
verification. An explicit key identifier supports overlap during rotation
without weakening signature validation.

## Consequences

- Region, KMS asymmetric-key support, canonicalization, and public-key
  distribution need verification before implementation.
- Key rotation, revocation, compromise response, and retention windows need
  runbooks and tests.
- The current report schema lacks `key_id`; contract/schema changes must be
  versioned and accepted before code is written.
