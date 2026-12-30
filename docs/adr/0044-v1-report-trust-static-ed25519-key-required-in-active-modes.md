# ADR 0044: v1 report trust — a static Ed25519 public key, required in every active mode

- **Status:** Accepted
- **Date:** 2026-12-30
- **Deciders:** Repository maintainer
- **Related:** 0026 (pull-based report retrieval), 0028 (Safe-only publishing), 0033 (signed reports with versioned KMS-backed keys — Proposed), 0042 (relay enablement semantics)

## Context

The relay applies a verdict to an artifact only after the scanner report is
trusted, and ADR 0033's design (versioned, KMS-backed signing keys) is still
Proposed. Wiring the existing verifier (`security/scanner_report_verifier.py`,
built and tested, never connected) forced the v1 trust decisions:

1. **Where the report bytes come from.** The OpenAPI contract is explicit: the
   scanner API has no report endpoint. The status response names the report
   object (`report_ref`) and its digest (`report_sha256`); the marketplace
   reads the object from the private reports bucket with a read-only identity.
   The existing `HttpScannerClient.fetch_report` fetched a `/report` path that
   the contract does not define — fiction that would have 404'd against any
   contract-conformant scanner.
2. **What the public key is.** `SCANNER_REPORT_PUBLIC_KEY` existed as an
   unvalidated empty string with no decided format.
3. **When a missing key is fatal.** ADR 0042 made `off` fail-closed; the same
   question arises one level down: what happens when the relay runs and the
   key is absent?
4. **Who verifies.** The signature check must happen over the raw report bytes
   — once parsed into the port's `ScannerReport`, the signature is gone — and
   the job-binding checks (submission, binary hash/size) need the `ScanJob`,
   which the scanner adapter does not otherwise hold.

## Decision

1. **The report is fetched per the contract**: status → `report_ref` +
   `report_sha256` → `S3ReportObjectReader` (read-only, charset-checked
   references, bounded reads) → verification. `fetch_report` takes the `ScanJob`
   because the verification binds the report to *this* job's submission and
   binary; a report alone cannot be checked against them.
2. **The key is a PEM file path**, mounted like the mTLS material — keys are
   files, not environment blobs. The composition loads it at startup and
   refuses anything that is not an Ed25519 public key.
3. **A missing key is a startup failure in every active mode** (the settings
   validator rejects `shadow`/`enforce` without `SCANNER_ALLOW_FAKE` and
   without `SCANNER_REPORT_PUBLIC_KEY`). `SCANNER_ALLOW_FAKE` is the only
   exemption — the fake never reaches a real environment — and production
   rejects the fake outright. A worker that cannot verify reports does not
   start; there is no degraded mode in which reports are accepted unsigned.
4. **Verification is layered, not either/or.** The HTTP adapter verifies the
   signed report (digest, canonical form, Ed25519, schema, identity, binary
   binding, verdict against the status) before returning a report at all; the
   orchestrator then runs the baseline `StrictReportVerifier` as a second
   independent check against the job it is about to act on — which is also the
   only verification the fake path has. A failure at either layer raises, and
   the orchestrator's existing boundary fails the job.
5. **The reports bucket is the scanner environment's.** `S3_BUCKET_REPORTS` is
   a distinct bucket (validated distinct from quarantine and published); the
   marketplace's identity reads it and never writes. The scanner's mTLS
   credentials never include object-store access, so report fetching rides the
   worker's storage identity (worker credentials when configured, the logged
   API-identity fallback in development).

## Rationale

Fetching reports through the scanner API (an HTTP `/report` endpoint) was the
status quo's assumption and was rejected: it contradicts the checked-in
contract, conflates the control plane with the data plane, and would put
report bytes through the mTLS channel the contract deliberately keeps out of.

Accepting unsigned reports when no key is configured was rejected as a
"development convenience": the configuration that runs against a real scanner
is exactly the configuration where an unverified verdict is most dangerous,
and a degraded mode is a mode people leave on. Startup failure is loud,
correctable, and matches ADR 0042's fail-closed shape one level down.

Inlining the signature check into the orchestrator's `ReportVerifier` alone
was rejected: the orchestrator never holds the raw bytes, and pushing bytes
through the port would widen it for one adapter's needs. Verification lives
where the bytes and the key are; the orchestrator keeps its independent
binding check.

Static keys (no versioning, no KMS) are a v1 limitation, not a design: ADR
0033 remains the production target, and rotation here is a file swap plus a
worker roll.

## Consequences

**Good**

- A verdict now requires a report that passes digest, canonical-form,
  signature, schema, identity, binary-binding and verdict-against-status
  checks — the contract's "verifies its hash, schema, signature, and binary
  hash before applying a verdict", enforced in code.
- The fetch path matches the checked-in OpenAPI contract instead of an
  endpoint that does not exist.
- Every failure mode raises into the orchestrator's fail-closed boundary: an
  untrustworthy report fails the job; it can never become a verdict.

**Bad**

- One static key per environment: rotation is a manual file swap plus a worker
  roll, and a compromised key is trusted until it is swapped.
- Development against a real scanner now needs the key file mounted, or the
  workers refuse to start (the fake path is unaffected).

**Neutral**

- The reports bucket joins the deployment's IaC surface; the marketplace's
  identity needs read-only access to it, and the scanner's needs write access.
