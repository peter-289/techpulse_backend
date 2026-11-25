# ADR 0026: Use pull-based report retrieval in scanner API v1

- Status: Accepted for design
- Date: 2026-11-25
- Related: ADR 0018

## Context

The original D2 contract included signed callbacks from the scanner to an
internal marketplace endpoint. That creates a scanner-to-marketplace network
path and requires callback URL validation, callback replay storage, and
marketplace ingress. The marketplace can instead reconcile asynchronous work
by polling the scanner's existing job-status endpoint.

## Decision

Version 1 has no scanner callback endpoint and no `callback_url` in a job
request. The marketplace submits a job over mTLS, then polls
`GET /v1/scan-jobs/{job_id}`. A completed response carries an opaque
`report_ref` and `report_sha256`; the marketplace retrieves that object from
the private reports bucket using a separate, read-only IAM role. It verifies
the report digest, schema, signature using the public key for the report's
`key_id`, job/submission identity, and binary SHA-256 before storing the report
or applying any verdict. The API returns a bounded status response, not report
contents or arbitrary URLs.

The scanner has no route into the marketplace network. If callbacks are
introduced later, they require a separate reverse PrivateLink and a new ADR.

## Rationale

Polling reuses the authenticated control-plane connection and removes
scanner-initiated network access to the marketplace. The private object-store
read preserves the report-size and separation-of-duties requirements without
putting report contents or binary contents on the scanner API.

## Consequences

- The marketplace needs a bounded polling/reconciliation worker and scoped
  reports-bucket read access.
- Report references are opaque object keys, never arbitrary URLs.
- The signed report identifies its signing key with `key_id`; the public-key
  set and rotation overlap are specified in ADR 0033. Algorithm changes that
  affect report validation require a versioned schema/contract update.
- Version 1 does not need scanner callback signatures, callback nonces, or a
  marketplace callback endpoint. Signed reports and mTLS remain mandatory.
- Polling intervals and maximum job age must be bounded; every timeout or
  unverifiable result fails closed.
