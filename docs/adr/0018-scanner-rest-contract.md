# ADR 0018: Use asynchronous HTTPS REST as the scanner contract

- Status: Accepted for design
- Date: 2026-11-20

## Decision

The marketplace submits jobs with `POST /v1/scan-jobs`, receives `202 Accepted`,
and uses signed callbacks plus `GET /v1/scan-jobs/{job_id}` reconciliation.
OpenAPI 3.1 and JSON Schema are the source contracts.

## Rationale

REST is easy to inspect and fits the existing Python service. The asynchronous
contract prevents a scan from holding an upload request open.

## Consequences

Both implementations must reject unknown fields and validate the same schemas.
Contract tests are required before deployment.
