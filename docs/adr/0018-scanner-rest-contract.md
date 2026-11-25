# ADR 0018: Use asynchronous HTTPS REST as the scanner contract

- Status: Accepted for design; amendment proposed in ADR 0026
- Date: 2026-11-20

## Decision

The original design submitted jobs with `POST /v1/scan-jobs`, received
`202 Accepted`, and used signed callbacks plus
`GET /v1/scan-jobs/{job_id}` reconciliation. ADR 0026 amends that callback
decision: version 1 uses polling and a private report-object read instead.
OpenAPI 3.1 and JSON Schema remain the source contracts.

## Rationale

REST is easy to inspect and fits the existing Python service. The asynchronous
contract prevents a scan from holding an upload request open.

## Consequences

Both implementations must reject unknown fields and validate the same schemas.
Contract tests are required before deployment. The callback-based design is
historical and must not be implemented for version 1.
