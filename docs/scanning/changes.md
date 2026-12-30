# Scanning Phase Changes

## Scope

This phase introduces the scan-job domain and orchestration boundary. Python
does not inspect archive or binary contents. It prepares metadata, submits
requests, polls the isolated scanner, verifies report identity/integrity, and
delegates Artifact state changes to `ArtifactLifecyclePort`.

## Added

### Domain

- `app/modules/scanning/domain/scan_job.py`
  - `ScanJob`
  - `ScanJobState`
  - `ScanVerdict`
  - strict queued/submitted/running/completed/failed transitions
- `app/modules/scanning/domain/ports.py`
  - `ScanRequest`
  - `ScannerClient`
  - `ReportVerifier`
  - `ArtifactLifecyclePort`

### Persistence

- `ScanJobModel` in `app/infrastructure/database/models/scan_job.py`.
- `ScanJobRepository` with:
  - job lookup;
  - due-job selection using `FOR UPDATE SKIP LOCKED`;
  - persistence of job state and verified report metadata.
- Alembic migration `a7c9e1f3b5d7_add_scan_jobs.py`.
- The migration adds:
  - ownership chain;
  - idempotency key;
  - expected object metadata;
  - scanner scheduling fields;
  - verdict/report audit fields;
  - promotion timestamp;
  - partial unique index allowing only one active job per artifact.

### Application and workers

- `ScanOrchestrator`:
  - enqueue;
  - submit;
  - poll;
  - verify;
  - complete/fail;
  - delegate lifecycle changes.
- `FakeScannerClient` for deterministic tests.
- `StrictReportVerifier` for identity, SHA-256, ETag, verdict-score checks.
- `app/workers/scanning_worker.py`.
- `scanning-worker` Docker Compose service.

## Safety boundaries

- The scanning module does not import Software, Version, or Artifact entities.
- Artifact state changes go through `ArtifactLifecyclePort`.
- No scanner code opens or parses artifact files.
- Report failures are converted to failed scan jobs and lifecycle failure
  commands.
- The scanner receives an idempotency key of `artifact_id:attempt`.

## Deliberate follow-up work

1. Wire upload transaction creation so each new Artifact and ScanJob are
   committed together.
2. Add the production mTLS scanner client.
3. Add signed-report verification with pinned key IDs and strict schema
   validation.
4. Store the complete verified report JSON in the report store.
5. Wire ARQ enqueue/reconciliation scheduling and finalization/promotion.
6. Add crash/retry tests for submit, report completion, and promotion.

## Validation

The scan-job foundation compiled at revision `a7c9e1f3b5d7`; the relay phase
extends it with migration `c8d4e6f8a1b2`.

## Scan relay phase

The relay phase adds ETag-pinned, bounded streaming from quarantine to an
admitted scanner. It computes SHA-256 and byte count in flight, never spools
artifact bytes, and uses PostgreSQL leases/fencing rather than Redis as the
source of truth. Transfer and control workers are separate pools; see
`docs/scan-relay/findings.md` and `docs/scan-relay/runbook.md`.
