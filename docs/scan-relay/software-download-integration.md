# Software and download API flow audit

## Audit result

Before this milestone, the APIs were **not end-to-end on the scan-relay flow**:

- Uploads created `SCAN_PENDING` artifacts but did not create `scan_jobs`.
- Upload routes wrote a legacy `security_scan_reports` row after the artifact
  transaction; that row was not the durable relay queue.
- Artifact browsing hard-coded scan status from artifact status and could report
  quarantined artifacts as completed.
- Version downloads called `DownloadService` directly while artifact downloads
  called `SoftwareService`, leaving two public authorization paths.
- Object storage was not selected by the composition root for
  `PACKAGE_STORAGE_BACKEND=object`, and the generic download port had no
  published-object `open` implementation for S3.

## Implemented alignment

- `SoftwareService._persist_version_with_artifacts` adds one durable
  `ScanJob` per artifact in the same unit-of-work transaction as the artifact
  aggregate. The job contains the artifact hash, size, quarantine key, and the
  adapter's ETag (`QuarantineStore.stat`), so the relay reads the exact object
  that was stored.
- Upload endpoints create no legacy scan-report rows, and the dead writer that
  did (`scan_report_service.record_upload_scan_reports`) has been removed.
  PostgreSQL `scan_jobs` is the source of truth.
- Upload routes pass `ArtifactStreamUpload` request streams to
  `SoftwareService`; there is no application staging file and no staging port —
  `QuarantineStore.save_stream` (implemented by `S3Storage.save_stream`)
  performs bounded hashing, size enforcement, quarantine persistence, and
  cleanup inside the storage adapter. The generation-1 stager was removed with
  the filesystem storage generation (ADR 0041).
- `/artifacts` reads the latest scan-job state instead of hard-coding
  `completed`/`queued`.
- Both version and single-artifact download authorization paths are routed
  through `SoftwareService`; `DownloadService` remains the final invariant
  check before URL signing.
- S3-compatible object storage is the only storage generation: uploads land in
  the quarantine bucket, `PublishedStore.open` reads only the published bucket
  for the streaming serving route, and relay workers use the separate
  conditional quarantine stream operation. There is no local-filesystem mode
  and no backend switch.
- Downloads still require an active artifact with `promoted_at`, so queued,
  transferring, scanning, failed, suspicious, and malicious artifacts cannot
  be signed or served.

## Route architecture compliance

The software-management routers now contain no ORM models, SQLAlchemy
statements, database sessions, or direct query execution. The artifact browser
projection is defined by `ArtifactBrowserItem`, implemented by
`SQLAlchemySoftwareRepository.list_artifacts`, and exposed through
`SoftwareService.list_artifacts`.

The upload routes no longer call the legacy `record_upload_scan_reports`
service. Durable `scan_jobs` are created by the software application service in
the same unit-of-work transaction as the artifact aggregate.

The repository remains the only layer responsible for SQL. Routers translate
service/domain errors and render response schemas only.

The security scan views were also moved off the legacy
`security_scan_reports`/ORM route helpers. `SecurityScanQueryService` reads
durable `ScanJob` projections through repositories, so `/security/scans`,
`/security/scan-reports`, and `/security/summary` now report the same states as
the relay workers.

## Remaining deployment invariant

The worker composition must inject `ArtifactLifecycleService` with the approved
`ArtifactPromoter` before enabling scanner enforcement. A Safe report must
promote the ETag-pinned quarantine object and activate the artifact in the same
fail-closed workflow; no API route may perform that promotion.

Concretely, three things are still missing between a committed `ScanJob` row
and an activated artifact:

1. No producer enqueues the first relay job. The upload path commits the
   `ScanJob` row; nothing wakes `scanning-transfer`, and the control worker's
   `reconcile_scan_jobs` has no trigger of its own (no arq cron, no startup
   hook).
2. The arq settings classes in `app/workers/scanning_worker.py` define no
   `on_startup`, so the worker context lacks `scan_job_repository`,
   `scan_orchestrator`, `quarantine_store` and `scanner` — every job would
   fail with a `KeyError` the moment one arrived.
3. `ScanOrchestrator`, `ArtifactLifecycleService`, the three `S3*` port views
   and both scanner clients are never constructed in production code;
   `SCANNER_INTEGRATION_MODE` and `SCANNER_ALLOW_FAKE` are validated but read
   by nothing.

Until those land, artifacts remain `SCAN_PENDING` forever and no uploaded
artifact is downloadable — fail-closed by construction, which is the safe
direction, but the pipeline is not end-to-end. See ADR 0041 for the storage
side of the same boundary.
