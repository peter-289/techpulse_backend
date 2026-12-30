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

## Resolved: the worker composition (phase 11)

The invariant above — the worker composition must inject
`ArtifactLifecycleService` with the approved `ArtifactPromoter` before scanner
enforcement is enabled, and no API route may perform that promotion — is now
built and verified end to end
(`tests/integration/test_scan_relay_pipeline.py`):

1. **The producer exists.** `ControlWorkerSettings` runs `reconcile_scan_jobs`
   on an arq cron (`run_at_startup`, every `RELAY_CONTROL_POLL_SECONDS`): it
   recovers expired transfer leases and turns due `ScanJob` rows into
   `scanning-transfer` / `scanning-control` wake-ups. The upload path still
   commits the row and touches nothing in Redis.
2. **The worker context exists.**
   `app/modules/scanning/infrastructure/scan_context.py` builds, per
   worker process: the repository on a worker-owned session, the quarantine
   store view and promoter (on the worker S3 identity when configured), the
   scanner client, `StrictReportVerifier`, `ArtifactLifecycleService` with the
   promoter, and the orchestrator. `on_startup` / `on_shutdown` hook them into
   arq.
3. **The scanner clients are constructed from settings.** `SCANNER_ALLOW_FAKE`
   or a fake/local vendor selects `FakeScannerClient` (development only;
   production rejects both); anything else builds `HttpScannerClient` with the
   mTLS material the validator enforces.
4. **Publication is wired.** The last artifact's Safe verdict publishes its
   version in the same transaction (compare-and-set on the version row,
   `VersionPublishedEvent` dispatched with the transition), which is what makes
   the artifact downloadable through the existing signed-URL flow.

Enablement remains fail-closed: `SCANNER_INTEGRATION_MODE=off` without
`SCANNER_ALLOW_FAKE` starts the workers inert and artifacts stay `SCAN_PENDING`
until an operator opts in. See ADR 0042 for the mode semantics and the serial
pool constraint, and `docs/scan-relay/runbook.md` for operating it.

Signed-report verification is wired (phase 14): the scanner API carries no
report endpoint per the OpenAPI contract, so `HttpScannerClient.fetch_report`
reads the status response (which names the report object and its digest),
reads the signed bytes from the private reports bucket
(`S3ReportObjectReader`, read-only), and verifies digest, canonical form,
Ed25519 signature, schema, job/submission identity, binary binding and verdict
against the status before a verdict is returned. The orchestrator's baseline
`StrictReportVerifier` remains as a second independent check — and as the only
verification the fake-scanner path has. `SCANNER_REPORT_PUBLIC_KEY` (the path
to the Ed25519 PEM) is required in every active mode; a worker that cannot
load it does not start. See ADR 0044.

Still open, by design: report-key rotation (v1 trusts one static key per
environment) and the legacy `security_scan_reports` counts in the admin
overview (the table is read, not written, since phase 10; moving those counts
onto `ScanJob` projections needs a migration).
