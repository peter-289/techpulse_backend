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

- `SoftwareService._persist_version_with_artifacts` now adds one durable
  `ScanJob` per artifact in the same unit-of-work transaction as the artifact
  aggregate. The job contains the artifact hash, size, quarantine key, and S3
  ETag when the storage adapter provides one.
- Upload endpoints no longer create legacy scan-report queue rows. PostgreSQL
  `scan_jobs` is the source of truth.
- Upload routes no longer call `ArtifactStager.stage` or create application
  staging files. They pass `ArtifactStreamUpload` request streams to
  `SoftwareService`; `LocalStorage.save_stream` and `S3Storage.save_stream`
  perform bounded hashing, size enforcement, quarantine persistence, and
  cleanup inside the storage adapter.
- `/artifacts` reads the latest scan-job state instead of hard-coding
  `completed`/`queued`.
- Both version and single-artifact download authorization paths are now routed
  through `SoftwareService`; `DownloadService` remains the final invariant
  check before URL signing.
- Object storage mode now uses `S3Storage`; its generic `open` operation reads
  only from the published bucket. Relay workers use the separate conditional
  quarantine stream operation.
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
