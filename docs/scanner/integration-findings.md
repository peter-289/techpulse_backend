# Scanner integration findings

Status: Gate 1 inspection only. The existing Rust workspace and scanner design
artifacts were read; no scanner runtime API, marketplace integration, migration,
or infrastructure was added or changed in this gate.

Inspection date: 25 Nov 2026

## Executive summary

The marketplace is a Python 3.11 FastAPI service using async SQLAlchemy 2.x,
Alembic, PostgreSQL in Docker Compose, Redis, and a small in-process lifecycle
task mechanism. Uploads are streamed in chunks to a local temporary file and
hashed with SHA-256, but the current upload flow then invokes a synchronous
scanner adapter before the domain transaction is saved. The current scanner is
`LocalHeuristicScanner`: it reads only the first 1 MiB and searches for the
EICAR test markers. A Rust workspace already exists under
`scanner/`, but its API, report schema integration, static-analysis, telemetry,
and production sandbox components are still mostly placeholders.

When that scanner reports clean, the application creates an `ACTIVE` artifact
and immediately publishes the version. If no scanner is injected, the service
returns a clean `noop` result. These are existing fail-open behaviors and are
not compatible with the approved scanner architecture. They must remain
unchanged with the scanner feature disabled, and must not be used by a future
scanner-gated path.

## Existing scanner workspace inspected

The workspace is `techpulse_backend/scanner/` and already declares all 13
requested crates in its Cargo workspace. It has a pinned Rust toolchain file
(1.100.0), a `Cargo.lock`, and `deny.toml`. The workspace package declares
edition 2024 and Rust 1.85 as its minimum version. The current root manifest
does not define shared lint configuration; `scanner-core` and
`scanner-orchestrator` individually deny several Clippy panic/unwrap/indexing
lint classes.

Implemented groundwork currently visible in the Rust sources:

- `scanner-core` defines the job-state enum and transition checks, verdict and
  event kinds, a constructor-validated `SyscallEvent`, sandbox spec/telemetry
  structs, and `Sandbox` / `SandboxFactory` traits.
- `scanner-schemas` has request and state/verdict types, with
  `deny_unknown_fields` on the request. The report type is not represented
  there.
- `scanner-sandbox` has a benign `MockSandbox` which emits a synthetic event
  and does not open or execute the referenced object. `SandboxGuard` is only a
  holder/take wrapper; it does not itself guarantee cleanup on drop.
- `scanner-orchestrator` has an in-memory lifecycle function and a mock happy
  path plus a timeout/failure cleanup test. It has no durable queue, leases,
  retry/reaper service, per-state deadlines, or cancellation supervision.
- `scanner-analysis` has structured counters and a small rules analyzer. The
  advisory policy currently chooses the model result if either its risk score
  or verdict rank is higher. That condition can select a lower-ranked verdict
  when the model score is higher, so the current policy does not yet enforce
  the required no-downgrade invariant. Analyzer failures are not represented.
- `scanner-report` signs and verifies caller-supplied bytes and hashes those
  bytes; canonical JSON serialization and a report model/builder are not
  implemented.
- `scanner-api` is an empty Axum placeholder. The execution, static,
  telemetry, guest-agent, eBPF, and testkit crates contain placeholders only.
  No object-store reader, hash recheck, HTTP handlers, mTLS, callback sender,
  durable job persistence, real sandbox, eBPF collector, or executable benign
  simulator was found.

`docs/scanner/openapi.yaml`, `report.schema.json`, `threat-model.md`, and
`infrastructure.md`, plus ADRs 0017–0025, already exist in the checkout. They
are design artifacts, not evidence that the corresponding runtime controls are
implemented. Their design approval belongs at the next review gate.

The scanner workspace files, some backend files, `Cargo.lock`, and
`scanner/target/` are already modified or untracked in the worktree. These
pre-existing changes were inspected but not altered in this inspection step.

## Backend stack and conventions

| Concern | Finding |
|---|---|
| Web framework | FastAPI 0.115 with Uvicorn; application entry point is `app/main.py`. |
| Runtime | Python 3.11 slim Docker image, non-root `appuser`. |
| ORM/database | SQLAlchemy 2.0 async sessions; PostgreSQL 16 in Compose; SQLite/aiosqlite is used by some tests. Alembic owns schema changes. |
| Dependency injection | FastAPI dependencies and bounded-context composition modules. Software wiring is in `app/modules/software_management/dependencies.py`. |
| Queue/background work | No durable application job queue is currently wired. FastAPI `BackgroundTasks` is used for verification email; `asyncio.create_task` is used for audit writes and the email-recovery lifecycle loop. Redis is connected as an optional service, but no scanner queue/worker exists. |
| Transactions | `UnitOfWork` and async SQLAlchemy sessions. Upload persistence saves the aggregate through the software repository, then dispatches domain events after commit. Scan-report persistence uses a separate `AsyncSession` and commits explicitly. |
| Logging/audit | Structured application logging plus `AuditMiddleware`, which records API requests and security alerts. Audit writes are asynchronous best effort. Sensitive request data is not intended to be logged. |
| Tests | Pytest/pytest-asyncio, unit/integration tests, architecture tests, and import/route surface checks. |

Relevant dependency pins include `fastapi`, `uvicorn`, `SQLAlchemy`, `asyncpg`,
`alembic`, `redis[asyncio]`, `arq`, `httpx`, `cryptography`, and `python-jose`.
Although `arq` is installed, no ARQ worker or queue integration was found in the
application code or Compose file.

## Upload path as implemented today

The primary route is:

`POST /api/v1/software-management/upload`

There is also a version route:

`POST /api/v1/software-management/{software_id}/versions/upload`

Both routes require the existing authenticated-user dependency and accept
multipart form data. The first route accepts category, software metadata,
version, visibility, price/currency, release notes, and one or more `files`.
The second accepts a version, release notes, and one or more `files`.

The route calls `LocalArtifactStager.stage()` for every incoming file before the
application service runs. Staging:

1. Creates a `NamedTemporaryFile` on local disk.
2. Reads the upload in 1 MiB chunks.
3. Computes SHA-256 incrementally.
4. Counts bytes and rejects the upload once the configured limit is exceeded.
5. Returns an immutable `ArtifactUpload` containing the temp path, size, MIME
   hint, original filename, and SHA-256.
6. Deletes the staged file in the route's `finally` block.

Configuration currently defines:

- `PACKAGE_UPLOAD_MAX_SIZE_BYTES`: default 5 GiB.
- `PACKAGE_UPLOAD_CHUNK_SIZE_BYTES`: default 1 MiB, but the current
  `UploadLimits` wiring uses its own 1 MiB default rather than reading this
  setting.
- `PACKAGE_USER_QUOTA_BYTES`: configured, but no scanner integration was found
  using it in the upload path.
- `PACKAGE_UPLOAD_RATE_LIMIT` and window: configured; enforcement is handled by
  the existing security/rate-limit infrastructure where wired.

The current validation checks that a file is non-empty, has a safe basename,
has a filename no longer than 255 characters, and has a MIME value no longer
than 255 characters. It does not provide the scanner phase's required Linux
artifact/type detection, archive extraction limits, symlink/hard-link policy,
or quarantine object-store semantics.

## Current scan and publish behavior

`SoftwareService._process_artifact()` calls the `MalwareScanner` port before
storing the artifact. The service passes the local temp path, filename, client
MIME hint, and staged SHA-256 to the scanner.

The production composition currently resolves
`app.infrastructure.external_apis.scanner_service.malware_scanner.get_malware_scanner()`.
The only configured provider is `local`, implemented by `LocalHeuristicScanner`.
It reads at most 1 MiB and searches for the EICAR test markers
`EICAR-STANDARD-ANTIVIRUS-TEST-FILE` and `X5O!P%@AP`. It returns a small
`MalwareScanResult` containing `is_clean`, provider, reference, and an optional
reason. No network call, job ID, callback, signed report, timeout, retry, or
reconciliation exists.

There is also an admin/user-visible rescan route:

`POST /api/v1/security/scan`

It copies an existing artifact from local storage into another local temporary
file, invokes the same scanner, updates the artifact status, and persists a
summary report. It is synchronous despite returning HTTP 202. It is not an
implementation of the approved external scanner contract.

The critical current behavior is:

```text
staged upload -> local scan in marketplace process -> save artifact ACTIVE
               -> if all artifacts ACTIVE, publish version immediately
```

If no scanner is supplied to `SoftwareService`, `_scan_file()` returns a clean
`noop` result. That is an explicit fail-open path and must not be used by the
future scanner-gated flow.

## Domain status mapping currently present

The existing enums are:

- Software: `draft`, `active`, `suspended`, `archived`, `deleted`.
- Version: `draft`, `published`, `deprecated`, `revoked`, `archived`, `deleted`.
- Artifact: `uploading`, `active`, `deleted`, `quarantined`.

There are no existing `scanning`, `scan_failed`, `safe`, `suspicious`, or
`malicious` enum values in the shared enum module.

The software aggregate only permits an artifact to be attached when its status
is `ACTIVE`. A version is published when all attached artifacts are active.
Consequently, the current model cannot represent a pending external scan while
retaining an unpublished upload without adding an additive state/job design.

The current scan-report table stores provider, reference, status, verdict,
severity, reason, error message, and requested/started/completed timestamps.
Successful upload scans are written as `status=completed` and `verdict=clean`.
The model does not currently store the versioned signed JSON report, report
hash/signature, job ID, schema version, rule/model/image versions, risk score,
events dropped, or callback replay data.

Suspicious and malicious behavior is therefore not represented as a distinct
completed verdict today. The only current negative path is a scanner result
with `is_clean=False`, which raises a domain error before persistence and
prevents the upload from being created. The requested future mapping
(`Safe` -> safe, `Suspicious`/`Malicious` -> review-specific blocked states,
in-flight -> scanning, failures -> scan failed) is not yet implemented.

## Persistence and migrations

The relevant tables are:

### `sms_softwares`

Defined in `app/infrastructure/database/models/software.py`. It stores the
software owner, optional category, name, description, software status,
visibility, pricing, access policy, timestamps, and download counters.

### `sms_versions`

Stores a software version, release notes, version status, lock version,
timestamps, and publication/deprecation/revocation timestamps. It has a unique
constraint on `(software_id, version)`.

### `sms_artifacts`

Stores the artifact ID, version ID, local logical `storage_key`, filename, MIME
hint, SHA-256 (`file_hash`), size, status, quarantine reason, and timestamps.
It has indexes on hash, version/status, creation time, and version foreign key.

### `security_scan_reports`

Added by Alembic revision `d7e8f9a0b1c2`. It stores one historical summary per
scan attempt, linked to artifact, software, and version. It has indexes for
artifact/time, software/time, and status/verdict.

There is no scan-job table. A future additive migration will need to preserve
existing rows and introduce job idempotency, engine job ID, state, attempts,
timestamps, errors, report reference/hash, callback replay protection, and
feature-gated ownership of the state transition. No migration was added during
this inspection gate.

## Storage and object-store finding

The configured storage provider is `local` (`PACKAGE_STORAGE_BACKEND` exists in
settings, but the composition currently constructs `LocalStorage`). Files are
stored below the configured `UPLOAD_ROOT`, which defaults to a backend-local
`storage` directory and is `/app/storage` in Compose. Storage keys are
normalized and checked against the root to prevent traversal. Writes are staged
to a temporary sibling and atomically moved into place. Downloads are streamed
through the backend after entitlement/access checks and are protected by an
HMAC-signed URL.

No S3, GCS, Azure Blob, private quarantine bucket, object versioning policy,
KMS separation, or scanner read-only object-store credential was found.
The future design must introduce a storage port and provider adapter without
allowing the scanner to write to the published store.

## Authentication, internal endpoints, and callbacks

Existing API authentication uses access cookies and bearer-token compatibility,
with database-backed session revalidation. Role checks are implemented through
the existing security dependencies. The current scanner/rescan endpoint is
authenticated as a normal marketplace endpoint; there is no separate
scanner-service principal, mTLS configuration, private callback listener,
Ed25519 callback verification, nonce store, or replay window.

The payment webhook pattern described in the task is not present in this
checkout of the backend. Payment-related exception classes and gateway test
artifacts exist, but no registered payment webhook route or signature verifier
was found under `app/`. The closest existing signing convention is the
HMAC-SHA256 download URL signer, which is not suitable as a replacement for the
required Ed25519 callback signature and must not be reused for that purpose.

The future callback endpoint must be internal-only, authenticated by mTLS and
validated with timestamp, nonce, signature, report hash, schema, and idempotent
state transition checks. It must return quickly and defer any report fetch or
heavy work to a durable worker.

## Background processing and reliability implications

The application lifecycle starts an email recovery loop and connects Redis, but
does not start a durable worker. `asyncio.create_task` is used for audit writes;
those tasks are process-local and can be lost on process crash. FastAPI
`BackgroundTasks` is used for verification email work and has the same request
process lifetime limitations for a scanner-grade job.

The scanner integration therefore needs a separate durable job mechanism. The
approved architecture requires the Python marketplace to submit an idempotent
job after the upload transaction commits, reconcile missed callbacks, bound
attempts and age, and fail closed on engine outage, timeout, malformed report,
hash mismatch, signature failure, or schema mismatch.

## Security and fail-closed gaps to carry into design gate

The following are confirmed gaps, not implementation recommendations silently
applied in this gate:

1. The scanner currently runs inside the Python marketplace process.
2. The default local scanner can return clean on a prefix-only heuristic.
3. A missing scanner dependency is treated as clean (`noop`).
4. Upload persistence and publication are synchronous and immediate.
5. The binary is kept on local filesystem storage, not a private quarantine
   object store.
6. There is no SHA-256 recheck after storage retrieval to defeat swap-after-
   check attacks.
7. There is no asynchronous job state machine, idempotency key, callback,
   report signature, report hash verification, or reconciliation worker.
8. Existing scan reports are summaries and cannot hold the required signed,
   versioned audit report.
9. The current archive/type validation does not implement the scanner threat
   controls for bombs, links, nesting, or parser limits.
10. The existing `ArtifactStatus.ACTIVE`/version publication invariant needs an
    additive pending/failed integration path rather than direct reuse for
    scanner jobs.

The future feature flag must default off. With it off, existing marketplace
behavior remains unchanged as required by the task. With it on, the upload path
must not call a scanner implementation in the Python process and must not
publish unless a verified `Safe` report matches the stored SHA-256.

## Confirmed and unresolved assumptions

### Confirmed from code

- Backend framework: FastAPI/Uvicorn.
- ORM/database: async SQLAlchemy with PostgreSQL in Compose and Alembic.
- Queue: no scanner queue/worker is wired; Redis and ARQ are installed but
  unused for this purpose.
- Current storage: local filesystem adapter.
- Current upload limit default: 5 GiB; staging chunk default: 1 MiB.
- Current scanner: local EICAR-marker heuristic.
- Existing scan report table: `security_scan_reports`.
- Existing product states: software/version/artifact enums listed above.
- Current publish behavior: all-active artifacts cause immediate version
  publication.

### Open questions for Gate 1 review

1. Which production object-storage provider should implement quarantine and
   reports (AWS S3, GCS, Azure Blob, or another approved provider)?
2. Which IaC tool and cloud/account boundary should be used for the dedicated
   scanner environment?
3. Does the product require Windows or macOS submissions? The approved phase-one
   design supports Linux artifacts only unless a separate guest/telemetry design
   is approved.
4. In the existing review workflow, should Suspicious and Malicious submissions
   be rejected immediately, or remain as explicit blocked review states for an
   administrator? The current backend has no such states.
5. What exact feature-flag configuration mechanism is approved for the
   marketplace and how will rollout be restricted to test environments first?
6. What private network mechanism will connect the marketplace to the scanner
   control plane?
7. What retention periods and data residency requirements apply to quarantine,
   reports, telemetry, and guest artifacts?
8. Which payment webhook implementation should be used as the callback hardening
   reference, since no payment webhook route was found in this checkout?

## Gate 1 recommendation

Do not extend the Rust workspace or begin the Python integration until the open
questions above are resolved or explicitly accepted. The OpenAPI, report
schema, threat model, infrastructure document, and ADRs 0017–0025 are already
present, but their presence does not establish approval. The next gate is
human review of those design artifacts and the open decisions before any
further implementation or migrations.
