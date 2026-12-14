# Scanner integration findings

Status: Fail-closed marketplace hold is implemented; scanner runtime and cloud
infrastructure remain unavailable.

Inspection date: 25 Nov 2026

## Executive summary

The marketplace is a Python 3.11 FastAPI service using async SQLAlchemy 2.x,
Alembic, PostgreSQL in Docker Compose, Redis, and a small in-process lifecycle
task mechanism. Uploads are streamed in chunks to a local temporary file and
hashed with SHA-256. Before the fail-closed hold was added, upload processing
invoked a synchronous local heuristic that read only the first 1 MiB and
searched for EICAR test markers. A Rust workspace already exists under
`scanner/`, but its API, report schema integration, static-analysis, telemetry,
and production sandbox components are still mostly placeholders.

The marketplace now persists new uploads as `scan_pending`, does not invoke the
local heuristic, and does not publish their versions. The rescan endpoint returns
503 until the pull-based integration can issue a verified report. Admin approval
cannot publish, legacy clean verdicts are rendered as unknown, and unsupported
platforms are rejected. Shadow/enforce settings are currently refused at startup:
the private scanner transport and object-storage adapter are not implemented.

## Existing scanner workspace inspected

The workspace is `techpulse_backend/scanner/` and already declares all 13
requested crates in its Cargo workspace. It has a pinned Rust toolchain file
(1.100.0), a `Cargo.lock`, and `deny.toml`. The workspace package declares
edition 2024 and Rust 1.85 as its minimum version. The current root manifest
does not define shared lint configuration; `scanner-core` and
`scanner-orchestrator` individually deny several Clippy panic/unwrap/indexing
lint classes.

Implemented groundwork currently visible in the Rust sources:

- `scanner-core` defines job state transitions, verdict/event types, validated
  sandbox specs and telemetry, bounded deadlines, verdict-required completion,
  and cleanup hooks.
- `scanner-schemas` has request, status, and signed-report types with
  validation.
- `scanner-sandbox` has a benign `MockSandbox` which emits a synthetic event
  and does not open or execute the referenced object.
- `scanner-orchestrator` has an in-memory mock lifecycle with timeout and
  failure-cleanup tests, but no durable queue or real sandbox lifecycle.
- `scanner-analysis` has structured counters, static-rule analysis, and treats
  model output as advisory; incomplete rule coverage yields Suspicious.
- `scanner-static` has bounded hash/signature checks and ZIP metadata/path
  validation without extraction. This is not a full malware analysis engine.
- `scanner-report` supports canonical JSON signing and Ed25519 verification.
- `scanner-testkit` verifies bounded, canonical Ed25519-signed simulator fixtures
  and converts their validated event records into normalized telemetry. These
  fixtures are data only; they are not executable payloads and do not produce a
  Safe verdict.
- `scanner-api` remains an Axum placeholder. No object-store reader, HTTP
  handlers, mTLS, durable job persistence, real detonation, or eBPF collector
  exists.

`docs/scanner/openapi.yaml`, `report.schema.json`, `threat-model.md`, and
`infrastructure.md`, plus ADRs 0017–0025, already exist in the checkout. They
are design artifacts, not evidence that the corresponding runtime controls are
implemented. Their design approval belongs at the next review gate.

The scanner workspace and several backend files had pre-existing worktree
changes; the marketplace guardrails described here are additional changes.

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

The route still stages and hashes multipart uploads locally. The previous
synchronous heuristic call has been removed. With the scanner runtime not
configured, persisted artifacts remain pending and are not publishable.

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

Uploads now persist as `scan_pending`; the local heuristic is not called.
`Version.publish()` still requires all artifacts to be `ACTIVE`, and the upload
service auto-publishes only when all artifacts are active. Pending artifacts
therefore remain held. Administrator `approve` is rejected and cannot publish.

The authenticated rescan route remains available:

`POST /api/v1/security/scan`

It returns HTTP 503 until the pull-based scanner can produce a verified Safe
report. It does not update artifact state or create a clean report.

Current upload behavior is:

```text
staged upload -> save artifact scan_pending -> persist queued/unknown report
               -> version remains draft and cannot be downloaded
```

## Domain status mapping

The existing enums are:

- Software: `draft`, `active`, `suspended`, `archived`, `deleted`.
- Version: `draft`, `published`, `deprecated`, `revoked`, `archived`, `deleted`.
- Artifact: `uploading`, `active`, `deleted`, `quarantined`, `scan_pending`,
  `scanning`, `scan_failed`, `blocked_suspicious`, `rejected_malicious`.

Pending and review-blocked artifacts can be attached to a draft version. A
version is still published only when all attached artifacts are active.

The current scan-report table stores provider, reference, status, verdict,
severity, reason, error message, and requested/started/completed timestamps.
New upload reports are written as `status=queued` and `verdict=unknown`.
Legacy `clean`/`safe` summaries are rendered as unknown because they lack a
verifiable signature.
The model does not currently store the versioned signed JSON report, report
hash/signature, job ID, schema version, rule/model/image versions, risk score,
events dropped, or callback replay data.

The new suspicious/malicious artifact states are additive, but no verified
scanner-result transition or review queue consumes them yet.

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

The reusable `app/modules/security/webhook_security.py` module now provides
raw-body HMAC verification, ±5-minute timestamps, Redis-backed nonce and
idempotency reservations, constant-time signature comparison, bounded request
body reading, two-key rotation, and an enqueue-before-acknowledge helper. No
payment route or callback endpoint was added. A future endpoint must provide a
durable `enqueue_once` outbox/queue and use its idempotency key to prevent
duplicate processing.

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
3. There is no asynchronous job state machine, idempotency key, signed report,
   hash verification, or reconciliation worker.
4. The binary is kept on local filesystem storage, not a private quarantine
   object store.
5. There is no SHA-256 recheck after storage retrieval to defeat swap-after-
   check attacks.
6. Existing scan reports are summaries and cannot hold the required signed,
   versioned audit report.
7. The current archive/type validation does not implement the scanner threat
   controls for bombs, links, nesting, or parser limits.
8. Pending, scanning, failed, suspicious-blocked, and malicious-rejected
   artifact states now exist, but no scanner result transition or review queue
   consumes them yet.

The integration flag defaults off. Until the pull-based scanner and private
object storage are implemented, uploads are held in `scan_pending`; they are not
silently treated as Safe. Shadow/enforce mode fails at startup rather than
falling back to the local heuristic.

## User-approved v1 decisions

- Linux only. Windows and macOS uploads must be rejected explicitly; they are
  never scanned or marked Safe.
- AWS S3 is the default storage provider. Use separate quarantine, reports, and
  published buckets with public access blocked, distinct KMS keys, access
  logging, and private VPC endpoints. The scanner role is read-only on
  quarantine, write-only on reports, and has no published-bucket access.
- Use Terraform/OpenTofu and a dedicated scanner account under the AWS
  Organization, separate logging and state/locking accounts, and separate
  staging and production accounts at minimum. Dev runs mock sandbox only.
  Detonation requires bare metal in an isolated subnet with egress denied and
  an SCP preventing that boundary from being reopened.
- Integration modes are `off`, `shadow`, and `enforce`; non-off operation is
  allow-listed to dev/staging, and production remains blocked until a human
  changes that guard. v1 is pull-based: the marketplace polls job status and
  verifies the signed report; no scanner callback exists in v1.
- Safe alone permits publication and the trust badge. Malicious is rejected
  with vendor-safe reasons. Suspicious stays blocked for explicit admin review;
  review actions require a reason and cannot publish. Any future malicious
  override requires a written reason, a second approver, and an audit record.
- Proposed retention defaults are quarantine Safe copies 7 days after verified
  publication; rejected/Malicious binaries 90 days; failed/invalid submissions
  14 days; reports listing lifetime plus 24 months; normalized telemetry 90
  days; guest artifacts deleted at teardown, except Suspicious/Malicious
  artifacts retained encrypted for 30 days; scanner logs 90 days hot and 12
  months archived. Counsel must confirm these defaults.
- Keep data in the marketplace's primary region without cross-region
  replication unless data-protection obligations require otherwise. Vendor
  terms must disclose that submissions are executed and analyzed.
- No payment logic is in scope. Build a reusable marketplace
  `webhook_security` module for future reuse: raw-body signature verification,
  five-minute timestamp tolerance, nonce replay protection, idempotency,
  constant-time comparison, body-size cap, quick 2xx acknowledgement, and
  two-key rotation.

## Remaining implementation boundary

The current checkout still lacks the scanner HTTP API, private S3 adapters and
IAM policies, mTLS deployment, report retrieval, wiring of the signed-report
verifier and binary-hash binding into the marketplace, durable jobs and polling,
Terraform/account infrastructure, and review-queue/audit workflows. A strict
Ed25519/schema/hash/identity verification helper exists but is not yet on the
upload or publication path. Configuration deliberately refuses shadow/enforce
until the private transport and object-storage adapter exist. Uploads remain
pending and cannot publish; the scanner is not operational and must not be
represented as such.
