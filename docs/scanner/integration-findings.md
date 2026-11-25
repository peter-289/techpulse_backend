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
  `deny_unknown_fields` on the request. Its current request still requires
  `callback_url`, which conflicts with the revised pull-based OpenAPI contract;
  that Rust type must be synchronized after Gate 1 approval. The report type is
  not represented there.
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
events dropped, or signed-report payload.

Suspicious and malicious behavior is therefore not represented as a distinct
completed verdict today. The only current negative path is a scanner result
with `is_clean=False`, which raises a domain error before persistence and
prevents the upload from being created. The approved additive artifact-state
mapping is:

- Pending and in flight: `scan_pending` then `scanning`.
- Verified Safe: eligible to become `active`; only this result may pass the
  enforce-mode publish gate or receive a trust badge.
- Suspicious: `blocked_suspicious`, unpublished and routed to an explicit admin
  queue. An admin may approve with a reason, reject, or request a rescan.
- Malicious: `rejected_malicious`, automatically rejected and unpublished.
  An override requires a written reason, a second approver, and an audit record.
- Scan error, timeout, invalid/unsupported input, or unverifiable report:
  `scan_failed`. Unsupported platforms are rejected at the upload boundary with
  a clear reason and never receive a Safe verdict.

These are proposed artifact review states; implementation and their exact
relationship to version status remain gated on design approval.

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
timestamps, errors, report reference/hash, and feature-gated ownership of the
state transition. Version 1 uses polling, so callback nonce/replay columns are
not needed for scanner results. No migration was added during this inspection
gate.

## Storage and object-store finding

The configured storage provider is `local` (`PACKAGE_STORAGE_BACKEND` exists in
settings, but the composition currently constructs `LocalStorage`). Files are
stored below the configured `UPLOAD_ROOT`, which defaults to a backend-local
`storage` directory and is `/app/storage` in Compose. Storage keys are
normalized and checked against the root to prevent traversal. Writes are staged
to a temporary sibling and atomically moved into place. Downloads are streamed
through the backend after entitlement/access checks and are protected by an
HMAC-signed URL.

No cloud object store or private quarantine bucket is configured in this
checkout. The selected design is AWS S3 with separate quarantine, reports, and
published buckets, distinct KMS keys, Block Public Access, private endpoints,
and centralized access logging. The scanner role is quarantine read-only,
reports write-only, and has no published-store permission. The marketplace
retains authority to publish only after report verification. Confirm the
marketplace's actual hosting provider and primary region before provisioning;
the Terraform skeleton is deferred until the design is approved.

## Authentication, polling, and future webhook hardening

Existing API authentication uses access cookies and bearer-token compatibility,
with database-backed session revalidation. Role checks are implemented through
the existing security dependencies. The current scanner/rescan endpoint is
authenticated as a normal marketplace endpoint; there is no separate
scanner-service principal, mTLS configuration, or private scanner connection.
Scanner API v1 is pull-based: the marketplace polls status over mTLS and reads
the signed report from the private reports bucket. The scanner does not call
into the marketplace, so scanner callback signature and replay handling are
not part of v1.

The payment webhook pattern described in the task is not present in this
checkout of the backend. Payment-related exception classes and gateway test
artifacts exist, but no registered payment webhook route or signature verifier
was found under `app/`. The closest existing signing convention is the
HMAC-SHA256 download URL signer and must not be reused as a webhook verifier.
Build a reusable `webhook_security` module for future webhook consumers, without
adding payment logic in this work. It must verify a signature over the capped
raw body before parsing; enforce an approximately five-minute timestamp
window; atomically reject reused nonces; process deliveries idempotently;
compare signatures in constant time; return quickly after durable enqueue; and
allow two active keys during rotation. Module implementation is deferred until
after Gate 1 design approval.

## Background processing and reliability implications

The application lifecycle starts an email recovery loop and connects Redis, but
does not start a durable worker. `asyncio.create_task` is used for audit writes;
those tasks are process-local and can be lost on process crash. FastAPI
`BackgroundTasks` is used for verification email work and has the same request
process lifetime limitations for a scanner-grade job.

The scanner integration therefore needs a separate durable job mechanism. The
approved architecture requires the Python marketplace to submit an idempotent
job after the upload transaction commits, poll/reconcile jobs, bound attempts
and age, and fail closed on engine outage, timeout, malformed report, hash
mismatch, signature failure, or schema mismatch.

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
7. There is no asynchronous job state machine, idempotency key, polling client,
   report signature/hash verification, or reconciliation worker.
8. Existing scan reports are summaries and cannot hold the required signed,
   versioned audit report.
9. The current archive/type validation does not implement the scanner threat
   controls for bombs, links, nesting, or parser limits.
10. The existing `ArtifactStatus.ACTIVE`/version publication invariant needs an
    additive pending/failed integration path rather than direct reuse for
    scanner jobs.

The integration mode must default to `off`, preserving existing behavior.
`shadow` submits jobs and stores results without gating current publication;
`enforce` gates publication on a verified Safe report matching the stored
SHA-256. A separate environment allow-list defaults to
`development,staging`; startup must refuse non-off mode elsewhere. The backend
uses `development` rather than `dev` for its development environment name.
Production also requires the real micro-VM backend and explicit human approval.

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

### Decisions supplied for the design revision

- AWS S3 is the default selection for the scanner's single object-storage
  provider. If deployment discovery confirms the marketplace already runs on
  another cloud, use that provider's equivalent consistently across the scanner.
  Terraform or OpenTofu will provision a dedicated provider account/project,
  with separate development, staging, and production environments preferred
  and a separate logging account.
- Linux is the only supported phase-one target. Unsupported platforms are
  explicitly rejected and never treated as Safe.
- Suspicious submissions are blocked for admin review; Malicious submissions
  are auto-rejected, with a reasoned, second-approver, audited override only.
- The meaning of admin approval/override for publication remains unresolved
  against the original Safe-only publishing hard stop. No manual action may
  bypass the Safe report gate pending explicit resolution (proposed ADR 0028).
- The environment-driven integration mode is `off` / `shadow` / `enforce`;
  startup refuses non-off mode unless the environment is allow-listed.
  `development,staging` are the proposed defaults, matching the backend's
  `development` spelling. Production is blocked by default.
- AWS PrivateLink plus mTLS is preferred for AWS-hosted marketplace traffic;
  VPN/WireGuard is the non-AWS option. Peering is only a PrivateLink fallback.
- Retention durations are proposed defaults pending counsel/privacy review.
- Scanner API v1 is pull-based: marketplace polls status, then reads and
  verifies the signed report from the private reports bucket. No callback route
  or callback URL is part of v1.
- No payment webhook exists. A shared `webhook_security` module is planned for
  later integration work; it will not include payment logic.

### Remaining questions before infrastructure implementation

1. What cloud hosts the deployed marketplace, and what is its primary region?
   The checkout itself only confirms local Docker Compose.
2. Are proposed retention durations, single-region residency, and vendor terms
   acceptable under counsel/privacy review?
3. May CI run the mock-only end-to-end feature flow with an explicit
   `development` environment override, while normal `test` remains outside the
   runtime allow-list?
4. Confirm the Terraform state account/bucket and locking method, and the
   cross-account IAM/VPC endpoint policy details, during infrastructure review.
5. Approve the layered egress design in proposed ADR 0027: network controls
   block packets while the SCP prevents unauthorized changes.
6. Resolve the admin-review policy conflict in proposed ADR 0028: can an admin
   publish a Suspicious or Malicious submission without a new verified Safe
   report, or are admin actions limited to rejecting, rescanning, or documenting
   a non-publishing exception?

## Gate 1 recommendation

The OpenAPI contract, threat model, infrastructure design, existing ADRs, and
proposed amendments now reflect the supplied decisions. Review these documents
and the remaining questions above before extending the Rust workspace,
implementing `webhook_security`, adding migrations, or creating infrastructure.
