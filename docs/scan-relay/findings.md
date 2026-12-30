# Scan relay and Kubernetes architecture findings

Status: **Gate 1 inspection complete — implementation intentionally not started.**

This document records the current repository shape, the gaps that must be
closed, and the decisions needed before implementation. It preserves the
existing lifecycle and storage boundaries: quarantine is not a download source,
publication remains behind the artifact lifecycle/promotion gate, and Python
must never inspect artifact contents.

## 1. Current implementation

### Scan-job domain and persistence

- `app/modules/scanning/domain/scan_job.py` currently models
  `queued`, `submitted`, `running`, `completed`, `failed`, and `cancelled`.
- The target relay flow needs `queued`, `transferring`, `scanning`,
  `completed`, `failed`, and `cancelled`. Existing `submitted` and `running`
  rows require an explicit migration policy.
- `ScanJob` stores artifact identity, object metadata, scanner identifiers,
  polling/report metadata, and lifecycle timestamps, but has no vendor,
  transfer-attempt, lease-owner, lease-expiry, heartbeat, fencing-token, or
  `next_attempt_at` fields.
- `ScanJobModel` and migration `a7c9e1f3b5d7` have the same limitations. The
  active-artifact partial unique index covers only the old active states.
- `ScanJobRepository.due()` uses `FOR UPDATE SKIP LOCKED`, but it does not
  claim rows durably, enforce leases or fencing, or apply global/per-vendor
  concurrency caps. A row lock alone is not sufficient across worker
  transactions or crashes.
- Existing idempotency is the unique `idempotency_key`; it must remain
  authoritative for retries and scanner admission.

### Orchestration and scanner boundary

- `ScanOrchestrator` currently submits scanner metadata and polls status/report
  through a single `ScannerClient` abstraction.
- The current port has no scanner admission/capacity response, streaming upload
  operation, batched status operation, or explicit relay completion contract.
- `StrictReportVerifier` currently matches the report to an ETag. The new
  contract must retain ETag pinning for the quarantine read and promotion, but
  verify the report against the SHA-256 and byte count observed during relay.
- The existing fake scanner is useful for unit tests but must gain deterministic
  capacity, busy, failure, and report-mismatch modes. It cannot be used by a
  production worker.
- Existing lifecycle calls must be fenced so a stale worker cannot mark an
  artifact scanning, complete it, or promote it after lease loss.

### Storage

- `QuarantineStore` currently exposes `save`, `stat`, `exists`, and `delete`,
  but no bounded `open_stream` operation.
- `S3Storage` has a shared client/configuration and uses `head_object` for
  metadata. It does not yet provide a worker-only conditional streaming read
  with `If-Match`, exact range/chunk handling, or in-flight size/SHA-256
  verification.
- The adapter already rejects unsafe keys, keeps quarantine and published
  buckets distinct, and only presigns published objects. Those boundaries must
  remain.
- API credentials and worker credentials are not yet separate in settings or
  deployment. The intended split is:
  - API: write quarantine and sign published URLs.
  - Transfer worker: read quarantine; copy/delete only where explicitly
    required by lifecycle operations.
  - Scanner: no marketplace object-storage credentials.

### Workers and local deployment

- `app/workers/scanning_worker.py` is one ARQ pool containing submit and poll
  functions, with no transfer/control separation, startup dependency checks,
  lease heartbeat, graceful drain, or probes.
- `docker-compose.yml` has one scanning worker and Redis dependency. It has no
  production Kubernetes layout, KEDA object, PodDisruptionBudget, network
  policy, service-account/IAM binding, or restricted worker security context.
- Redis is currently a wake-up/queue dependency. PostgreSQL must remain the
  source of truth for claims, leases, fencing, caps, and state transitions.
- There is no verified PgBouncer configuration. Connection budgeting must be
  designed against the actual PostgreSQL/PgBouncer topology rather than
  assuming direct connections.

### Configuration and scanner infrastructure

- `AppSettings` contains generic S3, Redis, and legacy local malware-scanner
  settings. It has no relay chunk, timeout, lease, cap, worker-pool,
  admission, mTLS, report, or Prometheus scaling settings.
- Scanner integration is deliberately disabled until a pull-based transport
  and private object-storage adapter exist. The current local heuristic scanner
  is not an acceptable production scanner path.
- `docs/scanner/openapi.yaml`, `docs/scanner/threat-model.md`, and
  `docs/scanner/infrastructure.md` establish a private, mTLS, pull-based
  scanner boundary and signed reports, but describe proposed infrastructure;
  no deployed scanner endpoint or mTLS material is present in this repository.
- No Helm, Kustomize, or other Kubernetes manifests are present.

## 2. Required relay invariants

The implementation must enforce these invariants, including on retries and
worker crashes:

1. Python relays opaque quarantine bytes only. It must not parse, buffer the
   complete object, write the object to disk, log contents, or expose a
   quarantine URL.
2. Every read is pinned to the persisted ETag using conditional object access.
   A changed/missing object fails closed.
3. The relay counts bytes and computes SHA-256 while streaming in bounded
   chunks (default 4 MiB); it rejects early/late size mismatches and hash
   mismatches.
4. Scanner admission occurs before bytes move. A busy/rejected admission does
   not consume a transfer attempt.
5. Transfer and control workers use separate ARQ queues/pools and separate
   caps. PostgreSQL claims use `SKIP LOCKED`, leases, heartbeats, fencing
   tokens, and global/per-vendor limits.
6. A stale lease holder cannot mutate state or invoke lifecycle/promotion
   actions. Every write and external side effect must carry the current
   fencing token or be guarded by a current-owner check.
7. Retry and reconciliation are idempotent. Redis loss delays wake-ups but
   cannot lose durable work.
8. Missing, malformed, unsigned, mismatched, timed-out, cancelled, or failed
   scanner results never publish an artifact.

Initial operational defaults from the design are a 60-second lease, a
20-second heartbeat, 4 MiB relay chunks, and a maximum of 5 transfer attempts.

## 3. Proposed implementation shape after approval

- Add a scan-job migration and entity/repository support for the new states,
  vendor identity, `next_attempt_at`, transfer metadata, lease fields,
  fencing token, and capped claim operations. Migrate old `submitted`/`running`
  rows deterministically rather than silently dropping them.
- Add `QuarantineStore.open_stream` with a worker-only implementation that
  performs a conditional read and yields bounded chunks. The relay service
  verifies size and SHA-256 in flight and never creates a local artifact copy.
- Split scanner ports into admission, streaming content transfer, status
  polling, and signed-report retrieval/verification. Keep report verification
  tied to the relayed hash/size, not scanner-supplied ETag.
- Separate transfer and control worker settings, queues, credentials, limits,
  shutdown behavior, health/readiness checks, and metrics.
- Add Kubernetes manifests for deployments, service accounts, secrets
  references, network policies, restricted security contexts, probes, PDBs,
  and KEDA scaling. Keep migration as a separate one-shot deployment step.
- Add runbook and metrics for queue age, admission busy rate, transfer
  throughput/failures, lease expiry, fencing conflicts, cap saturation,
  scanner latency, reconciliation, and fail-closed terminal failures.

## 4. Gate 1 confirmations required

These items cannot be safely inferred from the repository:

- **[CONFIRM] KEDA availability:** Is KEDA installed and supported in every
  target cluster, or must a non-KEDA fallback be supplied? Fallback be supplied
- **[CONFIRM] Manifest format:** Should the implementation use Helm, Kustomize,
  or plain versioned Kubernetes YAML? If Helm is selected, which values and
  release/deployment ownership conventions apply? kubernetes yaml
- **[CONFIRM] Upload limit:** Is the current 5 GiB  For now
  `PACKAGE_UPLOAD_MAX_SIZE_BYTES` the production maximum, or should the relay
  design use another hard limit? Use 5 for now
- **[CONFIRM] Scaling trigger:** May workers scale from Prometheus metrics
  (queue age/depth and claimable PostgreSQL work), or is a different approved
  trigger required? Redis depth alone must not be treated as authoritative. prometheus metrics
- **[CONFIRM] Secrets management:** Which provider is approved for S3
  identities, scanner mTLS certificates, report verification keys, and
  database credentials (for example External Secrets, Vault, cloud secrets,
  or pre-created Kubernetes Secrets)?  vault
- **[CONFIRM] Scanner contract:** What is the production scanner vendor/API
  contract, including admission semantics, streaming endpoint, status/report
  schema, busy response, idempotency behavior, and mTLS trust/rotation
  procedure? Find it under techpulse_backend/scanner
- **[CONFIRM] Database topology:** Is PgBouncer present in staging/production,
  and what pool mode and connection budget should worker caps respect? yes
- **[CONFIRM] Sizing:** What measured scanner throughput, object-size
  distribution, database capacity, and desired queue-age SLO should determine
  worker replicas, concurrency caps, and resource requests? Until measured,
  defaults are provisional rather than capacity claims. Good

## 5. Gate decision

**Implementation is blocked pending review of this document and answers to the
`[CONFIRM]` items above.**
