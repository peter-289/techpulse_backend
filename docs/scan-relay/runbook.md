# Scan relay operations

## Enabling the relay

The relay is fail-closed by default. With `SCANNER_INTEGRATION_MODE=off` (the
default) both worker pools start inert: scan jobs accumulate in PostgreSQL,
artifacts stay `scan_pending`, and nothing is promoted. Check the worker logs
at startup — an enabled pool logs `relay enabled (mode=...)`, a disabled one
logs `relay disabled`.

To run the pipeline in development, either:

- point the settings at a real scanner (`SCANNER_INTEGRATION_MODE=shadow` or
  `enforce`, `SCANNER_ENDPOINT_URL`, and the three mTLS files), or
- opt into the deterministic fake scanner: `SCANNER_ALLOW_FAKE=true`. It is
  refused in production by the settings validator, and it only ever returns
  scripted reports — it cannot carry a real verdict.

Both pools are one-job-at-a-time per process (`max_jobs = 1`); scale with
replicas, never with `max_jobs` — the worker's session and repositories are
shared for the process lifetime and are only safe while jobs are serial.

The control pool's `reconcile_scan_jobs` cron is the producer: it recovers
expired transfer leases and turns due `scan_jobs` rows into wake-ups. Redis
loss costs wake-up latency, never correctness — the next reconcile rebuilds
the wake-ups from PostgreSQL.

## Report trust

The scanner API carries no report endpoint. The job status names the report
object (`report_ref`) and the digest of the signed report bytes
(`report_sha256`); the marketplace reads the object from the reports bucket
(`S3_BUCKET_REPORTS`) with a read-only identity and verifies it — digest,
canonical JSON, Ed25519 signature, schema, job/submission identity, binary
hash and size, verdict against the status — before a verdict is applied.

Configuration the settings validator enforces for any active mode:

- `SCANNER_REPORT_PUBLIC_KEY` — path to the Ed25519 PEM public key the scanner
  signs reports with. The worker loads it at startup and refuses to start
  without it (or with a wrong-type key). Rotate by exchanging the file and
  rolling the workers; v1 has one key per environment (ADR 0044).
- The reports bucket must exist and be readable by the worker's storage
  identity (`S3_WORKER_*` when configured, otherwise the API identity). The
  marketplace never writes to it; a write-capable identity there could forge
  verdicts.

A report that fails any check fails the job (`scan_failed`) — fail-closed, and
never a silent fallback to the baseline checks.

## Safety

Transfer workers relay opaque bytes only. They must have quarantine read
credentials and no published-download signing credentials. Control workers do
not read quarantine. Scanner credentials are mTLS client credentials and never
include object-store access; the reports-bucket read is the marketplace's own
read-only identity, separate from both.

An ETag change, size/hash mismatch, lost lease, fencing conflict, scanner
capacity response, or malformed report is fail-closed. Do not manually mark a
job safe; repair the source object or scanner contract and reconcile through
the control worker.

## Recovery

1. Check PostgreSQL for expired leases and the age of `queued`,
   `transferring`, and `scanning` jobs.
2. Check scanner admission latency/capacity and the `scanner_job_id` before
   retrying.
3. Redis outages only affect wake-up latency. Reconciliation must continue
   claiming due PostgreSQL rows.
4. Do not delete quarantine objects until the lifecycle promotion transaction
   has verified the pinned source and published copy.

The relay migration converts legacy `submitted`/`running` rows back to
`queued` and clears their scanner identifiers. Those rows had not completed the
new admission-plus-relay invariant and must be admitted again.

## Capacity

Tune global and per-vendor caps from measured scanner throughput, object-size
distribution, database connection budget, and queue-age SLO. KEDA scales from
Prometheus queue-age metrics; it does not replace PostgreSQL claims or caps.
