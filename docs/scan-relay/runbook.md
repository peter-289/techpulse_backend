# Scan relay operations

## Safety

Transfer workers relay opaque bytes only. They must have quarantine read
credentials and no published-download signing credentials. Control workers do
not read quarantine. Scanner credentials are mTLS client credentials and never
include object-store access.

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
