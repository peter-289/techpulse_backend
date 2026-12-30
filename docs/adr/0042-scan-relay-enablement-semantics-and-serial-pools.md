# ADR 0042: Scan relay enablement semantics, and serial worker pools

- **Status:** Accepted
- **Date:** 2026-12-30
- **Deciders:** Repository maintainer
- **Related:** 0017 (scanner as a separate service), 0026 (pull-based report retrieval), 0028 (Safe-only publishing), 0041 (generation-2 storage is the only generation)

## Context

The relay machinery existed but nothing connected it: no producer woke the
queue, the arq settings classes had no startup hook, and no code constructed
the orchestrator, the lifecycle service, the promoter or a scanner client.
Wiring it forced three decisions that had been deferred by the absence of the
wiring itself.

1. **What `SCANNER_INTEGRATION_MODE=off` means for the relay.** The flag's
   original semantics were contested: "off" was documented as "no change", but
   the fail-closed marketplace holds every artifact in `scan_pending` regardless
   of the flag, because the inline scanner that "no change" referred to is gone.
   An operator flipping the flag expects the flag to decide whether scanning
   runs.
2. **How development exercises the pipeline without a scanner deployment.**
   The mTLS-gated HTTP client is the only real one; requiring it for every
   local run makes the pipeline untestable off-environment.
3. **How much concurrency one worker process runs.** The orchestrator, the job
   repository and the lifecycle service each bind to a session, and the worker
   composition builds them once per process.

## Decision

1. **`off` disables the relay.** With `SCANNER_INTEGRATION_MODE=off` and
   `SCANNER_ALLOW_FAKE` unset, both pools start inert: nothing claims, nothing
   promotes, and `scan_jobs` rows accumulate in PostgreSQL while artifacts stay
   `scan_pending`. Enabling is an explicit operator act (`shadow`/`enforce`
   with the mTLS material, or the fake opt-in below). The flag is the single
   switch, and its off state is the fail-closed state.
2. **`SCANNER_ALLOW_FAKE` is the development opt-in.** It runs the full
   pipeline against the deterministic `FakeScannerClient` without a scanner
   endpoint; the settings validator requires it in place of the endpoint for
   non-off modes outside production, and rejects it in production even with a
   real endpoint. A vendor of `fake`/`local` selects the same client. The fake
   only ever returns scripted reports, so it cannot carry a verdict into any
   environment that matters.
3. **One job at a time per worker process** (`max_jobs = 1` on both the
   transfer and control pools). The session, repository, unit of work and
   orchestrator are process-lifetime objects; serial execution is what makes
   sharing them safe. Throughput scales with replicas (the k8s manifests and
   KEDA config already model this), not with in-process concurrency.
4. **PostgreSQL is the source of truth; Redis carries wake-ups only.** The
   control pool's `reconcile_scan_jobs` cron is the producer: it recovers
   expired transfer leases and enqueues due rows. A lost Redis costs latency;
   a wake-up for a job nobody should claim is refused by the claim itself.

## Rationale

Keeping "off = no change" (artifacts flow without scanning) was rejected: with
the inline scanner gone there is no "change" for off to preserve, and a flag
whose off state silently differs from its documentation is how fail-open
deployments happen. Gating development behind real mTLS material was rejected
for the opposite reason as (2): it would make the pipeline's own correctness
untestable off-environment, and the fake's threat model (scripted reports,
production-rejected) contains the risk.

`max_jobs > 1` was rejected not because concurrency is unwanted but because
the current component graph cannot share a session safely; the constraint is
stated in the composition module so the next person does not "fix" it by
raising the number.

## Consequences

**Good**

- The pipeline is end-to-end runnable and tested end to end
  (`tests/integration/test_scan_relay_pipeline.py` drives the real worker
  functions over a real database).
- The flag an operator reads is the switch that actually decides whether
  scanning runs, in every environment.
- Crash windows are recoverable by design: verdicts apply before job
  completion (re-poll re-applies idempotently), the transfer lease is released
  with the `SCANNING` commit (the control pool picks the job up immediately),
  and the fenced save is a single atomic compare-and-set.

**Bad**

- One job per process caps per-replica throughput; large-object relays hold a
  worker for their duration (bounded by `job_timeout = 900`).
- The baseline `StrictReportVerifier` checks identity, checksum, size and score
  but not signatures; production scanning still needs the Ed25519 report
  verifier before `enforce` means anything cryptographic.

**Neutral**

- The scanning module's layer-boundary debt (ARCHITECTURE.md §3.1) is
  untouched by this decision and remains recorded there.
