"""The scan relay worker pools.

Three arq pools, each one job at a time per process (the worker's session,
repository and unit of work are shared for the process lifetime — see
``app.modules.scanning.infrastructure.scan_context``; throughput comes from
replicas):

* ``scanning-transfer`` — claims a QUEUED job, leases it in PostgreSQL, and
  relays the quarantine object to the scanner with a heartbeat and a fencing
  token. The lease is authoritative; Redis wake-ups are advisory.
* ``scanning-control`` — polls SCANNING jobs, finalizes completed ones through
  the artifact lifecycle, and runs ``reconcile_scan_jobs`` on a cron: the
  producer that rebuilds wake-ups from durable PostgreSQL rows after a Redis
  loss or a worker restart.
* The legacy metadata-only submit/poll pool was removed with the generation-1
  storage work: the relay's admit-and-transfer invariant supersedes it, and
  nothing ever enqueued to it.

``SCANNER_INTEGRATION_MODE=off`` (and ``SCANNER_ALLOW_FAKE`` unset) makes
every function here inert: the workers start, log that the relay is disabled,
and leave the durable rows alone. Jobs accumulate in PostgreSQL and artifacts
stay ``SCAN_PENDING`` — fail-closed, which is the safe direction.
"""

from __future__ import annotations

from datetime import UTC, datetime, timedelta
from uuid import UUID, uuid4

from arq.connections import RedisSettings
from arq.cron import cron

from app.core.config import settings
from app.infrastructure.queue.arq_config import REDIS_SETTINGS
from app.modules.scanning.domain.scan_job import ScanJobState
from app.modules.scanning.infrastructure.metrics import record_scan_event
from app.modules.scanning.infrastructure.scan_context import on_shutdown, on_startup


async def transfer_scan_job(ctx: dict, job_id: str) -> None:
    """Relay one claimed quarantine object; PostgreSQL lease is authoritative."""
    if not ctx.get("relay_enabled"):
        return
    repository = ctx["scan_job_repository"]
    owner = f"scan-transfer:{job_id}:{uuid4()}"
    job = await repository.claim(
        job_id=UUID(job_id),
        now=datetime.now(UTC),
        owner=owner,
        lease_seconds=settings.RELAY_LEASE_SECONDS,
        states=(ScanJobState.QUEUED,),
    )
    if job is None:
        return
    record_scan_event(ctx, "techpulse_scan_transfer_claimed_total")
    try:
        await ctx["scan_orchestrator"].relay(
            job,
            store=ctx["quarantine_store"],
            relay_scanner=ctx["scanner"],
            chunk_size=settings.RELAY_CHUNK_SIZE_BYTES,
            lease_owner=owner,
            fencing_token=job.fencing_token,
            lease_seconds=settings.RELAY_LEASE_SECONDS,
            heartbeat_seconds=settings.RELAY_HEARTBEAT_SECONDS,
        )
        record_scan_event(ctx, "techpulse_scan_transfer_completed_total")
    except Exception:
        record_scan_event(ctx, "techpulse_scan_transfer_failed_total")
        lease_token = job.fencing_token
        now = datetime.now(UTC)
        job.retry_transfer(
            at=now,
            next_attempt_at=now + timedelta(seconds=2 ** min(job.transfer_attempts, 8)),
            max_attempts=settings.RELAY_MAX_TRANSFER_ATTEMPTS,
            code="transfer_failed",
        )
        saved = await repository.save_fenced(
            job, owner=owner, fencing_token=lease_token
        )
        if saved and job.state is ScanJobState.FAILED:
            await ctx["scan_orchestrator"].fail_transfer(
                job, reason="Quarantine relay retry limit exceeded."
            )
        raise


async def control_scan_job(ctx: dict, job_id: str) -> None:
    """Poll and finalize scanner state; content never enters this pool."""
    if not ctx.get("relay_enabled"):
        return
    repository = ctx["scan_job_repository"]
    owner = f"scan-control:{job_id}:{uuid4()}"
    job = await repository.claim(
        job_id=UUID(job_id),
        now=datetime.now(UTC),
        owner=owner,
        lease_seconds=settings.RELAY_LEASE_SECONDS,
        states=(ScanJobState.SCANNING,),
    )
    if job is not None:
        record_scan_event(ctx, "techpulse_scan_control_claimed_total")
        await ctx["scan_orchestrator"].poll(
            job, lease_owner=owner, fencing_token=job.fencing_token
        )


async def reconcile_scan_jobs(ctx: dict) -> int:
    """Rebuild queue wake-ups from PostgreSQL after Redis loss or worker restarts.

    This is the relay's producer: the upload path commits a durable ``ScanJob``
    row and touches nothing in Redis, and this function — on a cron in the
    control pool — is what turns due rows into wake-ups. A row whose lease
    expired mid-transfer is returned to the transfer queue first.
    """
    if not ctx.get("relay_enabled"):
        return 0
    repository = ctx["scan_job_repository"]
    now = datetime.now(UTC)
    recovered = await repository.recover_expired_transfers(
        now=now, limit=settings.RELAY_GLOBAL_CAP
    )
    transfer_jobs = await repository.due(
        now=now,
        limit=settings.RELAY_GLOBAL_CAP,
        states=(ScanJobState.QUEUED,),
    )
    control_jobs = await repository.due(
        now=now,
        limit=settings.RELAY_GLOBAL_CAP,
        states=(ScanJobState.SCANNING,),
    )
    redis = ctx.get("redis")
    if redis is None:
        record_scan_event(ctx, "techpulse_scan_reconciliation_runs_total")
        return recovered + len(transfer_jobs) + len(control_jobs)
    for job in transfer_jobs:
        await redis.enqueue_job(
            "transfer_scan_job", str(job.id), _queue_name="scanning-transfer"
        )
    for job in control_jobs:
        await redis.enqueue_job(
            "control_scan_job", str(job.id), _queue_name="scanning-control"
        )
    record_scan_event(ctx, "techpulse_scan_reconciliation_runs_total")
    return recovered + len(transfer_jobs) + len(control_jobs)


# Reconcile cadence: arq's cron takes a set of within-minute seconds, so the
# configured poll interval becomes the set of fire times. Clamped to the
# 1-59 range a within-minute schedule can express; the durable rows are the
# source of truth either way, so a misconfigured cadence costs latency, not
# correctness.
_CONTROL_POLL_SECONDS = max(1, min(59, int(settings.RELAY_CONTROL_POLL_SECONDS)))


class TransferWorkerSettings:
    functions = [transfer_scan_job]
    redis_settings: RedisSettings = REDIS_SETTINGS
    queue_name = "scanning-transfer"
    # One job per process: the shared session is safe only while jobs are
    # serial. Scale with replicas, not with max_jobs.
    max_jobs = 1
    job_timeout = 900
    max_tries = 5
    on_startup = on_startup
    on_shutdown = on_shutdown


class ControlWorkerSettings:
    functions = [control_scan_job, reconcile_scan_jobs]
    redis_settings: RedisSettings = REDIS_SETTINGS
    queue_name = "scanning-control"
    max_jobs = 1
    job_timeout = 120
    max_tries = 3
    on_startup = on_startup
    on_shutdown = on_shutdown
    cron_jobs = [
        cron(
            reconcile_scan_jobs,
            second=set(range(0, 60, _CONTROL_POLL_SECONDS)),
            run_at_startup=True,
            unique=True,
            timeout=60,
        )
    ]
