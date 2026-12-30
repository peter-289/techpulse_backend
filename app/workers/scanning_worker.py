from __future__ import annotations

from arq.connections import RedisSettings
from datetime import UTC, datetime, timedelta
from uuid import UUID, uuid4

from app.core.config import settings
from app.infrastructure.queue.arq_config import REDIS_SETTINGS
from app.modules.scanning.domain.scan_job import ScanJobState
from app.modules.scanning.infrastructure.metrics import record_scan_event


async def submit_scan_job(ctx: dict, job_id: str) -> None:
    """Submit one queued job using dependencies supplied by the worker context."""
    repository = ctx["scan_job_repository"]
    job = await repository.get(job_id)
    if job is None:
        return
    await ctx["scan_orchestrator"].submit(job)


async def poll_scan_job(ctx: dict, job_id: str) -> None:
    """Poll one submitted/running job using dependencies supplied by the context."""
    repository = ctx["scan_job_repository"]
    job = await repository.get(job_id)
    if job is None:
        return
    await ctx["scan_orchestrator"].poll(job)


async def transfer_scan_job(ctx: dict, job_id: str) -> None:
    """Relay one claimed quarantine object; PostgreSQL lease is authoritative."""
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
    """Rebuild queue wake-ups from PostgreSQL after Redis loss or worker restarts."""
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
        await redis.enqueue_job("transfer_scan_job", str(job.id), _queue_name="scanning-transfer")
    for job in control_jobs:
        await redis.enqueue_job("control_scan_job", str(job.id), _queue_name="scanning-control")
    record_scan_event(ctx, "techpulse_scan_reconciliation_runs_total")
    return recovered + len(transfer_jobs) + len(control_jobs)


class WorkerSettings:
    functions = [submit_scan_job, poll_scan_job]
    redis_settings: RedisSettings = REDIS_SETTINGS
    queue_name = "scanning"
    max_jobs = 10
    job_timeout = 120
    max_tries = 3


class TransferWorkerSettings:
    functions = [transfer_scan_job]
    redis_settings: RedisSettings = REDIS_SETTINGS
    queue_name = "scanning-transfer"
    max_jobs = 10
    job_timeout = 900
    max_tries = 5


class ControlWorkerSettings:
    functions = [control_scan_job, reconcile_scan_jobs]
    redis_settings: RedisSettings = REDIS_SETTINGS
    queue_name = "scanning-control"
    max_jobs = 10
    job_timeout = 120
    max_tries = 3
