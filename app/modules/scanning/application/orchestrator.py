from __future__ import annotations

import asyncio
from datetime import UTC, datetime, timedelta
from uuid import UUID

from app.modules.scanning.domain.ports import (
    ArtifactLifecyclePort,
    ReportVerifier,
    ScannerClient,
    ScanRequest,
)
from app.modules.scanning.application.relay import relay_quarantine
from app.modules.software_management.domain.ports.storage import QuarantineStore
from app.modules.scanning.domain.scan_job import ScanJob, ScanJobState
from app.modules.scanning.infrastructure.repository import ScanJobRepository


class ScanOrchestrator:
    """Coordinates scanner I/O and lifecycle commands without parsing content."""

    def __init__(
        self,
        *,
        repository: ScanJobRepository,
        scanner: ScannerClient,
        verifier: ReportVerifier,
        lifecycle: ArtifactLifecyclePort,
    ) -> None:
        self._repository = repository
        self._scanner = scanner
        self._verifier = verifier
        self._lifecycle = lifecycle

    async def relay(
        self,
        job: ScanJob,
        *,
        store: QuarantineStore,
        relay_scanner,
        chunk_size: int = 4 * 1024 * 1024,
        lease_owner: str | None = None,
        fencing_token: int | None = None,
        lease_seconds: int = 60,
        heartbeat_seconds: int = 20,
    ) -> ScanJob:
        """Admit and relay one job without ever materializing its contents."""
        now = datetime.now(UTC)
        job.begin_transfer(at=now)
        request = ScanRequest(
            submission_id=job.artifact_id,
            object_key=job.object_key,
            expected_sha256=job.expected_sha256,
            expected_size=job.expected_size,
            expected_etag=job.expected_etag,
            platform=job.platform,
            declared_filename=job.declared_filename,
            priority=job.priority,
            idempotency_key=job.idempotency_key,
        )
        heartbeat_lost = False

        async def heartbeat_loop() -> None:
            nonlocal heartbeat_lost
            while True:
                await asyncio.sleep(heartbeat_seconds)
                if lease_owner is None or fencing_token is None:
                    continue
                alive = await self._repository.heartbeat(
                    job_id=job.id,
                    owner=lease_owner,
                    fencing_token=fencing_token,
                    now=datetime.now(UTC),
                    lease_seconds=lease_seconds,
                )
                if not alive:
                    heartbeat_lost = True
                    return

        heartbeat_task = (
            asyncio.create_task(heartbeat_loop())
            if lease_owner is not None and fencing_token is not None
            else None
        )
        try:
            admission, digest, size = await relay_quarantine(
                store=store,
                scanner=relay_scanner,
                request=request,
                chunk_size=chunk_size,
                on_admitted=lambda: job.count_transfer_attempt(at=datetime.now(UTC)),
            )
        finally:
            if heartbeat_task is not None:
                heartbeat_task.cancel()
                await asyncio.gather(heartbeat_task, return_exceptions=True)
        if heartbeat_lost:
            raise RuntimeError("Scan lease expired during quarantine relay.")
        if admission.busy or not admission.accepted:
            job.requeue(at=datetime.now(UTC))
            if lease_owner is not None:
                job.release_lease(owner=lease_owner, at=datetime.now(UTC))
            if lease_owner is not None and fencing_token is not None:
                if not await self._repository.save_fenced(
                    job, owner=lease_owner, fencing_token=fencing_token
                ):
                    raise RuntimeError("Scan lease fencing conflict.")
            else:
                await self._repository.save(job)
            return job
        now = datetime.now(UTC)
        job.record_relay(sha256=digest, size=size, at=now)
        job.begin_scanning(
            scanner_job_id=admission.scanner_job_id,
            at=now,
            next_poll_at=now + timedelta(seconds=5),
        )
        if lease_owner is not None:
            # The lease protected the transfer, which is done; the scanning
            # phase belongs to the control pool. Releasing it inside the same
            # fenced save hands the job over immediately — holding it would
            # park a SCANNING job until the lease expires, and the control
            # claim refuses a job whose lease is held by another owner.
            job.release_lease(owner=lease_owner, at=now)
        if lease_owner is not None and fencing_token is not None:
            if not await self._repository.save_fenced(
                job, owner=lease_owner, fencing_token=fencing_token
            ):
                raise RuntimeError("Scan lease fencing conflict.")
        else:
            await self._repository.save(job)
        await self._lifecycle.mark_scanning(artifact_id=job.artifact_id, job_id=job.id)
        return job

    async def poll(
        self,
        job: ScanJob,
        *,
        lease_owner: str | None = None,
        fencing_token: int | None = None,
    ) -> ScanJob:
        if not job.scanner_job_id:
            raise ValueError("Cannot poll an unsubmitted scan job.")
        now = datetime.now(UTC)
        state = await self._scanner.poll(job.scanner_job_id)
        if state not in {"completed", "failed"}:
            job.mark_running(at=now, next_poll_at=now + timedelta(seconds=10))
            await self._save(
                job, lease_owner=lease_owner, fencing_token=fencing_token
            )
            return job
        if state == "failed":
            await self._fail(
                job,
                code="scanner_failed",
                detail="Scanner reported failure.",
                lease_owner=lease_owner,
                fencing_token=fencing_token,
            )
            return job

        try:
            report = await self._scanner.fetch_report(job.scanner_job_id)
            self._verifier.verify(report, job)
            # The verdict is applied *before* the job is marked complete. A
            # crash between the two re-polls the job (it is still SCANNING,
            # still due) and re-applies idempotently — the lifecycle service
            # no-ops an already-applied verdict for the same job. The reverse
            # order stranded the artifact: a COMPLETED job is no longer due,
            # so nothing would ever drive its artifact out of SCANNING.
            await self._lifecycle.apply_verdict(
                artifact_id=job.artifact_id,
                job_id=job.id,
                verdict=report.verdict.value,
                reported_sha256=report.sha256,
                expected_etag=job.expected_etag,
            )
            job.complete(
                verdict=report.verdict,
                risk_score=report.risk_score,
                report_ref=report.report_ref,
                report_sha256=report.report_sha256,
                at=now,
            )
            job.scanner_version = report.scanner_version
            job.rules_version = report.rules_version
            job.model_version = report.model_version
            await self._save(
                job, lease_owner=lease_owner, fencing_token=fencing_token
            )
            return job
        except Exception:
            await self._fail(
                job,
                code="invalid_report",
                detail="Scanner report verification failed.",
                lease_owner=lease_owner,
                fencing_token=fencing_token,
            )
            raise

    async def fail_transfer(self, job: ScanJob, *, reason: str) -> None:
        await self._lifecycle.mark_scan_failed(
            artifact_id=job.artifact_id, job_id=job.id, reason=reason
        )

    async def _save(
        self,
        job: ScanJob,
        *,
        lease_owner: str | None,
        fencing_token: int | None,
    ) -> None:
        if lease_owner is not None and fencing_token is not None:
            if not await self._repository.save_fenced(
                job, owner=lease_owner, fencing_token=fencing_token
            ):
                raise RuntimeError("Scan lease fencing conflict.")
        else:
            await self._repository.save(job)

    async def _fail(
        self,
        job: ScanJob,
        *,
        code: str,
        detail: str,
        lease_owner: str | None = None,
        fencing_token: int | None = None,
    ) -> None:
        now = datetime.now(UTC)
        if job.state not in {ScanJobState.FAILED, ScanJobState.COMPLETED}:
            job.fail(code=code, detail=detail, at=now)
            await self._save(
                job, lease_owner=lease_owner, fencing_token=fencing_token
            )
        await self._lifecycle.mark_scan_failed(
            artifact_id=job.artifact_id,
            job_id=job.id if job.scan_job_id else None,
            reason=detail,
        )


# ULK123X600
