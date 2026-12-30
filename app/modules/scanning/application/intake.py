from __future__ import annotations

from datetime import UTC, datetime
from uuid import UUID, uuid4

from app.modules.scanning.domain.ports.repositories import IScanJobRepository
from app.modules.scanning.domain.scan_job import ScanJob, ScanJobState

#: Every artifact is a Linux package in scanner v1; the upload routers refuse
#: other declared platforms before a job is ever queued, so the job records the
#: platform rather than discovering it.
_PLATFORM = "linux"


class ScanJobIntake:
    """Turns a stored artifact into a durable scan job.

    The upload path commits the artifact aggregate and this job in one
    transaction; publication is never part of intake. The method signature is
    deliberately primitive-shaped: the consuming context's ``ScanJobQueue``
    port asks for identifiers and hashes, never for this context's or another
    context's types, so neither context imports the other's domain (R2).

    The idempotency key is ``{artifact_id}:1`` — one job per artifact per
    attempt, and a retry of the same intake collides on the unique constraint
    rather than queueing the object twice.
    """

    def __init__(self, *, store: IScanJobRepository) -> None:
        self._store = store

    async def enqueue(
        self,
        *,
        artifact_id: UUID,
        version_id: UUID,
        software_id: UUID,
        object_key: str,
        expected_sha256: str,
        expected_size: int,
        expected_etag: str | None,
        declared_filename: str,
    ) -> None:
        now = datetime.now(UTC)
        job = ScanJob(
            id=uuid4(),
            artifact_id=artifact_id,
            version_id=version_id,
            software_id=software_id,
            attempt=1,
            idempotency_key=f"{artifact_id}:1",
            object_key=object_key,
            expected_sha256=expected_sha256,
            expected_size=expected_size,
            expected_etag=expected_etag,
            platform=_PLATFORM,
            declared_filename=declared_filename,
            priority=0,
            state=ScanJobState.QUEUED,
            scanner_job_id=None,
            submitted_at=None,
            last_polled_at=None,
            next_poll_at=None,
            completed_at=None,
            verdict=None,
            risk_score=None,
            report_ref=None,
            report_sha256=None,
            scanner_version=None,
            rules_version=None,
            model_version=None,
            error_code=None,
            error_detail=None,
            promoted_at=None,
            created_at=now,
            updated_at=now,
        )
        await self._store.add(job)
