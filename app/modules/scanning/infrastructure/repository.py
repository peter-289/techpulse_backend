from __future__ import annotations

from datetime import UTC, datetime, timedelta
from enum import StrEnum
from uuid import UUID

from sqlalchemy import func, or_, select, update
from sqlalchemy.ext.asyncio import AsyncSession

from app.infrastructure.database.models.scan_job import ScanJobModel
from app.modules.scanning.domain.ports.repositories import IScanJobRepository
from app.modules.scanning.domain.scan_job import ScanJob, ScanJobState, ScanVerdict


def _aware(value: datetime) -> datetime:
    """Normalize a datetime read back from the database to UTC.

    ``DateTime(timezone=True)`` is real on PostgreSQL, but SQLite stores
    datetimes without their offset and returns them naive; a lease comparison
    must not depend on which driver answered. Values written here are UTC, so
    a naive value read back *is* UTC.
    """
    return value.replace(tzinfo=UTC) if value.tzinfo is None else value


#: The ScanJob fields the repository persists, in one place so the entity
#: copy and the fenced UPDATE can never drift apart.
_FENCED_FIELDS = (
    "state",
    "scanner_job_id",
    "submitted_at",
    "last_polled_at",
    "next_poll_at",
    "completed_at",
    "verdict",
    "risk_score",
    "report_ref",
    "report_sha256",
    "scanner_version",
    "rules_version",
    "model_version",
    "error_code",
    "error_detail",
    "promoted_at",
    "updated_at",
    "vendor",
    "next_attempt_at",
    "transfer_attempts",
    "lease_owner",
    "lease_expires_at",
    "heartbeat_at",
    "fencing_token",
    "relayed_sha256",
    "relayed_size",
)


class ScanJobRepository(IScanJobRepository):
    def __init__(self, session: AsyncSession) -> None:
        self._session = session

    async def add(self, job: ScanJob) -> None:
        self._session.add(self._to_model(job))
        await self._session.flush()

    async def get(self, job_id: UUID) -> ScanJob | None:
        model = await self._session.get(ScanJobModel, str(job_id))
        return self._to_entity(model) if model else None

    async def latest_for_artifacts(
        self, artifact_ids: list[UUID]
    ) -> dict[UUID, ScanJob]:
        if not artifact_ids:
            return {}
        stmt = (
            select(ScanJobModel)
            .where(ScanJobModel.artifact_id.in_([str(item) for item in artifact_ids]))
            .order_by(ScanJobModel.created_at.desc())
        )
        result = await self._session.execute(stmt)
        latest: dict[UUID, ScanJob] = {}
        for model in result.scalars():
            artifact_id = UUID(model.artifact_id)
            latest.setdefault(artifact_id, self._to_entity(model))
        return latest

    async def due(
        self,
        *,
        now: datetime,
        limit: int = 50,
        states: tuple[ScanJobState, ...] = (
            ScanJobState.QUEUED,
            ScanJobState.TRANSFERRING,
            ScanJobState.SCANNING,
            ScanJobState.SUBMITTED,
            ScanJobState.RUNNING,
        ),
    ) -> list[ScanJob]:
        stmt = (
            select(ScanJobModel)
            .where(
                ScanJobModel.state.in_([state.value for state in states]),
                or_(
                    ScanJobModel.next_poll_at.is_(None),
                    ScanJobModel.next_poll_at <= now,
                ),
                or_(
                    ScanJobModel.next_attempt_at.is_(None),
                    ScanJobModel.next_attempt_at <= now,
                ),
                or_(
                    ScanJobModel.lease_expires_at.is_(None),
                    ScanJobModel.lease_expires_at <= now,
                ),
            )
            .order_by(ScanJobModel.priority.desc(), ScanJobModel.created_at.asc())
            .limit(limit)
            .with_for_update(skip_locked=True)
        )
        result = await self._session.execute(stmt)
        return [self._to_entity(row) for row in result.scalars().all()]

    async def claim_due(
        self,
        *,
        now: datetime,
        owner: str,
        lease_seconds: int = 60,
        limit: int = 50,
        global_cap: int | None = None,
        vendor_caps: dict[str, int] | None = None,
        states: tuple[ScanJobState, ...] = (
            ScanJobState.QUEUED,
            ScanJobState.TRANSFERRING,
            ScanJobState.SCANNING,
            ScanJobState.SUBMITTED,
            ScanJobState.RUNNING,
        ),
    ) -> list[ScanJob]:
        """Claim durable work; Redis is never part of correctness."""
        expiry = now + timedelta(seconds=lease_seconds)
        active_states = [state.value for state in states]
        if global_cap is not None:
            active_count = await self._session.scalar(
                select(func.count())
                .select_from(ScanJobModel)
                .where(ScanJobModel.state.in_(active_states))
            )
            if int(active_count or 0) >= global_cap:
                return []
            limit = min(limit, global_cap - int(active_count or 0))
        vendor_counts: dict[str, int] = {}
        if vendor_caps:
            rows = await self._session.execute(
                select(ScanJobModel.vendor, func.count())
                .where(ScanJobModel.state.in_(active_states))
                .group_by(ScanJobModel.vendor)
            )
            vendor_counts = {str(vendor): int(count) for vendor, count in rows}
        stmt = (
            select(ScanJobModel)
            .where(
                ScanJobModel.state.in_([state.value for state in states]),
                or_(
                    ScanJobModel.next_attempt_at.is_(None),
                    ScanJobModel.next_attempt_at <= now,
                ),
                or_(
                    ScanJobModel.lease_expires_at.is_(None),
                    ScanJobModel.lease_expires_at <= now,
                ),
            )
            .order_by(ScanJobModel.priority.desc(), ScanJobModel.created_at.asc())
            .limit(limit)
            .with_for_update(skip_locked=True)
        )
        rows = (await self._session.execute(stmt)).scalars().all()
        claimed: list[ScanJob] = []
        for model in rows:
            cap = (vendor_caps or {}).get(model.vendor)
            if cap is not None and vendor_counts.get(model.vendor, 0) >= cap:
                continue
            model.lease_owner = owner
            model.lease_expires_at = expiry
            model.heartbeat_at = now
            model.fencing_token = int(model.fencing_token or 0) + 1
            vendor_counts[model.vendor] = vendor_counts.get(model.vendor, 0) + 1
            claimed.append(self._to_entity(model))
        await self._session.flush()
        return claimed

    async def claim(
        self,
        *,
        job_id: UUID,
        now: datetime,
        owner: str,
        lease_seconds: int = 60,
        states: tuple[ScanJobState, ...] = (
            ScanJobState.QUEUED,
            ScanJobState.TRANSFERRING,
            ScanJobState.SCANNING,
            ScanJobState.SUBMITTED,
            ScanJobState.RUNNING,
        ),
    ) -> ScanJob | None:
        """Claim a specific queue wake-up without trusting the wake-up itself."""
        stmt = (
            select(ScanJobModel)
            .where(
                ScanJobModel.id == str(job_id),
                ScanJobModel.state.in_([state.value for state in states]),
                or_(
                    ScanJobModel.lease_owner == owner,
                    ScanJobModel.lease_expires_at.is_(None),
                    ScanJobModel.lease_expires_at <= now,
                ),
                or_(
                    ScanJobModel.next_attempt_at.is_(None),
                    ScanJobModel.next_attempt_at <= now,
                ),
            )
            .with_for_update(skip_locked=True)
        )
        model = (await self._session.execute(stmt)).scalar_one_or_none()
        if model is None:
            return None
        if (
            model.lease_owner != owner
            or model.lease_expires_at is None
            or _aware(model.lease_expires_at) <= now
        ):
            model.fencing_token = int(model.fencing_token or 0) + 1
        model.lease_owner = owner
        model.lease_expires_at = now + timedelta(seconds=lease_seconds)
        model.heartbeat_at = now
        await self._session.flush()
        return self._to_entity(model)

    async def recover_expired_transfers(
        self, *, now: datetime, limit: int = 100
    ) -> int:
        """Return abandoned relay attempts to the durable transfer queue."""
        stmt = (
            select(ScanJobModel)
            .where(
                ScanJobModel.state == ScanJobState.TRANSFERRING.value,
                ScanJobModel.lease_expires_at <= now,
            )
            .limit(limit)
            .with_for_update(skip_locked=True)
        )
        rows = (await self._session.execute(stmt)).scalars().all()
        for model in rows:
            model.state = ScanJobState.QUEUED.value
            model.lease_owner = None
            model.lease_expires_at = None
            model.heartbeat_at = None
            model.next_attempt_at = now
            model.error_code = "lease_expired"
            model.updated_at = now
        await self._session.flush()
        return len(rows)

    async def heartbeat(
        self, *, job_id: UUID, owner: str, fencing_token: int, now: datetime,
        lease_seconds: int = 60,
    ) -> bool:
        result = await self._session.execute(
            update(ScanJobModel)
            .where(
                ScanJobModel.id == str(job_id),
                ScanJobModel.lease_owner == owner,
                ScanJobModel.fencing_token == fencing_token,
                ScanJobModel.lease_expires_at > now,
            )
            .values(
                lease_expires_at=now + timedelta(seconds=lease_seconds),
                heartbeat_at=now,
                updated_at=now,
            )
        )
        await self._session.flush()
        return result.rowcount == 1

    async def save_fenced(
        self,
        job: ScanJob,
        *,
        owner: str,
        fencing_token: int,
        now: datetime | None = None,
    ) -> bool:
        """Persist a leased job's state only while the lease is still ours.

        A single atomic ``UPDATE ... WHERE`` compare-and-set — the same shape
        as ``save_artifact_transition`` and ``heartbeat`` — rather than a
        read-check-write sequence. Two reasons it matters: the read-check-
        write form has a window where two workers both pass the check before
        either writes, and the Python-side comparison of ``lease_expires_at``
        depends on the driver returning timezone-aware values, which SQLite
        does not. In SQL, the fencing condition is evaluated by the database
        against the row it is writing, on every backend alike.
        """
        current_time = now or datetime.now(UTC)
        values = {}
        for field in _FENCED_FIELDS:
            value = getattr(job, field)
            values[field] = value.value if isinstance(value, StrEnum) else value
        result = await self._session.execute(
            update(ScanJobModel)
            .where(
                ScanJobModel.id == str(job.id),
                ScanJobModel.lease_owner == owner,
                ScanJobModel.fencing_token == fencing_token,
                ScanJobModel.lease_expires_at > current_time,
            )
            .values(**values)
        )
        if result.rowcount != 1:
            return False
        # The UPDATE bypassed the session's copy of the row. Re-read it so a
        # later read in this same session — the worker keeps one session for
        # its lifetime — cannot hand back the pre-UPDATE state.
        model = await self._session.get(ScanJobModel, str(job.id))
        if model is not None:
            await self._session.refresh(model)
        return True

    async def save(self, job: ScanJob) -> None:
        model = await self._session.get(ScanJobModel, str(job.id))
        if model is None:
            await self.add(job)
            return
        self._copy(job, model)
        await self._session.flush()

    @staticmethod
    def _to_entity(model: ScanJobModel) -> ScanJob:
        return ScanJob(
            id=UUID(model.id),
            artifact_id=UUID(model.artifact_id),
            version_id=UUID(model.version_id),
            software_id=UUID(model.software_id),
            attempt=model.attempt,
            idempotency_key=model.idempotency_key,
            object_key=model.object_key,
            expected_sha256=model.expected_sha256,
            expected_size=model.expected_size,
            expected_etag=model.expected_etag,
            platform=model.platform,
            declared_filename=model.declared_filename,
            priority=model.priority,
            state=ScanJobState(model.state),
            scanner_job_id=model.scanner_job_id,
            submitted_at=model.submitted_at,
            last_polled_at=model.last_polled_at,
            next_poll_at=model.next_poll_at,
            completed_at=model.completed_at,
            verdict=ScanVerdict(model.verdict) if model.verdict else None,
            risk_score=model.risk_score,
            report_ref=model.report_ref,
            report_sha256=model.report_sha256,
            scanner_version=model.scanner_version,
            rules_version=model.rules_version,
            model_version=model.model_version,
            error_code=model.error_code,
            error_detail=model.error_detail,
            promoted_at=model.promoted_at,
            created_at=model.created_at,
            updated_at=model.updated_at,
            vendor=model.vendor,
            next_attempt_at=model.next_attempt_at,
            transfer_attempts=model.transfer_attempts,
            lease_owner=model.lease_owner,
            lease_expires_at=model.lease_expires_at,
            heartbeat_at=model.heartbeat_at,
            fencing_token=model.fencing_token,
            relayed_sha256=model.relayed_sha256,
            relayed_size=model.relayed_size,
        )

    @staticmethod
    def _copy(job: ScanJob, model: ScanJobModel) -> None:
        for field in _FENCED_FIELDS:
            value = getattr(job, field)
            setattr(model, field, value.value if isinstance(value, StrEnum) else value)

    @classmethod
    def _to_model(cls, job: ScanJob) -> ScanJobModel:
        model = ScanJobModel(
            id=str(job.id),
            artifact_id=str(job.artifact_id),
            version_id=str(job.version_id),
            software_id=str(job.software_id),
            attempt=job.attempt,
            idempotency_key=job.idempotency_key,
            object_key=job.object_key,
            expected_sha256=job.expected_sha256,
            expected_size=job.expected_size,
            expected_etag=job.expected_etag,
            platform=job.platform,
            declared_filename=job.declared_filename,
            priority=job.priority,
            created_at=job.created_at,
            updated_at=job.updated_at,
            state=job.state.value,
            vendor=job.vendor,
            next_attempt_at=job.next_attempt_at,
            transfer_attempts=job.transfer_attempts,
            lease_owner=job.lease_owner,
            lease_expires_at=job.lease_expires_at,
            heartbeat_at=job.heartbeat_at,
            fencing_token=job.fencing_token,
            relayed_sha256=job.relayed_sha256,
            relayed_size=job.relayed_size,
        )
        cls._copy(job, model)
        return model
