from __future__ import annotations

import asyncio
from datetime import UTC, datetime
from uuid import UUID

from app.modules.software_management.domain.entities.artifact import (
    ActivationPath,
    Artifact,
)
from app.modules.software_management.domain.entities.software import Software
from app.modules.software_management.domain.entities.version import Version
from app.modules.software_management.domain.events import ArtifactStatusChangedEvent
from app.modules.software_management.domain.exceptions import (
    ArtifactNotFoundError,
    InvalidStateTransitionError,
    MalwareScanPendingError,
    SoftwareNotFoundError,
)
from app.modules.shared.enums import VersionStatus
from app.modules.software_management.domain.ports.event_publisher import (
    DomainEventPublisher,
)
from app.modules.software_management.domain.ports.storage import ArtifactPromoter
from app.modules.software_management.domain.ports.unit_of_work import (
    SoftwareManagementUnitOfWork,
)


class ArtifactLifecycleService:
    """The sole application boundary for Artifact state transitions."""

    def __init__(
        self,
        *,
        unit_of_work: SoftwareManagementUnitOfWork,
        event_publisher: DomainEventPublisher | None = None,
        promoter: ArtifactPromoter | None = None,
    ) -> None:
        self._uow = unit_of_work
        self._event_publisher = event_publisher
        self._promoter = promoter

    async def mark_scanning(self, *, artifact_id: UUID, job_id: UUID) -> None:
        await self._apply(
            artifact_id=artifact_id,
            operation=lambda artifact, now: artifact.mark_scanning(
                job_id=job_id, at=now
            ),
        )

    async def block_suspicious(
        self, *, artifact_id: UUID, job_id: UUID, reason: str | None
    ) -> None:
        await self._apply(
            artifact_id=artifact_id,
            operation=lambda artifact, now: artifact.block_suspicious(
                job_id=job_id, reason=reason, at=now
            ),
            idempotent_status="blocked_suspicious",
            idempotent_job_id=job_id,
        )

    async def reject_malicious(
        self, *, artifact_id: UUID, job_id: UUID, reason: str | None
    ) -> None:
        await self._apply(
            artifact_id=artifact_id,
            operation=lambda artifact, now: artifact.reject_malicious(
                job_id=job_id, reason=reason, at=now
            ),
            idempotent_status="rejected_malicious",
            idempotent_job_id=job_id,
        )

    async def apply_verdict(
        self,
        *,
        artifact_id: UUID,
        job_id: UUID,
        verdict: str,
        reported_sha256: str,
        reason: str | None = None,
        expected_etag: str | None = None,
    ) -> None:
        """Apply only a verified scanner verdict to the locked aggregate."""
        verdict = verdict.strip().lower()
        if verdict not in {"safe", "suspicious", "malicious"}:
            raise InvalidStateTransitionError("Unknown scanner verdict.")

        if verdict == "safe" and self._promoter is not None:
            await self._apply_safe_verdict(
                artifact_id=artifact_id,
                job_id=job_id,
                reported_sha256=reported_sha256,
                expected_etag=expected_etag,
            )
            return

        def operation(artifact, now):
            artifact.verify_hash_matches(reported_sha256)
            if verdict == "safe":
                artifact.record_safe_verdict(job_id=job_id, at=now)
            elif verdict == "suspicious":
                artifact.block_suspicious(job_id=job_id, reason=reason, at=now)
            else:
                artifact.reject_malicious(job_id=job_id, reason=reason, at=now)

        await self._apply(
            artifact_id=artifact_id,
            operation=operation,
            idempotent_status=(
                None
                if verdict == "safe"
                else "blocked_suspicious"
                if verdict == "suspicious"
                else "rejected_malicious"
            ),
            idempotent_job_id=job_id,
        )

    async def _apply_safe_verdict(
        self,
        *,
        artifact_id: UUID,
        job_id: UUID,
        reported_sha256: str,
        expected_etag: str | None,
    ) -> None:
        now = datetime.now(UTC)
        async with self._uow:
            software = await self._uow.software_repo.get_for_update(artifact_id)
            if software is None:
                raise SoftwareNotFoundError(f"Artifact owner not found: {artifact_id}.")
            artifact = self._find_artifact(software, artifact_id)
            if artifact.status.value == "active" and artifact.scan_job_id == job_id:
                return
            previous = artifact.status.value
            artifact.verify_hash_matches(reported_sha256)
            await asyncio.to_thread(
                self._promoter.promote,
                storage_key=artifact.storage_key,
                expected_sha256=reported_sha256,
                expected_etag=expected_etag,
            )
            artifact.record_safe_verdict(job_id=job_id, at=now)
            artifact.activate(
                path=ActivationPath.SAFE_VERDICT,
                promoted_at=now,
                at=now,
                job_id=job_id,
            )
            published = self._publish_version_if_ready(
                software, artifact.version_id
            )
            await self._uow.software_repo.save_artifact_transition(
                artifact, expected_status=previous
            )
            if published is not None:
                await self._uow.software_repo.save_version_transition(
                    published, expected_status="draft"
                )
        events = [
            ArtifactStatusChangedEvent(
                aggregate_id=software.id,
                actor_id=software.owner_id,
                occurred_at=now,
                software_id=software.id,
                version_id=artifact.version_id,
                artifact_id=artifact.id,
                status=artifact.status.value,
            )
        ]
        # The aggregate may have recorded more than the artifact transition —
        # publishing a version records VersionPublishedEvent — and those are
        # facts of this same committed transaction, so they are dispatched
        # with it rather than left in a pending list nobody drains.
        events.extend(software.pull_events())
        if self._event_publisher is not None:
            await self._event_publisher.publish(events)

    def _publish_version_if_ready(
        self, software: Software, version_id: UUID
    ) -> Version | None:
        """Publish the version once every one of its artifacts is downloadable.

        The verified Safe verdict is the only thing that activates artifacts,
        so it is also the only thing that can complete a version: the last
        artifact's activation is what satisfies ``Version.publish``'s "every
        artifact downloadable" rule. A version with artifacts still scanning
        stays ``DRAFT`` — publication is never partial.

        Publication is a consequence of the verdict, not its precondition: if
        the aggregate refuses (archived software, a revoked version), the
        artifact stays activated and the version stays unpublished. The
        download path gates on the version anyway, so nothing becomes
        reachable that should not be.
        """
        try:
            version = software.get_version(version_id)
        except SoftwareNotFoundError:
            return None
        if version.status is not VersionStatus.DRAFT:
            return None
        if not all(artifact.is_downloadable() for artifact in version.artifacts):
            return None
        try:
            software.publish_version(version_id)
        except (InvalidStateTransitionError, MalwareScanPendingError):
            return None
        return version

    async def mark_scan_failed(
        self, *, artifact_id: UUID, job_id: UUID | None, reason: str | None
    ) -> None:
        await self._apply(
            artifact_id=artifact_id,
            operation=lambda artifact, now: artifact.fail_scan(
                job_id=job_id, reason=reason, at=now
            ),
            idempotent_status="scan_failed",
            idempotent_job_id=job_id,
        )

    async def activate(
        self,
        *,
        artifact_id: UUID,
        path: ActivationPath,
        promoted_at: datetime,
        job_id: UUID | None = None,
    ) -> None:
        await self._apply(
            artifact_id=artifact_id,
            operation=lambda artifact, now: artifact.activate(
                path=path,
                promoted_at=promoted_at,
                at=now,
                job_id=job_id,
            ),
            idempotent_status="active",
            idempotent_job_id=job_id,
        )

    async def reset_for_rescan(self, *, artifact_id: UUID) -> None:
        await self._apply(
            artifact_id=artifact_id,
            operation=lambda artifact, now: artifact.reset_for_rescan(at=now),
        )

    async def quarantine(self, *, artifact_id: UUID, reason: str | None) -> None:
        await self._apply(
            artifact_id=artifact_id,
            operation=lambda artifact, now: artifact.quarantine(reason=reason, at=now),
        )

    async def release_quarantine(self, *, artifact_id: UUID) -> None:
        await self._apply(
            artifact_id=artifact_id,
            operation=lambda artifact, now: artifact.release_quarantine(at=now),
        )

    async def soft_delete(self, *, artifact_id: UUID) -> None:
        await self._apply(
            artifact_id=artifact_id,
            operation=lambda artifact, now: artifact.soft_delete(at=now),
            idempotent_status="deleted",
        )

    async def _apply(
        self,
        *,
        artifact_id: UUID,
        operation,
        idempotent_status: str | None = None,
        idempotent_job_id: UUID | None = None,
    ) -> None:
        now = datetime.now(UTC)
        async with self._uow:
            software = await self._uow.software_repo.get_for_update(artifact_id)
            if software is None:
                raise SoftwareNotFoundError(f"Artifact owner not found: {artifact_id}.")
            artifact = self._find_artifact(software, artifact_id)
            if (
                idempotent_status is not None
                and artifact.status.value == idempotent_status
                and (
                    idempotent_job_id is None
                    or artifact.scan_job_id == idempotent_job_id
                )
            ):
                return
            previous = artifact.status.value
            operation(artifact, now)
            await self._uow.software_repo.save_artifact_transition(
                artifact, expected_status=previous
            )
        if self._event_publisher is not None:
            await self._event_publisher.publish(
                [
                    ArtifactStatusChangedEvent(
                        aggregate_id=software.id,
                        actor_id=software.owner_id,
                        occurred_at=now,
                        software_id=software.id,
                        version_id=artifact.version_id,
                        artifact_id=artifact.id,
                        status=artifact.status.value,
                    )
                ]
            )

    @staticmethod
    def _find_artifact(software, artifact_id: UUID) -> Artifact:
        for version in software.versions:
            for artifact in version.artifacts:
                if artifact.id == artifact_id:
                    return artifact
        raise ArtifactNotFoundError(f"Artifact {artifact_id} not found.")
