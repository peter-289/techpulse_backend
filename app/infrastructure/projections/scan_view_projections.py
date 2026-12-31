"""Adapters satisfying the security context's scan-view ports.

R2 admits exactly this shape of cross-context reading: ``app.infrastructure``
is a port reader, so it may name other contexts' *ports* (and, being an
adapter layer, any repository), while the contexts themselves stay isolated
from each other's domains. These adapters translate the software-management
artifact projection and the scanning context's scan-job state into the
security context's own flat read models; the security service never learns
which contexts — or which repositories — stand behind its ports.

The source objects are read structurally (attribute access, no import of the
source types): a projection that had to import ``ArtifactBrowserItem`` or
``ScanJob`` would itself be an R2 violation, since those are not port surface.
"""

from __future__ import annotations

from uuid import UUID

from app.modules.scanning.infrastructure.repository import ScanJobRepository
from app.modules.security.domain.ports.scan_projection import (
    ArtifactDirectoryEntry,
    ScanStateEntry,
)
from app.modules.software_management.domain.ports.repositories.software_repository import (
    ISoftwareRepository,
)


class SoftwareArtifactDirectory:
    """The artifact projection, viewer-filtered, as security's directory port."""

    def __init__(self, software_repository: ISoftwareRepository) -> None:
        self._software = software_repository

    async def list_artifacts(
        self,
        *,
        viewer_id: UUID,
        limit: int | None,
        software_id: UUID | None = None,
        version_id: UUID | None = None,
        artifact_id: UUID | None = None,
    ) -> list[ArtifactDirectoryEntry]:
        items = await self._software.list_artifacts(
            viewer_id=viewer_id,
            limit=limit,
            software_id=software_id,
            version_id=version_id,
            artifact_id=artifact_id,
        )
        return [self._entry(item) for item in items]

    async def get_artifact(
        self, *, artifact_id: UUID
    ) -> ArtifactDirectoryEntry | None:
        item = await self._software.get_artifact_projection(artifact_id=artifact_id)
        return self._entry(item) if item is not None else None

    @staticmethod
    def _entry(item) -> ArtifactDirectoryEntry:
        return ArtifactDirectoryEntry(
            artifact_id=item.artifact_id,
            software_id=item.software_id,
            software_name=item.software_name,
            version_id=item.version_id,
            version=item.version,
            filename=item.filename,
            size_bytes=item.size_bytes,
            sha256=item.sha256,
            content_type=item.content_type,
            status=item.status,
            scan_status=item.scan_status,
            quarantine_reason=item.quarantine_reason,
            version_status=item.version_status,
            scan_completed_at=item.scan_completed_at,
            created_at=item.created_at,
            updated_at=item.updated_at,
        )


class ScanStateDirectoryAdapter:
    """Scan-job state, as security's scan-state directory port."""

    def __init__(self, scan_job_repository: ScanJobRepository) -> None:
        self._scans = scan_job_repository

    async def latest_for_artifacts(
        self, artifact_ids: list[UUID]
    ) -> dict[UUID, ScanStateEntry]:
        jobs = await self._scans.latest_for_artifacts(artifact_ids)
        return {artifact_id: self._entry(job) for artifact_id, job in jobs.items()}

    async def get(self, job_id: UUID) -> ScanStateEntry | None:
        job = await self._scans.get(job_id)
        return self._entry(job) if job is not None else None

    @staticmethod
    def _entry(job) -> ScanStateEntry:
        return ScanStateEntry(
            job_id=job.id,
            artifact_id=job.artifact_id,
            state=job.state.value,
            verdict=job.verdict.value if job.verdict else None,
            vendor=job.vendor,
            report_ref=job.report_ref,
            created_at=job.created_at,
            completed_at=job.completed_at,
            updated_at=job.updated_at,
        )
