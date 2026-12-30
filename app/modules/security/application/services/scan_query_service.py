from __future__ import annotations

from uuid import UUID

from app.modules.security.domain.ports.scan_projection import (
    ArtifactDirectory,
    ArtifactDirectoryEntry,
    ScanStateDirectory,
    ScanStateEntry,
)


class SecurityScanQueryService:
    """Read-only security projections backed by durable scan jobs.

    The service joins two contexts' data — artifact projections and scan
    state — and renders the admin views. It asks for each through its own
    context's ports; satisfying them is the adapters' and the composition
    root's business (R2 permits no direct import of either context's domain).
    The rendered dict shape is the wire contract and is unchanged.
    """

    def __init__(
        self,
        *,
        artifact_directory: ArtifactDirectory,
        scan_states: ScanStateDirectory,
    ) -> None:
        self._artifacts = artifact_directory
        self._scans = scan_states

    async def list_scans(
        self,
        *,
        viewer_id: UUID,
        limit: int,
        software_id: UUID | None = None,
        version_id: UUID | None = None,
        artifact_id: UUID | None = None,
    ) -> list[dict]:
        items = await self._artifacts.list_artifacts(
            viewer_id=viewer_id,
            limit=limit,
            software_id=software_id,
            version_id=version_id,
            artifact_id=artifact_id,
        )
        jobs = await self._scans.latest_for_artifacts(
            [item.artifact_id for item in items]
        )
        return [self._render(item, jobs.get(item.artifact_id)) for item in items]

    async def get_scan(
        self, *, scan_id: UUID, viewer_id: UUID
    ) -> dict | None:
        job = await self._scans.get(scan_id)
        artifact_id = job.artifact_id if job is not None else scan_id
        items = await self._artifacts.list_artifacts(
            viewer_id=viewer_id,
            limit=1,
            artifact_id=artifact_id,
        )
        item = items[0] if items else None
        if item is None:
            return None
        if job is None:
            jobs = await self._scans.latest_for_artifacts([artifact_id])
            job = jobs.get(artifact_id)
        return self._render(item, job)

    async def summary(self, *, viewer_id: UUID, limit: int) -> dict:
        items = await self.list_scans(viewer_id=viewer_id, limit=limit)
        return {
            "total_scans": len(items),
            "clean": sum(item["verdict"] == "safe" for item in items),
            "threats": sum(item["verdict"] == "malicious" for item in items),
            "pending": sum(
                item["scan_status"] in {"queued", "transferring", "scanning"}
                for item in items
            ),
            "inconclusive": sum(item["verdict"] == "unknown" for item in items),
            "last_scan_at": max(
                (item["updated_at"] for item in items), default=None
            ),
        }

    @staticmethod
    def _render(
        item: ArtifactDirectoryEntry, job: ScanStateEntry | None
    ) -> dict:
        scan_status = job.state if job is not None else item.scan_status
        verdict = job.verdict if job is not None and job.verdict else "unknown"
        return {
            "id": str(job.job_id) if job is not None else str(item.artifact_id),
            "artifact_id": item.artifact_id,
            "software_id": item.software_id,
            "software_name": item.software_name,
            "version_id": item.version_id,
            "version": item.version,
            "file_name": item.filename,
            "filename": item.filename,
            "size_bytes": item.size_bytes,
            "sha256": item.sha256,
            "content_type": item.content_type,
            "scan_status": scan_status,
            "status": item.status,
            "verdict": verdict,
            "quarantine_reason": item.quarantine_reason,
            "provider": job.vendor if job is not None else None,
            "reference": job.report_ref if job is not None else None,
            "report_status": scan_status,
            "requested_at": job.created_at if job is not None else item.created_at,
            "completed_at": job.completed_at if job is not None else None,
            "created_at": item.created_at,
            "updated_at": item.updated_at,
        }
