from __future__ import annotations

from datetime import UTC, datetime
from uuid import UUID

from app.modules.security.application.services.scan_display import (
    BUCKET_ORDER,
    bucket_for,
    display_state,
    next_action_for,
)
from app.modules.security.domain.ports.scan_projection import (
    ArtifactDirectory,
    ArtifactDirectoryEntry,
    ScanStateDirectory,
    ScanStateEntry,
)


def _aware(value: datetime) -> datetime:
    """Treat a naive timestamp as UTC so ordering and max() cannot TypeError.

    PostgreSQL returns timezone-aware datetimes; SQLite returns them naive.
    Both feed the same sort keys here, so normalise before comparing.
    """
    return value.replace(tzinfo=UTC) if value.tzinfo is None else value.astimezone(UTC)


class SecurityScanQueryService:
    """Read-only security projections backed by durable scan jobs.

    The service joins two contexts' data — artifact projections and scan
    state — and renders the security views. It asks for each through its own
    context's ports; satisfying them is the adapters' and the composition
    root's business (R2 permits no direct import of either context's domain).

    The rendered dict shape is the wire contract, and it is deliberately the
    *only* output of this service: it carries the decided ``display_state``,
    ``bucket`` and ``next_action`` and nothing else sensitive. Verdicts,
    quarantine reasons, vendor names, report references and error details stay
    inside the system; a client that needs to interpret raw scan state is a
    client that will get it wrong, so it is not given the raw state.

    Visibility: every listing returns only the signed-in user's own
    artifacts. The single-record read additionally admits an administrator
    (``is_admin``), because reviewing one of another owner's scan records is
    an operator task; everyone else gets "not found", not "forbidden", so the
    endpoint does not confirm that another user's record exists.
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
        offset: int = 0,
        bucket: str | None = None,
        software_id: UUID | None = None,
        version_id: UUID | None = None,
        artifact_id: UUID | None = None,
    ) -> dict:
        """One page of the viewer's scan records, worst-first.

        Ordered needs_action, then in_progress, then passed; inside a bucket,
        newest upload first. The bucket order is a Python sort, not a SQL one,
        because the bucket is computed from the display-state decision above
        and duplicating it in SQL would give the database a second, drifting
        copy of the rule. ``total`` counts the records matching the bucket
        filter before pagination, so a client can page a filtered list.
        """
        items = await self._artifacts.list_artifacts(
            viewer_id=viewer_id,
            limit=None,
            software_id=software_id,
            version_id=version_id,
            artifact_id=artifact_id,
        )
        rendered = await self._render_all(items)
        if bucket is not None:
            rendered = [item for item in rendered if item["bucket"] == bucket]
        total = len(rendered)
        page = rendered[offset : offset + limit]
        return {
            "items": page,
            "total": total,
            "limit": limit,
            "offset": offset,
            "bucket": bucket,
        }

    async def get_scan(
        self, *, scan_id: UUID, viewer_id: UUID, is_admin: bool = False
    ) -> dict | None:
        """One scan record by scan-job id, falling back to artifact id.

        Returns ``None`` — which the router renders as 404 — for any record
        the viewer does not own, unless the viewer is an administrator.
        """
        job = await self._scans.get(scan_id)
        artifact_id = job.artifact_id if job is not None else scan_id
        if is_admin:
            item = await self._artifacts.get_artifact(artifact_id=artifact_id)
        else:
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

    async def summary(self, *, viewer_id: UUID) -> dict:
        """Bucket counts over *all* of the viewer's artifacts.

        Uses the same mapping and the same rendering as the list, so the
        three bucket counts always add up to ``total`` and the chips never
        disagree with the rows below them.
        """
        items = await self._artifacts.list_artifacts(viewer_id=viewer_id, limit=None)
        rendered = await self._render_all(items)
        counts = {name: 0 for name in BUCKET_ORDER}
        for item in rendered:
            counts[item["bucket"]] += 1
        return {"total": len(rendered), **counts}

    async def _render_all(self, items: list[ArtifactDirectoryEntry]) -> list[dict]:
        """Render artifacts worst-first: bucket order, then newest upload.

        The two stable sorts are deliberate: sort by upload time descending
        first, then by bucket rank, and inside every bucket the newest upload
        stays on top.
        """
        jobs = (
            {}
            if not items
            else await self._scans.latest_for_artifacts(
                [item.artifact_id for item in items]
            )
        )
        rendered = [self._render(item, jobs.get(item.artifact_id)) for item in items]
        rendered.sort(key=lambda item: _aware(item["uploaded_at"]), reverse=True)
        rendered.sort(key=lambda item: BUCKET_ORDER.index(item["bucket"]))
        return rendered

    @staticmethod
    def _render(
        item: ArtifactDirectoryEntry, job: ScanStateEntry | None
    ) -> dict:
        state = display_state(
            artifact_status=item.status,
            scan_job_state=job.state if job is not None else None,
            version_status=item.version_status,
        )
        last_activity = _aware(item.updated_at)
        if job is not None:
            last_activity = max(last_activity, _aware(job.updated_at))
        return {
            "artifact_id": item.artifact_id,
            "scan_job_id": job.job_id if job is not None else None,
            "software_id": item.software_id,
            "software_name": item.software_name,
            "version": item.version,
            "file_name": item.filename,
            "sha256": item.sha256,
            "size_bytes": item.size_bytes,
            "display_state": state,
            "bucket": bucket_for(state),
            "next_action": next_action_for(state),
            "uploaded_at": item.created_at,
            "last_activity_at": last_activity,
            "scan_completed_at": item.scan_completed_at
            or (job.completed_at if job is not None else None),
        }