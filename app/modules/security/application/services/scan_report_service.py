from __future__ import annotations

from datetime import datetime, timezone
from uuid import UUID, uuid4

from sqlalchemy.ext.asyncio import AsyncSession

from app.infrastructure.database.models.security_scan_report import SecurityScanReportModel
from app.modules.software_management.domain.entities.artifact import Artifact


def _now() -> datetime:
    return datetime.now(timezone.utc)


async def record_upload_scan_reports(
    session: AsyncSession,
    *,
    software_id: UUID,
    version_id: UUID,
    artifacts: list[Artifact],
) -> None:
    """Persist the initial state for each artifact after an upload is committed."""
    requested_at = _now()
    reports = []
    for artifact in artifacts:
        artifact_status = artifact.status.value
        scan_status, verdict = {
            "scan_pending": ("queued", "unknown"),
            "scanning": ("running", "unknown"),
            "scan_failed": ("failed", "unknown"),
            "blocked_suspicious": ("blocked", "suspicious"),
            "rejected_malicious": ("completed", "malicious"),
            "quarantined": ("completed", "unknown"),
            "active": ("completed", "unknown"),
        }.get(artifact_status, ("queued", "unknown"))
        reports.append(
            SecurityScanReportModel(
                id=str(uuid4()),
                artifact_id=str(artifact.id),
                software_id=str(software_id),
                version_id=str(version_id),
                provider=artifact.scan_provider or "unconfigured",
                reference=artifact.scan_reference,
                status=scan_status,
                verdict=verdict,
                requested_at=requested_at,
                started_at=requested_at if scan_status == "running" else None,
                completed_at=artifact.scan_completed_at,
            )
        )
    session.add_all(reports)
    await session.commit()
