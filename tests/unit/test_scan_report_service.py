from datetime import datetime, timezone
from uuid import uuid4

import pytest

from app.modules.security.application.services.scan_report_service import (
    record_upload_scan_reports,
)
from app.modules.shared.enums import ArtifactStatus
from app.modules.software_management.domain.entities.artifact import Artifact


class _Session:
    def __init__(self) -> None:
        self.added = []
        self.committed = False

    def add_all(self, rows) -> None:
        self.added.extend(rows)

    async def commit(self) -> None:
        self.committed = True


def _artifact(status: ArtifactStatus) -> Artifact:
    now = datetime.now(timezone.utc)
    return Artifact(
        id=uuid4(),
        version_id=uuid4(),
        storage_key="quarantine/artifact",
        sha256="a" * 64,
        size_bytes=1,
        mime_type="application/octet-stream",
        filename="artifact.bin",
        status=status,
        promoted_at=now if status is ArtifactStatus.ACTIVE else None,
        created_at=now,
        updated_at=now,
    )


@pytest.mark.parametrize(
    ("artifact_status", "expected_status", "expected_verdict"),
    [
        (ArtifactStatus.SCAN_PENDING, "queued", "unknown"),
        (ArtifactStatus.SCAN_FAILED, "failed", "unknown"),
        (ArtifactStatus.BLOCKED_SUSPICIOUS, "blocked", "suspicious"),
        (ArtifactStatus.REJECTED_MALICIOUS, "completed", "malicious"),
        (ArtifactStatus.ACTIVE, "completed", "unknown"),
    ],
)
async def test_upload_report_never_assumes_clean(
    artifact_status: ArtifactStatus,
    expected_status: str,
    expected_verdict: str,
) -> None:
    session = _Session()
    artifact = _artifact(artifact_status)

    await record_upload_scan_reports(
        session,
        software_id=uuid4(),
        version_id=artifact.version_id,
        artifacts=[artifact],
    )

    report = session.added[0]
    assert session.committed
    assert report.status == expected_status
    assert report.verdict == expected_verdict
    if expected_verdict == "unknown":
        assert report.provider == "unconfigured"
        assert report.completed_at is None
