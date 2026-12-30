from datetime import UTC, datetime
from uuid import uuid4

import pytest

from app.modules.shared.enums import ArtifactStatus, SoftwareVisibility, VersionStatus
from app.modules.software_management.application.services.artifact_lifecycle_service import (
    ArtifactLifecycleService,
)
from app.modules.software_management.domain.entities import (
    ActivationPath,
    Artifact,
    SemVer,
    Software,
    Version,
)
from app.modules.software_management.domain.exceptions import (
    InvalidStateTransitionError,
)


class _Repo:
    def __init__(self, software):
        self.software = software
        self.transitions = []

    async def get_for_update(self, _artifact_id):
        return self.software

    async def save_artifact_transition(self, artifact, *, expected_status):
        self.transitions.append((artifact.id, expected_status, artifact.status.value))


class _Uow:
    def __init__(self, repo):
        self.software_repo = repo

    async def __aenter__(self):
        return self

    async def __aexit__(self, *_args):
        return None


class _Publisher:
    def __init__(self):
        self.events = []

    async def publish(self, events):
        self.events.extend(events)


def _fixture():
    software = Software.create(
        name="pkg",
        description="pkg",
        owner_id=uuid4(),
        visibility=SoftwareVisibility.PUBLIC,
    )
    version = Version(
        id=uuid4(),
        software_id=software.id,
        number=SemVer.parse("1.0.0"),
        release_notes="",
        status=VersionStatus.DRAFT,
        lock_version=0,
    )
    now = datetime.now(UTC)
    artifact = Artifact(
        id=uuid4(),
        version_id=version.id,
        storage_key="software/pkg/a",
        sha256="a" * 64,
        size_bytes=1,
        mime_type="application/octet-stream",
        filename="a",
        status=ArtifactStatus.SCAN_PENDING,
        created_at=now,
        updated_at=now,
    )
    version.add_artifact(artifact)
    software.add_version(version)
    return software, artifact


@pytest.mark.asyncio
async def test_lifecycle_service_persists_and_publishes_after_transition():
    software, artifact = _fixture()
    repo = _Repo(software)
    publisher = _Publisher()
    service = ArtifactLifecycleService(
        unit_of_work=_Uow(repo), event_publisher=publisher
    )

    job_id = uuid4()
    await service.mark_scanning(artifact_id=artifact.id, job_id=job_id)

    assert artifact.status is ArtifactStatus.SCANNING
    assert repo.transitions == [
        (artifact.id, "scan_pending", "scanning")
    ]
    assert publisher.events[0].status == "scanning"


@pytest.mark.asyncio
async def test_lifecycle_service_rejects_a_stale_result():
    software, artifact = _fixture()
    repo = _Repo(software)
    service = ArtifactLifecycleService(unit_of_work=_Uow(repo))
    await service.mark_scanning(artifact_id=artifact.id, job_id=uuid4())

    with pytest.raises(InvalidStateTransitionError):
        await service.activate(
            artifact_id=artifact.id,
            path=ActivationPath.SAFE_VERDICT,
            promoted_at=datetime.now(UTC),
            job_id=uuid4(),
        )
