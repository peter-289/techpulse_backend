from datetime import UTC, datetime, timedelta
from uuid import uuid4

import pytest

from app.modules.shared.enums import ArtifactStatus
from app.modules.software_management.domain.entities.artifact import (
    ActivationPath,
    Artifact,
)
from app.modules.software_management.domain.exceptions import (
    ArtifactIntegrityError,
    InvalidStateTransitionError,
    SoftwareValidationError,
)


def _artifact(status: ArtifactStatus = ArtifactStatus.SCAN_PENDING, **kwargs) -> Artifact:
    now = datetime.now(UTC)
    return Artifact(
        id=kwargs.pop("id", uuid4()),
        version_id=uuid4(),
        storage_key="software/a.bin",
        sha256="a" * 64,
        size_bytes=1,
        mime_type="application/octet-stream",
        filename="a.bin",
        status=status,
        created_at=now,
        updated_at=now,
        **kwargs,
    )


def test_scan_lifecycle_requires_the_current_job() -> None:
    artifact = _artifact()
    job_id = uuid4()
    artifact.mark_scanning(job_id=job_id, at=datetime.now(UTC))

    with pytest.raises(InvalidStateTransitionError):
        artifact.reject_malicious(
            job_id=uuid4(), reason="malware", at=datetime.now(UTC)
        )


def test_safe_result_cannot_lift_a_hold_or_skip_scanning() -> None:
    artifact = _artifact(ArtifactStatus.BLOCKED_SUSPICIOUS, scan_job_id=uuid4())

    with pytest.raises(InvalidStateTransitionError):
        artifact.activate(
            path=ActivationPath.SAFE_VERDICT,
            promoted_at=datetime.now(UTC),
            at=datetime.now(UTC),
            job_id=artifact.scan_job_id,
        )


def test_activation_requires_verified_promotion() -> None:
    artifact = _artifact()
    with pytest.raises(SoftwareValidationError):
        _artifact(ArtifactStatus.ACTIVE)

    job_id = uuid4()
    artifact.mark_scanning(job_id=job_id, at=datetime.now(UTC))
    artifact.activate(
        path=ActivationPath.SAFE_VERDICT,
        promoted_at=datetime.now(UTC),
        at=datetime.now(UTC),
        job_id=job_id,
    )
    assert artifact.is_downloadable()


@pytest.mark.parametrize("value", ["bad", "a" * 63, "g" * 64, "a" * 65])
def test_hash_validation_is_strict(value: str) -> None:
    artifact = _artifact()
    with pytest.raises(ArtifactIntegrityError):
        artifact.verify_hash_matches(value)


def test_hash_comparison_is_case_insensitive() -> None:
    artifact = _artifact()
    artifact.verify_hash_matches("A" * 64)


def test_reason_is_bounded_and_strips_control_and_directional_marks() -> None:
    artifact = _artifact()
    job_id = uuid4()
    artifact.mark_scanning(job_id=job_id, at=datetime.now(UTC))
    artifact.block_suspicious(
        job_id=job_id,
        reason="\u202e" + "x" * 700 + "\n",
        at=datetime.now(UTC),
    )
    assert artifact.quarantine_reason is not None
    assert len(artifact.quarantine_reason) == 500
    assert "\u202e" not in artifact.quarantine_reason
    assert "\n" not in artifact.quarantine_reason


def test_deleted_is_terminal_and_delete_is_idempotent() -> None:
    artifact = _artifact()
    now = datetime.now(UTC)
    artifact.soft_delete(at=now)
    artifact.soft_delete(at=now + timedelta(seconds=1))
    assert artifact.status is ArtifactStatus.DELETED
    with pytest.raises(InvalidStateTransitionError):
        artifact.reset_for_rescan(at=now)


def test_identity_equality_and_hash_are_id_based() -> None:
    artifact_id = uuid4()
    first = _artifact(id=artifact_id)
    second = _artifact(id=artifact_id)
    assert first == second
    assert hash(first) == hash(second)
