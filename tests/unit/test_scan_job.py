from datetime import UTC, datetime, timedelta
from uuid import uuid4

import pytest

from app.modules.scanning.domain.scan_job import ScanJob, ScanJobState, ScanVerdict
from app.modules.software_management.domain.exceptions import (
    InvalidStateTransitionError,
    SoftwareValidationError,
)


def _job() -> ScanJob:
    now = datetime.now(UTC)
    return ScanJob(
        id=uuid4(),
        artifact_id=uuid4(),
        version_id=uuid4(),
        software_id=uuid4(),
        attempt=1,
        idempotency_key="artifact:1",
        object_key="software/a",
        expected_sha256="a" * 64,
        expected_size=1,
        expected_etag="etag",
        platform="linux",
        declared_filename="a.bin",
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


def test_scan_job_has_idempotent_submission_metadata() -> None:
    job = _job()
    now = datetime.now(UTC)
    job.submit(
        scanner_job_id="scanner-1",
        at=now,
        next_poll_at=now + timedelta(seconds=5),
    )
    assert job.state is ScanJobState.SUBMITTED
    assert job.scanner_job_id == "scanner-1"

    with pytest.raises(InvalidStateTransitionError):
        job.submit(
            scanner_job_id="scanner-2",
            at=now,
            next_poll_at=now,
        )


def test_scan_job_completes_only_with_a_valid_score() -> None:
    job = _job()
    now = datetime.now(UTC)
    job.submit(scanner_job_id="scanner-1", at=now, next_poll_at=now)
    with pytest.raises(SoftwareValidationError):
        job.complete(
            verdict=ScanVerdict.SAFE,
            risk_score=101,
            report_ref="report",
            report_sha256="b" * 64,
            at=now,
        )


def test_transfer_retry_is_bounded_and_requeues() -> None:
    job = _job()
    now = datetime.now(UTC)
    job.begin_transfer(at=now)
    job.count_transfer_attempt(at=now)
    assert job.retry_transfer(
        at=now,
        next_attempt_at=now + timedelta(seconds=5),
        max_attempts=2,
        code="temporary",
    )
    assert job.state is ScanJobState.QUEUED
    assert job.transfer_attempts == 1
    job.begin_transfer(at=now)
    job.count_transfer_attempt(at=now)
    assert not job.retry_transfer(
        at=now,
        next_attempt_at=now,
        max_attempts=2,
        code="temporary",
    )
    assert job.state is ScanJobState.FAILED
