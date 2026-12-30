from __future__ import annotations

from dataclasses import dataclass
from datetime import UTC, datetime
from enum import StrEnum
from uuid import UUID

from app.modules.software_management.domain.exceptions import (
    InvalidStateTransitionError,
    SoftwareValidationError,
)


class ScanJobState(StrEnum):
    QUEUED = "queued"
    TRANSFERRING = "transferring"
    SCANNING = "scanning"
    # Kept as read/upgrade compatibility for jobs created by the first
    # scanner integration. New jobs never enter these states.
    SUBMITTED = "submitted"
    RUNNING = "running"
    COMPLETED = "completed"
    FAILED = "failed"
    CANCELLED = "cancelled"


class ScanVerdict(StrEnum):
    SAFE = "safe"
    SUSPICIOUS = "suspicious"
    MALICIOUS = "malicious"


def _utc(value: datetime) -> datetime:
    return value.replace(tzinfo=UTC) if value.tzinfo is None else value.astimezone(UTC)


@dataclass(slots=True)
class ScanJob:
    id: UUID
    artifact_id: UUID
    version_id: UUID
    software_id: UUID
    attempt: int
    idempotency_key: str
    object_key: str
    expected_sha256: str
    expected_size: int
    expected_etag: str | None
    platform: str
    declared_filename: str
    priority: int
    state: ScanJobState
    scanner_job_id: str | None
    submitted_at: datetime | None
    last_polled_at: datetime | None
    next_poll_at: datetime | None
    completed_at: datetime | None
    verdict: ScanVerdict | None
    risk_score: int | None
    report_ref: str | None
    report_sha256: str | None
    scanner_version: str | None
    rules_version: str | None
    model_version: str | None
    error_code: str | None
    error_detail: str | None
    promoted_at: datetime | None
    created_at: datetime
    updated_at: datetime
    vendor: str = "default"
    next_attempt_at: datetime | None = None
    transfer_attempts: int = 0
    lease_owner: str | None = None
    lease_expires_at: datetime | None = None
    heartbeat_at: datetime | None = None
    fencing_token: int = 0
    relayed_sha256: str | None = None
    relayed_size: int | None = None

    def __post_init__(self) -> None:
        if self.attempt < 1 or self.expected_size <= 0:
            raise SoftwareValidationError("Invalid scan job metadata.")
        if not isinstance(self.state, ScanJobState):
            self.state = ScanJobState(self.state)
        if self.verdict is not None and not isinstance(self.verdict, ScanVerdict):
            self.verdict = ScanVerdict(self.verdict)
        self.created_at = _utc(self.created_at)
        self.updated_at = _utc(self.updated_at)
        if self.next_attempt_at is not None:
            self.next_attempt_at = _utc(self.next_attempt_at)
        if self.lease_expires_at is not None:
            self.lease_expires_at = _utc(self.lease_expires_at)
        if self.heartbeat_at is not None:
            self.heartbeat_at = _utc(self.heartbeat_at)
        if self.transfer_attempts < 0 or self.fencing_token < 0:
            raise SoftwareValidationError("Invalid scan lease metadata.")

    def submit(self, *, scanner_job_id: str, at: datetime, next_poll_at: datetime) -> None:
        if self.state not in {ScanJobState.QUEUED, ScanJobState.TRANSFERRING}:
            raise InvalidStateTransitionError("Only queued scan jobs can be submitted.")
        self.scanner_job_id = scanner_job_id
        # Legacy metadata-only submission remains readable for rolling
        # upgrades. The relay path transitions directly to SCANNING.
        self.state = ScanJobState.SUBMITTED
        self.submitted_at = _utc(at)
        self.next_poll_at = _utc(next_poll_at)
        self.updated_at = _utc(at)

    def mark_running(self, *, at: datetime, next_poll_at: datetime) -> None:
        if self.state not in {
            ScanJobState.SUBMITTED,
            ScanJobState.RUNNING,
            ScanJobState.SCANNING,
        }:
            raise InvalidStateTransitionError("Only submitted scan jobs can run.")
        self.state = ScanJobState.SCANNING
        self.last_polled_at = _utc(at)
        self.next_poll_at = _utc(next_poll_at)
        self.updated_at = _utc(at)

    def complete(
        self,
        *,
        verdict: ScanVerdict,
        risk_score: int,
        report_ref: str,
        report_sha256: str,
        at: datetime,
    ) -> None:
        if self.state not in {
            ScanJobState.SUBMITTED,
            ScanJobState.RUNNING,
            ScanJobState.SCANNING,
        }:
            raise InvalidStateTransitionError("Only active scan jobs can complete.")
        if not 0 <= risk_score <= 100:
            raise SoftwareValidationError("Scan risk score must be between 0 and 100.")
        self.state = ScanJobState.COMPLETED
        self.verdict = verdict
        self.risk_score = risk_score
        self.report_ref = report_ref
        self.report_sha256 = report_sha256
        self.completed_at = _utc(at)
        self.last_polled_at = _utc(at)
        self.next_poll_at = None
        self.updated_at = _utc(at)

    def begin_transfer(self, *, at: datetime) -> None:
        if self.state is not ScanJobState.QUEUED:
            raise InvalidStateTransitionError("Only queued scan jobs can transfer.")
        self.state = ScanJobState.TRANSFERRING
        self.updated_at = _utc(at)

    def count_transfer_attempt(self, *, at: datetime) -> None:
        if self.state is not ScanJobState.TRANSFERRING:
            raise InvalidStateTransitionError("Only transferring jobs can count attempts.")
        self.transfer_attempts += 1
        self.updated_at = _utc(at)

    def requeue(self, *, at: datetime, next_attempt_at: datetime | None = None) -> None:
        if self.state not in {ScanJobState.TRANSFERRING, ScanJobState.QUEUED}:
            raise InvalidStateTransitionError("Only pending transfers can be requeued.")
        self.state = ScanJobState.QUEUED
        self.next_attempt_at = _utc(next_attempt_at) if next_attempt_at else None
        self.updated_at = _utc(at)

    def record_relay(self, *, sha256: str, size: int, at: datetime) -> None:
        if self.state is not ScanJobState.TRANSFERRING:
            raise InvalidStateTransitionError("Only transferring jobs can record bytes.")
        self.relayed_sha256 = sha256.lower()
        self.relayed_size = size
        self.updated_at = _utc(at)

    def begin_scanning(
        self, *, scanner_job_id: str, at: datetime, next_poll_at: datetime
    ) -> None:
        if self.state is not ScanJobState.TRANSFERRING:
            raise InvalidStateTransitionError("Only transferred jobs can scan.")
        self.scanner_job_id = scanner_job_id
        self.state = ScanJobState.SCANNING
        self.submitted_at = _utc(at)
        self.next_poll_at = _utc(next_poll_at)
        self.updated_at = _utc(at)

    def set_lease(
        self,
        *,
        owner: str,
        expires_at: datetime,
        fencing_token: int,
        at: datetime,
    ) -> None:
        self.lease_owner = owner
        self.lease_expires_at = _utc(expires_at)
        self.heartbeat_at = _utc(at)
        self.fencing_token = fencing_token
        self.updated_at = _utc(at)

    def heartbeat(self, *, owner: str, expires_at: datetime, at: datetime) -> None:
        if self.lease_owner != owner:
            raise InvalidStateTransitionError("Scan lease owner mismatch.")
        self.lease_expires_at = _utc(expires_at)
        self.heartbeat_at = _utc(at)
        self.updated_at = _utc(at)

    def release_lease(self, *, owner: str, at: datetime) -> None:
        if self.lease_owner not in {None, owner}:
            raise InvalidStateTransitionError("Scan lease owner mismatch.")
        self.lease_owner = None
        self.lease_expires_at = None
        self.heartbeat_at = None
        self.updated_at = _utc(at)

    def retry_transfer(
        self,
        *,
        at: datetime,
        next_attempt_at: datetime,
        max_attempts: int,
        code: str,
    ) -> bool:
        """Schedule a retry, or terminally fail after the bounded limit."""
        if self.transfer_attempts >= max_attempts:
            self.fail(code=code, detail="Transfer retry limit exceeded.", at=at)
            return False
        self.state = ScanJobState.QUEUED
        self.next_attempt_at = _utc(next_attempt_at)
        self.lease_owner = None
        self.lease_expires_at = None
        self.heartbeat_at = None
        self.error_code = code[:100]
        self.updated_at = _utc(at)
        return True

    def fail(self, *, code: str, detail: str | None, at: datetime) -> None:
        if self.state in {ScanJobState.COMPLETED, ScanJobState.CANCELLED}:
            raise InvalidStateTransitionError("Completed scan jobs cannot fail.")
        self.state = ScanJobState.FAILED
        self.error_code = code[:100]
        self.error_detail = (detail or "")[:500] or None
        self.completed_at = _utc(at)
        self.next_poll_at = None
        self.updated_at = _utc(at)
