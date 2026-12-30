from __future__ import annotations

import hmac
import re
import unicodedata
from dataclasses import dataclass
from datetime import UTC, datetime
from enum import StrEnum
from uuid import UUID

from app.modules.shared.enums import ArtifactStatus
from app.modules.software_management.domain.exceptions import (
    ArtifactIntegrityError,
    InvalidStateTransitionError,
    SoftwareValidationError,
)

_SHA256 = re.compile(r"^[0-9a-f]{64}$")
_MAX_REASON_LENGTH = 500
_BIDI_OR_FORMATTING = {
    "RLO",
    "LRO",
    "RLE",
    "LRE",
    "RLI",
    "LRI",
    "FSI",
    "PDI",
    "PDF",
    "L RM",
    "R M",
    "ALM",
}


class ActivationPath(StrEnum):
    SAFE_VERDICT = "safe_verdict"
    ADMIN_APPROVAL = "admin_approval"
    MALICIOUS_OVERRIDE = "malicious_override"


def _ensure_utc(value: datetime) -> datetime:
    if value.tzinfo is None:
        return value.replace(tzinfo=UTC)
    return value.astimezone(UTC)


def _sanitize_reason(reason: str | None) -> str | None:
    if reason is None:
        return None
    cleaned = "".join(
        char
        for char in str(reason)
        if unicodedata.category(char) not in {"Cc", "Cf"}
        and unicodedata.bidirectional(char) not in _BIDI_OR_FORMATTING
    )
    return cleaned.strip()[:_MAX_REASON_LENGTH] or None


@dataclass(slots=True, eq=False)
class Artifact:
    id: UUID
    version_id: UUID
    storage_key: str
    sha256: str
    size_bytes: int
    mime_type: str
    filename: str
    status: ArtifactStatus
    created_at: datetime
    updated_at: datetime
    quarantine_reason: str | None = None
    scan_provider: str | None = None
    scan_reference: str | None = None
    scan_completed_at: datetime | None = None
    scan_job_id: UUID | None = None
    promoted_at: datetime | None = None

    def __post_init__(self) -> None:
        if not isinstance(self.status, ArtifactStatus):
            try:
                self.status = ArtifactStatus(str(self.status).lower())
            except ValueError as exc:
                raise SoftwareValidationError("Invalid artifact status.") from exc
        if not isinstance(self.sha256, str) or not _SHA256.fullmatch(
            self.sha256.lower()
        ):
            raise SoftwareValidationError(
                "Artifact checksum must be 64 hexadecimal characters."
            )
        if self.size_bytes <= 0:
            raise SoftwareValidationError(
                "Artifact size must be positive; empty artifacts are not allowed."
            )
        self.sha256 = self.sha256.lower()
        self.created_at = _ensure_utc(self.created_at)
        self.updated_at = _ensure_utc(self.updated_at)
        if self.scan_completed_at is not None:
            self.scan_completed_at = _ensure_utc(self.scan_completed_at)
        if self.promoted_at is not None:
            self.promoted_at = _ensure_utc(self.promoted_at)
        self.quarantine_reason = _sanitize_reason(self.quarantine_reason)
        if self.status is ArtifactStatus.ACTIVE and self.promoted_at is None:
            raise SoftwareValidationError(
                "Active artifacts must have a verified publication timestamp."
            )

    def __eq__(self, other: object) -> bool:
        return isinstance(other, Artifact) and self.id == other.id

    def __hash__(self) -> int:
        return hash(self.id)

    def is_downloadable(self) -> bool:
        return self.status is ArtifactStatus.ACTIVE and self.promoted_at is not None

    def verify_hash_matches(self, other_sha256: str) -> None:
        if not isinstance(other_sha256, str) or not _SHA256.fullmatch(
            other_sha256.lower()
        ):
            raise ArtifactIntegrityError("Artifact checksum validation failed.")
        if not hmac.compare_digest(self.sha256, other_sha256.lower()):
            raise ArtifactIntegrityError("Artifact checksum validation failed.")

    def mark_scanning(self, *, job_id: UUID, at: datetime) -> None:
        self._require_status(ArtifactStatus.SCAN_PENDING)
        self.status = ArtifactStatus.SCANNING
        self.scan_job_id = job_id
        self._touch(at)

    def block_suspicious(
        self, *, job_id: UUID, reason: str | None, at: datetime
    ) -> None:
        self._require_status(ArtifactStatus.SCANNING)
        self._require_job(job_id)
        self.status = ArtifactStatus.BLOCKED_SUSPICIOUS
        self.quarantine_reason = _sanitize_reason(reason)
        self.scan_completed_at = _ensure_utc(at)
        self._touch(at)

    def reject_malicious(
        self, *, job_id: UUID, reason: str | None, at: datetime
    ) -> None:
        self._require_status(ArtifactStatus.SCANNING)
        self._require_job(job_id)
        self.status = ArtifactStatus.REJECTED_MALICIOUS
        self.quarantine_reason = _sanitize_reason(reason)
        self.scan_completed_at = _ensure_utc(at)
        self._touch(at)

    def record_safe_verdict(self, *, job_id: UUID, at: datetime) -> None:
        """Record a verified Safe result while awaiting publication promotion."""
        self._require_status(ArtifactStatus.SCANNING)
        self._require_job(job_id)
        self.scan_completed_at = _ensure_utc(at)
        self._touch(at)

    def fail_scan(
        self, *, job_id: UUID | None, reason: str | None, at: datetime
    ) -> None:
        if self.status not in {ArtifactStatus.SCAN_PENDING, ArtifactStatus.SCANNING}:
            self._invalid_transition(
                {ArtifactStatus.SCAN_PENDING, ArtifactStatus.SCANNING}
            )
        if job_id is not None:
            self._require_job(job_id)
        self.status = ArtifactStatus.SCAN_FAILED
        self.quarantine_reason = _sanitize_reason(reason)
        self.scan_completed_at = _ensure_utc(at)
        self._touch(at)

    def activate(
        self,
        *,
        path: ActivationPath,
        promoted_at: datetime,
        at: datetime,
        job_id: UUID | None = None,
    ) -> None:
        if self.status is ArtifactStatus.DELETED:
            self._invalid_transition(
                {
                    ArtifactStatus.SCANNING,
                    ArtifactStatus.BLOCKED_SUSPICIOUS,
                    ArtifactStatus.REJECTED_MALICIOUS,
                }
            )
        if not isinstance(path, ActivationPath):
            raise SoftwareValidationError("Invalid artifact activation path.")
        promoted = _ensure_utc(promoted_at)
        if path is ActivationPath.SAFE_VERDICT:
            self._require_status(ArtifactStatus.SCANNING)
            if job_id is None:
                raise InvalidStateTransitionError(
                    "Artifact activation requires the current scan job."
                )
            self._require_job(job_id)
        elif path is ActivationPath.ADMIN_APPROVAL:
            self._require_status(ArtifactStatus.BLOCKED_SUSPICIOUS)
        else:
            self._require_status(ArtifactStatus.REJECTED_MALICIOUS)
        self.status = ArtifactStatus.ACTIVE
        self.promoted_at = promoted
        self.quarantine_reason = None
        self._touch(at)

    def reset_for_rescan(self, *, at: datetime) -> None:
        if self.status not in {
            ArtifactStatus.SCAN_FAILED,
            ArtifactStatus.BLOCKED_SUSPICIOUS,
        }:
            self._invalid_transition(
                {ArtifactStatus.SCAN_FAILED, ArtifactStatus.BLOCKED_SUSPICIOUS}
            )
        self.status = ArtifactStatus.SCAN_PENDING
        self.scan_job_id = None
        self.scan_completed_at = None
        self.quarantine_reason = None
        self._touch(at)

    def quarantine(self, *, reason: str | None, at: datetime) -> None:
        self._require_status(ArtifactStatus.ACTIVE)
        self.status = ArtifactStatus.QUARANTINED
        self.quarantine_reason = _sanitize_reason(reason)
        self._touch(at)

    def release_quarantine(self, *, at: datetime) -> None:
        self._require_status(ArtifactStatus.QUARANTINED)
        if self.promoted_at is None:
            raise InvalidStateTransitionError(
                "Quarantined artifact has no verified publication."
            )
        self.status = ArtifactStatus.ACTIVE
        self.quarantine_reason = None
        self._touch(at)

    def soft_delete(self, *, at: datetime) -> None:
        if self.status is ArtifactStatus.DELETED:
            return
        self.status = ArtifactStatus.DELETED
        self._touch(at)

    def _require_status(self, expected: ArtifactStatus) -> None:
        if self.status is not expected:
            self._invalid_transition({expected})

    def _require_job(self, job_id: UUID) -> None:
        if self.scan_job_id is None or self.scan_job_id != job_id:
            raise InvalidStateTransitionError(
                "Scan result does not match the current scan job."
            )

    def _invalid_transition(self, expected: set[ArtifactStatus]) -> None:
        expected_text = ", ".join(sorted(item.value for item in expected))
        raise InvalidStateTransitionError(
            f"Artifact is {self.status.value}; expected one of: {expected_text}."
        )

    def _touch(self, at: datetime) -> None:
        self.updated_at = _ensure_utc(at)
