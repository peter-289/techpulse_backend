"""Strict verification of signed scanner reports returned by the pull API."""

from __future__ import annotations

import base64
import binascii
import hashlib
import hmac
import json
import re
from typing import Annotated, Literal
from uuid import UUID

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
from pydantic import BaseModel, ConfigDict, Field, ValidationError

_SHA256 = re.compile(r"^[a-fA-F0-9]{64}$")
_SIGNATURE = re.compile(r"^[A-Za-z0-9_-]{86}$")
_MAX_REPORT_BYTES = 4 * 1024 * 1024
_MAX_BINARY_BYTES = 5 * 1024 * 1024 * 1024
_EvidenceRef = Annotated[str, Field(max_length=256)]
_LimitName = Annotated[str, Field(max_length=128)]
_IntegrityNote = Annotated[str, Field(max_length=256)]


class ScannerReportVerificationError(ValueError):
    """A report failed integrity, signature, identity, or schema verification."""


class _StrictModel(BaseModel):
    model_config = ConfigDict(extra="forbid", protected_namespaces=())


class _Binary(_StrictModel):
    sha256: str = Field(pattern=r"^[a-fA-F0-9]{64}$")
    size: int = Field(strict=True, ge=1, le=_MAX_BINARY_BYTES)
    detected_type: str = Field(min_length=1, max_length=128)


class _Scanner(_StrictModel):
    version: str = Field(max_length=128)
    rules_version: str = Field(max_length=128)
    model_version: str | None = Field(max_length=128)
    base_image_id: str = Field(max_length=256)


class _Reason(_StrictModel):
    rule_id: str = Field(max_length=128)
    severity: Literal["info", "low", "medium", "high", "critical"]
    short_text: str = Field(max_length=512)
    evidence_refs: list[_EvidenceRef] = Field(max_length=64)


class _StaticFinding(_StrictModel):
    rule_id: str = Field(max_length=128)
    severity: Literal["info", "low", "medium", "high", "critical"]
    summary: str | None = Field(default=None, max_length=512)


class _BehaviorSummary(_StrictModel):
    network_attempts: int = Field(strict=True, ge=0)
    files_written_or_modified: int = Field(strict=True, ge=0)
    processes_spawned: int = Field(strict=True, ge=0)
    persistence_attempts: int = Field(strict=True, ge=0)
    privilege_related_events: int = Field(strict=True, ge=0)


class _Timings(_StrictModel):
    queued_ms: int = Field(strict=True, ge=0)
    provisioning_ms: int = Field(strict=True, ge=0)
    execution_ms: int = Field(strict=True, ge=0)
    analysis_ms: int = Field(strict=True, ge=0)
    total_ms: int = Field(strict=True, ge=0)


class ScannerReport(_StrictModel):
    schema_version: Literal["1.0.0"]
    job_id: UUID
    submission_id: UUID
    binary: _Binary
    scanner: _Scanner
    verdict: Literal["Safe", "Suspicious", "Malicious"]
    risk_score: int = Field(strict=True, ge=0, le=100)
    reasons: list[_Reason] = Field(max_length=256)
    static_findings: list[_StaticFinding] = Field(max_length=512)
    behavior_summary: _BehaviorSummary
    limits_hit: list[_LimitName] = Field(max_length=64)
    events_dropped: int = Field(strict=True, ge=0)
    integrity_notes: list[_IntegrityNote] = Field(max_length=64)
    timings: _Timings
    telemetry_ref: str = Field(min_length=1, max_length=1024)
    signature: str = Field(pattern=r"^[A-Za-z0-9_-]{86}$")


def _canonical_json(value: object) -> bytes:
    try:
        return json.dumps(
            value,
            sort_keys=True,
            separators=(",", ":"),
            ensure_ascii=False,
            allow_nan=False,
        ).encode("utf-8")
    except (TypeError, ValueError, UnicodeEncodeError) as exc:
        raise ScannerReportVerificationError("Report JSON cannot be canonicalized.") from exc


def verify_scanner_report(
    *,
    report_bytes: bytes,
    expected_report_sha256: str,
    expected_job_id: UUID,
    expected_submission_id: UUID,
    expected_binary_sha256: str,
    expected_binary_size: int,
    expected_verdict: str,
    verifying_key: Ed25519PublicKey,
) -> ScannerReport:
    """Verify bytes, canonical form, signature, report schema, and job binding."""
    if not 1 <= len(report_bytes) <= _MAX_REPORT_BYTES:
        raise ScannerReportVerificationError("Report size is outside the allowed limit.")
    if not _SHA256.fullmatch(expected_report_sha256):
        raise ScannerReportVerificationError("Expected report digest is invalid.")
    if not _SHA256.fullmatch(expected_binary_sha256):
        raise ScannerReportVerificationError("Expected binary digest is invalid.")

    actual_report_sha256 = hashlib.sha256(report_bytes).hexdigest()
    if not hmac.compare_digest(
        actual_report_sha256.lower(), expected_report_sha256.lower()
    ):
        raise ScannerReportVerificationError("Report digest does not match the job status.")

    try:
        parsed = json.loads(report_bytes)
    except (json.JSONDecodeError, UnicodeDecodeError) as exc:
        raise ScannerReportVerificationError("Report is not valid JSON.") from exc
    if not isinstance(parsed, dict):
        raise ScannerReportVerificationError("Report must be a JSON object.")

    if _canonical_json(parsed) != report_bytes:
        raise ScannerReportVerificationError("Report is not canonical JSON.")
    signature = parsed.get("signature")
    if not isinstance(signature, str) or not _SIGNATURE.fullmatch(signature):
        raise ScannerReportVerificationError("Report signature is missing or malformed.")

    try:
        signature_bytes = base64.b64decode(
            signature + "==",
            altchars=b"-_",
            validate=True,
        )
    except (ValueError, binascii.Error) as exc:
        raise ScannerReportVerificationError("Report signature is not valid base64url.") from exc
    if len(signature_bytes) != 64 or base64.urlsafe_b64encode(
        signature_bytes
    ).decode("ascii").rstrip("=") != signature:
        raise ScannerReportVerificationError("Report signature is not canonical base64url.")

    unsigned_report = dict(parsed)
    del unsigned_report["signature"]
    try:
        verifying_key.verify(signature_bytes, _canonical_json(unsigned_report))
    except (InvalidSignature, ValueError) as exc:
        raise ScannerReportVerificationError("Report signature verification failed.") from exc

    try:
        report = ScannerReport.model_validate(parsed)
    except ValidationError as exc:
        raise ScannerReportVerificationError("Report does not match the required schema.") from exc

    if report.job_id != expected_job_id or report.submission_id != expected_submission_id:
        raise ScannerReportVerificationError("Report does not match the requested scan job.")
    if not hmac.compare_digest(
        report.binary.sha256.lower(), expected_binary_sha256.lower()
    ) or report.binary.size != expected_binary_size:
        raise ScannerReportVerificationError("Report does not match the submitted binary.")
    if report.verdict != expected_verdict:
        raise ScannerReportVerificationError("Report verdict does not match job status.")
    return report
