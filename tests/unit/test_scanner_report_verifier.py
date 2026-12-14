import base64
import hashlib
import json
from copy import deepcopy
from uuid import UUID

import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from app.modules.security.scanner_report_verifier import (
    ScannerReportVerificationError,
    _canonical_json,
    verify_scanner_report,
)

JOB_ID = UUID("00000000-0000-0000-0000-000000000001")
SUBMISSION_ID = UUID("00000000-0000-0000-0000-000000000002")
BINARY_SHA256 = "a" * 64
BINARY_BYTES = b"sample"


def _unsigned_report(*, verdict: str = "Safe") -> dict:
    return {
        "schema_version": "1.0.0",
        "job_id": str(JOB_ID),
        "submission_id": str(SUBMISSION_ID),
        "binary": {
            "sha256": BINARY_SHA256,
            "size": len(BINARY_BYTES),
            "detected_type": "application/octet-stream",
        },
        "scanner": {
            "version": "test",
            "rules_version": "rules-1",
            "model_version": None,
            "base_image_id": "mock-dev",
        },
        "verdict": verdict,
        "risk_score": 0,
        "reasons": [],
        "static_findings": [],
        "behavior_summary": {
            "network_attempts": 0,
            "files_written_or_modified": 0,
            "processes_spawned": 0,
            "persistence_attempts": 0,
            "privilege_related_events": 0,
        },
        "limits_hit": [],
        "events_dropped": 0,
        "integrity_notes": [],
        "timings": {
            "queued_ms": 0,
            "provisioning_ms": 0,
            "execution_ms": 0,
            "analysis_ms": 0,
            "total_ms": 0,
        },
        "telemetry_ref": "reports/telemetry/mock",
    }


def _sign_report(private_key: Ed25519PrivateKey, report: dict) -> bytes:
    signature = private_key.sign(_canonical_json(report))
    signed = deepcopy(report)
    signed["signature"] = base64.urlsafe_b64encode(signature).decode().rstrip("=")
    return _canonical_json(signed)


def _verify(report_bytes: bytes, public_key, **overrides):
    return verify_scanner_report(
        report_bytes=report_bytes,
        expected_report_sha256=hashlib.sha256(report_bytes).hexdigest(),
        expected_job_id=JOB_ID,
        expected_submission_id=SUBMISSION_ID,
        expected_binary_sha256=BINARY_SHA256,
        expected_binary_size=len(BINARY_BYTES),
        expected_verdict="Safe",
        verifying_key=public_key,
        **overrides,
    )


def test_signed_report_is_verified_and_bound_to_expected_binary() -> None:
    private_key = Ed25519PrivateKey.generate()
    report_bytes = _sign_report(private_key, _unsigned_report())

    report = _verify(report_bytes, private_key.public_key())

    assert report.verdict == "Safe"
    assert report.job_id == JOB_ID
    assert report.binary.sha256 == BINARY_SHA256


def test_signature_tampering_is_rejected_even_with_matching_object_digest() -> None:
    private_key = Ed25519PrivateKey.generate()
    report = _unsigned_report()
    signed = json.loads(_sign_report(private_key, report))
    signed["risk_score"] = 1
    report_bytes = _canonical_json(signed)

    with pytest.raises(ScannerReportVerificationError, match="signature verification"):
        _verify(report_bytes, private_key.public_key())


def test_report_digest_mismatch_is_rejected_before_signature_processing() -> None:
    private_key = Ed25519PrivateKey.generate()
    report_bytes = _sign_report(private_key, _unsigned_report())

    with pytest.raises(ScannerReportVerificationError, match="digest does not match"):
        verify_scanner_report(
            report_bytes=report_bytes,
            expected_report_sha256="b" * 64,
            expected_job_id=JOB_ID,
            expected_submission_id=SUBMISSION_ID,
            expected_binary_sha256=BINARY_SHA256,
            expected_binary_size=len(BINARY_BYTES),
            expected_verdict="Safe",
            verifying_key=private_key.public_key(),
        )


def test_signed_report_with_wrong_binary_hash_is_rejected() -> None:
    private_key = Ed25519PrivateKey.generate()
    report = _unsigned_report()
    report["binary"]["sha256"] = "b" * 64
    report_bytes = _sign_report(private_key, report)

    with pytest.raises(ScannerReportVerificationError, match="submitted binary"):
        _verify(report_bytes, private_key.public_key())


def test_signed_report_with_wrong_job_or_verdict_is_rejected() -> None:
    private_key = Ed25519PrivateKey.generate()
    report_bytes = _sign_report(private_key, _unsigned_report(verdict="Suspicious"))

    with pytest.raises(ScannerReportVerificationError, match="verdict"):
        _verify(report_bytes, private_key.public_key())


def test_unknown_report_fields_are_rejected_after_signature_verification() -> None:
    private_key = Ed25519PrivateKey.generate()
    report = _unsigned_report()
    report["unexpected"] = True
    report_bytes = _sign_report(private_key, report)

    with pytest.raises(ScannerReportVerificationError, match="required schema"):
        _verify(report_bytes, private_key.public_key())


def test_noncanonical_report_json_is_rejected() -> None:
    private_key = Ed25519PrivateKey.generate()
    canonical = _sign_report(private_key, _unsigned_report())
    report_bytes = b" " + canonical

    with pytest.raises(ScannerReportVerificationError, match="canonical JSON"):
        _verify(report_bytes, private_key.public_key())
