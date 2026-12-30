"""The scanner's signed-report trust chain, through the HTTP adapter.

The OpenAPI contract is pull-based and carries no report endpoint: the job
status names the report object (``report_ref``) and the digest of the signed
report bytes (``report_sha256``), and the marketplace reads the object from the
private reports store, then "verifies its hash, schema, signature, and binary
hash before applying a verdict". These tests exercise that chain through
``HttpScannerClient.fetch_report``:

* the scanner API is ``httpx.MockTransport`` — no network, and a custom
  transport short-circuits httpx's SSL setup, so the mTLS file arguments are
  never opened;
* the reports store is an in-memory double of the ``ReportObjectReader`` port;
* the keys are real Ed25519 pairs, and the reports are signed over canonical
  JSON exactly the way the contract prescribes.

Every failure mode must raise ``ReportVerificationError`` (or propagate the
store's error): the orchestrator turns any exception there into a failed job,
so a report that cannot be trusted can never become a verdict.
"""

from __future__ import annotations

import base64
import hashlib
import json
from datetime import UTC, datetime
from uuid import UUID, uuid4

import httpx
import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from app.modules.scanning.domain.exceptions import ReportVerificationError
from app.modules.scanning.domain.scan_job import ScanJob, ScanJobState, ScanVerdict
from app.modules.scanning.infrastructure.http_scanner import HttpScannerClient
from app.modules.software_management.domain.ports.storage import (
    StorageFileNotFoundError,
)

SCANNER_JOB_ID = UUID("00000000-0000-0000-0000-000000000001")
SUBMISSION_ID = UUID("00000000-0000-0000-0000-000000000002")
REPORT_REF = "reports/2026/12/abc"
BINARY = b"the scanned bytes"
BINARY_SHA = hashlib.sha256(BINARY).hexdigest()


def _canonical(value: object) -> bytes:
    """The verifier's canonical form — mirrored here so tests sign what the
    verifier will re-check."""
    return json.dumps(
        value, sort_keys=True, separators=(",", ":"), ensure_ascii=False,
        allow_nan=False,
    ).encode("utf-8")


def _report_dict(**overrides) -> dict:
    doc = {
        "schema_version": "1.0.0",
        "job_id": str(SCANNER_JOB_ID),
        "submission_id": str(SUBMISSION_ID),
        "binary": {
            "sha256": BINARY_SHA,
            "size": len(BINARY),
            "detected_type": "application/octet-stream",
        },
        "scanner": {
            "version": "scanner-1.0",
            "rules_version": "rules-1",
            "model_version": None,
            "base_image_id": "mock-dev",
        },
        "verdict": "Safe",
        "risk_score": 3,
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
    doc.update(overrides)
    return doc


def _signed_report(private_key: Ed25519PrivateKey, **overrides) -> bytes:
    """A schema-valid, canonically-serialized, Ed25519-signed report."""
    doc = _report_dict(**overrides)
    signature = private_key.sign(_canonical({k: v for k, v in doc.items()}))
    doc["signature"] = (
        base64.urlsafe_b64encode(signature).decode("ascii").rstrip("=")
    )
    return _canonical(doc)


def _status(**overrides) -> dict:
    payload = {
        "job_id": str(SCANNER_JOB_ID),
        "submission_id": str(SUBMISSION_ID),
        "state": "Completed",
        "updated_at": "2026-12-30T00:00:00Z",
        "verdict": "Safe",
        "risk_score": 3,
        "report_ref": REPORT_REF,
        "report_sha256": "a" * 64,  # replaced per test once bytes exist
    }
    payload.update(overrides)
    return payload


class _MemoryReader:
    """The reports store, in memory."""

    def __init__(self, objects: dict[str, bytes], *, raises: Exception | None = None):
        self.objects = dict(objects)
        self.raises = raises
        self.read_refs: list[str] = []

    def read(self, report_ref: str) -> bytes:
        self.read_refs.append(report_ref)
        if self.raises is not None:
            raise self.raises
        if report_ref not in self.objects:
            raise StorageFileNotFoundError(f"No report object: {report_ref!r}")
        return self.objects[report_ref]


def _job(**overrides) -> ScanJob:
    now = datetime.now(UTC)
    values = dict(
        id=uuid4(),
        artifact_id=SUBMISSION_ID,
        version_id=uuid4(),
        software_id=uuid4(),
        attempt=1,
        idempotency_key="artifact:1",
        object_key="software/x",
        expected_sha256=BINARY_SHA,
        expected_size=len(BINARY),
        expected_etag=None,
        platform="linux",
        declared_filename="x.bin",
        priority=0,
        state=ScanJobState.SCANNING,
        scanner_job_id=str(SCANNER_JOB_ID),
        submitted_at=now,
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
    values.update(overrides)
    return ScanJob(**values)


def _client(
    private_key: Ed25519PrivateKey,
    status: dict,
    reader: _MemoryReader,
) -> HttpScannerClient:
    def handler(request: httpx.Request) -> httpx.Response:
        if request.method == "GET" and request.url.path.startswith("/scan-jobs/"):
            return httpx.Response(200, json=status)
        return httpx.Response(404, json={"code": "NotFound", "message": "absent"})

    return HttpScannerClient(
        base_url="https://scanner.test",
        # Never opened: a custom transport short-circuits httpx's SSL setup.
        cert_file="unused",
        key_file="unused",
        ca_file="unused",
        report_public_key=private_key.public_key(),
        report_reader=reader,
        transport=httpx.MockTransport(handler),
    )


# ---------------------------------------------------------------------------


class TestTheVerifiedPath:
    async def test_a_signed_report_becomes_a_port_report(self) -> None:
        private_key = Ed25519PrivateKey.generate()
        report_bytes = _signed_report(private_key)
        status = _status(report_sha256=hashlib.sha256(report_bytes).hexdigest())
        reader = _MemoryReader({REPORT_REF: report_bytes})
        client = _client(private_key, status, reader)
        try:
            report = await client.fetch_report(_job())
        finally:
            await client.aclose()

        assert report.verdict is ScanVerdict.SAFE
        assert report.sha256 == BINARY_SHA
        assert report.size == len(BINARY)
        assert report.report_ref == REPORT_REF
        assert report.report_sha256 == status["report_sha256"]
        assert report.job_id == str(SCANNER_JOB_ID)
        assert report.submission_id == SUBMISSION_ID
        assert report.scanner_version == "scanner-1.0"
        assert report.rules_version == "rules-1"
        assert reader.read_refs == [REPORT_REF]

    async def test_a_suspicious_verdict_flows_through_lowercase(self) -> None:
        private_key = Ed25519PrivateKey.generate()
        report_bytes = _signed_report(private_key, verdict="Suspicious")
        status = _status(
            verdict="Suspicious",
            report_sha256=hashlib.sha256(report_bytes).hexdigest(),
        )
        reader = _MemoryReader({REPORT_REF: report_bytes})
        client = _client(private_key, status, reader)
        try:
            report = await client.fetch_report(_job())
        finally:
            await client.aclose()
        assert report.verdict is ScanVerdict.SUSPICIOUS


class TestTheRefusals:
    """Every failure mode raises — the orchestrator fails the job closed."""

    async def _expect_refusal(
        self, private_key, status, reader, job=None, match=None
    ) -> None:
        client = _client(private_key, status, reader)
        try:
            with pytest.raises(
                (ReportVerificationError, StorageFileNotFoundError), match=match
            ):
                await client.fetch_report(job or _job())
        finally:
            await client.aclose()

    async def test_a_tampered_signature_is_refused(self) -> None:
        private_key = Ed25519PrivateKey.generate()
        # Flip bits inside the signature itself — the tampered document stays
        # canonical and well-formed, so the shape checks pass and the math
        # is what fails.
        doc = json.loads(_signed_report(private_key))
        signature = bytearray(
            base64.urlsafe_b64decode(doc["signature"] + "==")
        )
        signature[0] ^= 0xFF
        doc["signature"] = (
            base64.urlsafe_b64encode(bytes(signature)).decode("ascii").rstrip("=")
        )
        tampered = _canonical(doc)
        status = _status(report_sha256=hashlib.sha256(tampered).hexdigest())
        await self._expect_refusal(
            private_key, status, _MemoryReader({REPORT_REF: tampered}),
            match="signature",
        )

    async def test_a_report_that_does_not_match_the_status_digest_is_refused(
        self,
    ) -> None:
        private_key = Ed25519PrivateKey.generate()
        report_bytes = _signed_report(private_key)
        status = _status(report_sha256="b" * 64)  # the status lies
        await self._expect_refusal(
            private_key, status, _MemoryReader({REPORT_REF: report_bytes}),
            match="digest",
        )

    async def test_a_verdict_that_contradicts_the_status_is_refused(self) -> None:
        private_key = Ed25519PrivateKey.generate()
        report_bytes = _signed_report(private_key, verdict="Malicious")
        status = _status(
            verdict="Safe",  # the status says Safe; the signed report says Malicious
            report_sha256=hashlib.sha256(report_bytes).hexdigest(),
        )
        await self._expect_refusal(
            private_key, status, _MemoryReader({REPORT_REF: report_bytes}),
            match="verdict",
        )

    async def test_a_binary_that_is_not_the_one_scanned_is_refused(self) -> None:
        private_key = Ed25519PrivateKey.generate()
        other_binary = {"sha256": hashlib.sha256(b"other bytes").hexdigest(),
                        "size": len(BINARY), "detected_type": "application/octet-stream"}
        report_bytes = _signed_report(private_key, binary=other_binary)
        status = _status(report_sha256=hashlib.sha256(report_bytes).hexdigest())
        await self._expect_refusal(
            private_key, status, _MemoryReader({REPORT_REF: report_bytes}),
            match="submitted binary",
        )

    async def test_a_report_bound_to_another_job_is_refused(self) -> None:
        private_key = Ed25519PrivateKey.generate()
        report_bytes = _signed_report(private_key, job_id=str(uuid4()))
        status = _status(report_sha256=hashlib.sha256(report_bytes).hexdigest())
        await self._expect_refusal(
            private_key, status, _MemoryReader({REPORT_REF: report_bytes}),
            match="requested scan job",
        )

    async def test_a_report_bound_to_another_submission_is_refused(self) -> None:
        private_key = Ed25519PrivateKey.generate()
        report_bytes = _signed_report(private_key, submission_id=str(uuid4()))
        status = _status(report_sha256=hashlib.sha256(report_bytes).hexdigest())
        await self._expect_refusal(
            private_key, status, _MemoryReader({REPORT_REF: report_bytes}),
            match="requested scan job",
        )

    async def test_non_canonical_report_json_is_refused(self) -> None:
        private_key = Ed25519PrivateKey.generate()
        report_bytes = _signed_report(private_key) + b" "  # trailing whitespace
        status = _status(
            report_sha256=hashlib.sha256(report_bytes).hexdigest()
        )  # digest of the *non-canonical* bytes: the digest check passes
        await self._expect_refusal(
            private_key, status, _MemoryReader({REPORT_REF: report_bytes}),
            match="canonical",
        )

    async def test_a_report_fetched_before_completion_is_refused(self) -> None:
        private_key = Ed25519PrivateKey.generate()
        report_bytes = _signed_report(private_key)
        status = _status(state="Executing")
        del status["verdict"], status["report_ref"], status["report_sha256"]
        await self._expect_refusal(
            private_key, status, _MemoryReader({REPORT_REF: report_bytes}),
            match="not completed",
        )

    async def test_a_missing_report_object_propagates_the_store_error(self) -> None:
        private_key = Ed25519PrivateKey.generate()
        status = _status()
        reader = _MemoryReader({})  # the status names a report the store lacks
        await self._expect_refusal(
            private_key, status, reader, match="No report object"
        )
        assert reader.read_refs == [REPORT_REF]

    async def test_an_unsubmitted_job_cannot_fetch_a_report(self) -> None:
        private_key = Ed25519PrivateKey.generate()
        status = _status()
        reader = _MemoryReader({})
        client = _client(private_key, status, reader)
        try:
            with pytest.raises(ReportVerificationError, match="unsubmitted"):
                await client.fetch_report(_job(scanner_job_id=None))
        finally:
            await client.aclose()
        assert reader.read_refs == []
