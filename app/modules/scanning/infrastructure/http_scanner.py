from __future__ import annotations

import asyncio
from collections.abc import Iterable
from uuid import UUID

import httpx
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

from app.modules.scanning.domain.exceptions import ReportVerificationError
from app.modules.scanning.domain.ports import (
    ReportObjectReader,
    ScanRequest,
    ScannerAdmission,
    ScannerClient,
    ScannerReport,
)
from app.modules.scanning.domain.scan_job import ScanJob, ScanVerdict
from app.modules.security.scanner_report_verifier import (
    ScannerReportVerificationError,
    verify_scanner_report,
)


class HttpScannerClient(ScannerClient):
    """mTLS scanner adapter with streaming content upload and signed-report
    retrieval.

    The httpx request body is the caller's chunk iterator; this adapter never
    joins or persists the artifact.

    The scanner API has no report endpoint. Per the OpenAPI contract, the job
    status names the report object (``report_ref``) and the digest of the
    signed report bytes (``report_sha256``); the signed bytes are read from the
    private reports store and verified — digest, canonical form, Ed25519
    signature, schema, job/submission identity, binary hash and size, and
    verdict against the status — before a verdict is ever returned. A report
    that fails any check raises :class:`ReportVerificationError`; the job then
    fails closed through the orchestrator's existing boundary.
    """

    def __init__(
        self,
        *,
        base_url: str,
        cert_file: str,
        key_file: str,
        ca_file: str,
        report_public_key: Ed25519PublicKey,
        report_reader: ReportObjectReader,
        timeout: float = 30.0,
        transport: httpx.AsyncBaseTransport | None = None,
    ) -> None:
        if not base_url.lower().startswith("https://"):
            raise ValueError("Scanner endpoint must use HTTPS.")
        self._report_public_key = report_public_key
        self._report_reader = report_reader
        self._client = httpx.AsyncClient(
            base_url=base_url.rstrip("/"),
            cert=(cert_file, key_file),
            verify=ca_file,
            timeout=timeout,
            transport=transport,
        )

    async def admit(self, request: ScanRequest) -> ScannerAdmission:
        response = await self._client.post(
            "/scan-jobs",
            headers={"Idempotency-Key": request.idempotency_key},
            json={
                "submission_id": str(request.submission_id),
                "object_key": request.object_key,
                "expected_sha256": request.expected_sha256,
                "size_bytes": request.expected_size,
                "declared_type": request.platform,
                "priority": request.priority,
            },
        )
        if response.status_code == 429 or response.status_code == 503:
            return ScannerAdmission(scanner_job_id="", accepted=False, busy=True)
        response.raise_for_status()
        payload = response.json()
        return ScannerAdmission(
            scanner_job_id=str(payload["job_id"]),
            accepted=True,
        )

    async def upload(
        self,
        scanner_job_id: str,
        chunks: Iterable[bytes],
        *,
        size: int,
        sha256: str,
    ) -> None:
        response = await self._client.put(
            f"/scan-jobs/{scanner_job_id}/content",
            content=chunks,
            headers={
                "Content-Type": "application/octet-stream",
                "Content-Length": str(size),
                "X-Content-SHA256": sha256,
            },
        )
        response.raise_for_status()

    async def poll(self, scanner_job_id: str) -> str:
        response = await self._client.get(f"/scan-jobs/{scanner_job_id}")
        response.raise_for_status()
        state = str(response.json().get("state", "")).lower()
        if state in {"completed", "failed", "cancelled"}:
            return state
        return "running"

    async def fetch_report(self, job: ScanJob) -> ScannerReport:
        if job.scanner_job_id is None:
            raise ReportVerificationError("Cannot fetch a report for an unsubmitted job.")
        status_response = await self._client.get(f"/scan-jobs/{job.scanner_job_id}")
        status_response.raise_for_status()
        status = status_response.json()
        state = str(status.get("state", ""))
        if state.lower() != "completed":
            raise ReportVerificationError(
                f"Report requested for a job that is not completed (state={state!r})."
            )

        report_bytes = await asyncio.to_thread(
            self._report_reader.read, str(status["report_ref"])
        )
        try:
            verified = verify_scanner_report(
                report_bytes=report_bytes,
                expected_report_sha256=str(status["report_sha256"]),
                expected_job_id=UUID(str(job.scanner_job_id)),
                expected_submission_id=job.artifact_id,
                expected_binary_sha256=job.expected_sha256,
                expected_binary_size=job.relayed_size or job.expected_size,
                expected_verdict=str(status["verdict"]),
                verifying_key=self._report_public_key,
            )
        except ScannerReportVerificationError as exc:
            # The verifier's messages are safe to surface: they name the
            # failed check, never key material or report contents.
            raise ReportVerificationError(str(exc)) from exc

        return ScannerReport(
            job_id=str(verified.job_id),
            submission_id=verified.submission_id,
            sha256=verified.binary.sha256,
            etag=None,
            verdict=ScanVerdict(verified.verdict.lower()),
            risk_score=verified.risk_score,
            report_ref=str(status["report_ref"]),
            report_sha256=str(status["report_sha256"]),
            scanner_version=verified.scanner.version,
            rules_version=verified.scanner.rules_version,
            model_version=verified.scanner.model_version,
            size=verified.binary.size,
        )

    async def aclose(self) -> None:
        await self._client.aclose()
