from __future__ import annotations

from collections.abc import Iterable
from uuid import UUID

import httpx

from app.modules.scanning.domain.ports import (
    ScanRequest,
    ScannerAdmission,
    ScannerClient,
    ScannerReport,
    ScannerSubmission,
)
from app.modules.scanning.domain.scan_job import ScanVerdict


class HttpScannerClient(ScannerClient):
    """mTLS scanner adapter with streaming content upload.

    The httpx request body is the caller's chunk iterator; this adapter never
    joins or persists the artifact.
    """

    def __init__(
        self,
        *,
        base_url: str,
        cert_file: str,
        key_file: str,
        ca_file: str,
        timeout: float = 30.0,
    ) -> None:
        if not base_url.lower().startswith("https://"):
            raise ValueError("Scanner endpoint must use HTTPS.")
        self._client = httpx.AsyncClient(
            base_url=base_url.rstrip("/"),
            cert=(cert_file, key_file),
            verify=ca_file,
            timeout=timeout,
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

    async def submit(self, request: ScanRequest) -> ScannerSubmission:
        admission = await self.admit(request)
        if not admission.accepted:
            raise RuntimeError("Scanner is busy.")
        return ScannerSubmission(scanner_job_id=admission.scanner_job_id)

    async def poll(self, scanner_job_id: str) -> str:
        response = await self._client.get(f"/scan-jobs/{scanner_job_id}")
        response.raise_for_status()
        state = str(response.json().get("state", "")).lower()
        if state in {"completed", "failed", "cancelled"}:
            return state
        return "running"

    async def fetch_report(self, scanner_job_id: str) -> ScannerReport:
        response = await self._client.get(f"/scan-jobs/{scanner_job_id}/report")
        response.raise_for_status()
        payload = response.json()
        binary = payload.get("binary") or {}
        return ScannerReport(
            job_id=str(payload["job_id"]),
            submission_id=UUID(str(payload["submission_id"])),
            sha256=str(payload.get("sha256") or binary["sha256"]),
            etag=None,
            verdict=ScanVerdict(str(payload["verdict"]).lower()),
            risk_score=int(payload["risk_score"]),
            report_ref=str(payload["report_ref"]),
            report_sha256=str(payload["report_sha256"]),
            scanner_version=(payload.get("scanner") or {}).get("version"),
            rules_version=(payload.get("scanner") or {}).get("rules_version"),
            model_version=(payload.get("scanner") or {}).get("model_version"),
            size=int(payload.get("size") or binary["size"]),
        )

    async def aclose(self) -> None:
        await self._client.aclose()
