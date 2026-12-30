from __future__ import annotations

import hashlib
from collections import deque

from app.modules.scanning.domain.ports import (
    ScannerAdmission,
    ScannerClient,
    ScannerReport,
    ScanRequest,
)
from app.modules.scanning.domain.scan_job import ScanJob


class FakeScannerClient(ScannerClient):
    """Deterministic scanner double for lifecycle and crash-recovery tests."""

    def __init__(
        self,
        reports: list[ScannerReport] | None = None,
        *,
        capacity: int | None = None,
        reject_admission: bool = False,
    ) -> None:
        self._reports = deque(reports or [])
        self._capacity = capacity
        self._active = 0
        self._reject_admission = reject_admission
        self.requests: list[ScanRequest] = []
        self.uploaded: dict[str, tuple[str, int]] = {}

    async def admit(self, request: ScanRequest) -> ScannerAdmission:
        if self._reject_admission or (
            self._capacity is not None and self._active >= self._capacity
        ):
            return ScannerAdmission(scanner_job_id="", accepted=False, busy=True)
        self._active += 1
        scanner_job_id = f"fake-{len(self.requests) + 1}"
        self.requests.append(request)
        return ScannerAdmission(scanner_job_id=scanner_job_id)

    async def upload(
        self, scanner_job_id: str, chunks, *, size: int, sha256: str
    ) -> None:
        digest = hashlib.sha256()
        total = 0
        for chunk in chunks:
            digest.update(chunk)
            total += len(chunk)
        self.uploaded[scanner_job_id] = (digest.hexdigest(), total)

    async def poll(self, scanner_job_id: str) -> str:
        return "completed" if self._reports else "running"

    async def fetch_report(self, job: ScanJob) -> ScannerReport:
        # The scripted reports are pre-bound by the test that scripts them;
        # the job is accepted (and ignored) to honour the port's contract.
        if not self._reports:
            raise RuntimeError("No scripted scanner report.")
        return self._reports.popleft()
