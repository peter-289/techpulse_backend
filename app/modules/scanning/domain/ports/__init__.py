from __future__ import annotations

from dataclasses import dataclass
from contextlib import AbstractContextManager
from typing import BinaryIO, Iterable, Protocol
from uuid import UUID

from app.modules.scanning.domain.scan_job import ScanJob, ScanVerdict


@dataclass(frozen=True, slots=True)
class ScanRequest:
    submission_id: UUID
    object_key: str
    expected_sha256: str
    expected_size: int
    expected_etag: str | None
    platform: str
    declared_filename: str
    priority: int
    idempotency_key: str


@dataclass(frozen=True, slots=True)
class ScannerSubmission:
    scanner_job_id: str


@dataclass(frozen=True, slots=True)
class ScannerAdmission:
    scanner_job_id: str
    accepted: bool = True
    busy: bool = False


@dataclass(frozen=True, slots=True)
class RelayDigest:
    sha256: str
    size: int


@dataclass(frozen=True, slots=True)
class ScannerReport:
    job_id: str
    submission_id: UUID
    sha256: str
    etag: str | None
    verdict: ScanVerdict
    risk_score: int
    report_ref: str
    report_sha256: str
    scanner_version: str | None = None
    rules_version: str | None = None
    model_version: str | None = None
    size: int | None = None


class ScannerClient(Protocol):
    async def submit(self, request: ScanRequest) -> ScannerSubmission: ...

    async def poll(self, scanner_job_id: str) -> str: ...

    async def fetch_report(self, scanner_job_id: str) -> ScannerReport: ...


class ScannerRelayClient(Protocol):
    """Streaming scanner boundary; implementations must not retain the payload."""

    async def admit(self, request: ScanRequest) -> ScannerAdmission: ...

    async def upload(
        self, scanner_job_id: str, chunks: Iterable[bytes], *, size: int, sha256: str
    ) -> None: ...


class QuarantineStream(Protocol):
    def __enter__(self) -> BinaryIO: ...

    def __exit__(self, exc_type, exc_value, traceback) -> None: ...


class QuarantineReadPort(Protocol):
    def open_stream(
        self, *, storage_key: str, expected_etag: str | None = None
    ) -> AbstractContextManager[Iterable[bytes]]: ...


class ReportVerifier(Protocol):
    def verify(self, report: ScannerReport, job: ScanJob) -> None: ...


class ArtifactLifecyclePort(Protocol):
    async def mark_scanning(self, *, artifact_id: UUID, job_id: UUID) -> None: ...

    async def apply_verdict(
        self,
        *,
        artifact_id: UUID,
        job_id: UUID,
        verdict: str,
        reported_sha256: str,
        reason: str | None = None,
        expected_etag: str | None = None,
    ) -> None: ...

    async def mark_scan_failed(
        self, *, artifact_id: UUID, job_id: UUID | None, reason: str | None
    ) -> None: ...
