"""The artifact lifecycle, end to end: upload → queue → relay → verdict → publish → download.

This is the test the severed relay made impossible. Every component of the
pipeline existed — durable ``ScanJob`` rows, the relay orchestrator, the
quarantine/promoter ports, the lifecycle service, the download path — and
nothing connected them: no producer woke the queue, no worker context was
built, and no one published the version after its artifacts activated. This
file drives the real worker functions (``reconcile_scan_job``,
``transfer_scan_job``, ``control_scan_job``) over a real database and the real
services, with exactly two substitutes: the object store (in-memory views over
the same three Gen-2 ports the S3 adapter implements) and the scanner (the
deterministic fake, with a report scripted against what was actually stored).

Each pipeline phase runs in its own database session, the way separate worker
processes would: upload commits and closes, the transfer worker claims with a
lease, the control worker polls and applies the verdict, the download path
reads what publication produced. A phase that only "works" because it shares
a session with the phase that wrote would not be telling the truth about the
pipeline.

The malicious variant pins the other half of the fail-closed contract: a
non-safe verdict activates nothing, publishes nothing, and leaves the
artifact undownloadable.
"""

from __future__ import annotations

import hashlib
import io
from contextlib import contextmanager
from dataclasses import dataclass
from datetime import UTC, datetime
from io import BytesIO
from pathlib import Path
from uuid import UUID, uuid4

import pytest
import pytest_asyncio
from sqlalchemy.ext.asyncio import async_sessionmaker, create_async_engine

from app.infrastructure.database.db_setup import Base
from app.infrastructure.database.unit_of_work import UnitOfWork
from app.infrastructure.storage.hmac_download_signer import (
    DownloadUrlSignerSettings,
    HmacDownloadUrlSigner,
)
from app.modules.scanning.application.intake import ScanJobIntake
from app.modules.scanning.application.orchestrator import ScanOrchestrator
from app.modules.scanning.domain.ports import ScannerReport
from app.modules.scanning.domain.scan_job import ScanJobState, ScanVerdict
from app.modules.scanning.infrastructure.fake_scanner import FakeScannerClient
from app.modules.scanning.infrastructure.metrics import ScanMetrics
from app.modules.scanning.infrastructure.report_verifier import StrictReportVerifier
from app.modules.scanning.infrastructure.repository import ScanJobRepository
from app.modules.shared.enums import ArtifactStatus, SoftwareVisibility, VersionStatus
from app.modules.software_management.application.services.artifact_lifecycle_service import (
    ArtifactLifecycleService,
)
from app.modules.software_management.application.services.download_service import (
    DownloadService,
)
from app.modules.software_management.application.services.software_service import (
    SoftwareService,
)
from app.modules.software_management.domain.events import (
    ArtifactStatusChangedEvent,
    VersionPublishedEvent,
)
from app.modules.software_management.domain.exceptions import (
    VersionNotDownloadableError,
)
from app.modules.software_management.domain.ports.artifact_upload import (
    ArtifactStreamUpload,
)
from app.modules.software_management.domain.ports.download_signer import (
    SIGNED_DOWNLOAD_ROUTE,
)
from app.modules.software_management.domain.ports.storage import (
    ArtifactPromoter,
    PublishedStore,
    QuarantineStore,
    StoredObject,
    StorageFileNotFoundError,
    StorageWriteError,
)
from app.modules.software_management.domain.value_objects import SemVer
from app.modules.scanning.infrastructure.workers import (
    control_scan_job,
    reconcile_scan_jobs,
    transfer_scan_job,
)

import app.infrastructure.database.models  # noqa: F401  (registers all tables)

CONTENT = b"%PDF-1.7\n" + b"relay-payload-bytes" * 200
CONTENT_SHA256 = hashlib.sha256(CONTENT).hexdigest()
SIGNING_SECRET = "pipeline-test-signing-secret-0123456789"


def _sha(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


# ── the object store: three Gen-2 port views over one in-memory backend ──────


@dataclass
class _Backend:
    quarantine: dict[str, bytes]
    published: dict[str, bytes]


class _QuarantineView(QuarantineStore):
    def __init__(self, backend: _Backend) -> None:
        self._backend = backend

    def save(self, *, storage_key: str, source_path: Path, sha256: str) -> StoredObject:
        data = source_path.read_bytes()
        self._backend.quarantine[storage_key] = data
        return self.stat(storage_key=storage_key)

    def save_stream(
        self, *, storage_key: str, source, max_size_bytes: int
    ) -> StoredObject:
        data = source.read(max_size_bytes + 1)
        if len(data) > max_size_bytes:
            raise StorageWriteError("Uploaded artifact exceeds the size limit.")
        self._backend.quarantine[storage_key] = data
        return StoredObject(
            storage_key=storage_key,
            size_bytes=len(data),
            etag=None,
            sha256=_sha(data),
        )

    def stat(self, *, storage_key: str) -> StoredObject:
        try:
            data = self._backend.quarantine[storage_key]
        except KeyError:
            raise StorageFileNotFoundError(f"No quarantined object: {storage_key!r}")
        return StoredObject(
            storage_key=storage_key, size_bytes=len(data), etag=None, sha256=_sha(data)
        )

    def exists(self, *, storage_key: str) -> bool:
        return storage_key in self._backend.quarantine

    def delete(self, *, storage_key: str) -> None:
        self._backend.quarantine.pop(storage_key, None)

    @contextmanager
    def open_stream(self, *, storage_key: str, expected_etag: str | None = None):
        try:
            data = self._backend.quarantine[storage_key]
        except KeyError:
            raise StorageFileNotFoundError(
                f"No quarantined object: {storage_key!r}"
            ) from None
        if expected_etag is not None:
            # The fake never mints ETags; a pinned read is a refusal here,
            # exactly as an ETag that no longer matches is on S3.
            raise StorageWriteError("ETag-pinned reads are unavailable for this store.")

        def chunks():
            for start in range(0, len(data), 64 * 1024):
                yield data[start : start + 64 * 1024]

        yield chunks()


class _PublishedView(PublishedStore):
    def __init__(self, backend: _Backend) -> None:
        self._backend = backend

    def exists(self, *, storage_key: str) -> bool:
        return storage_key in self._backend.published

    def delete(self, *, storage_key: str) -> None:
        self._backend.published.pop(storage_key, None)

    def open(self, *, storage_key: str):
        try:
            return io.BytesIO(self._backend.published[storage_key])
        except KeyError:
            raise StorageFileNotFoundError(
                f"No published object: {storage_key!r}"
            ) from None

    def presign_download(self, *, storage_key: str, filename: str):
        raise NotImplementedError("presigned direct downloads are not this flow")


class _PromoterView(ArtifactPromoter):
    def __init__(self, backend: _Backend) -> None:
        self._backend = backend

    def promote(
        self, *, storage_key: str, expected_sha256: str, expected_etag: str | None
    ) -> None:
        data = self._backend.quarantine.get(storage_key)
        if data is None:
            # Idempotent re-run: an already-verified published object stands.
            published = self._backend.published.get(storage_key)
            if published is None or _sha(published) != expected_sha256:
                raise StorageWriteError("Published object does not match the scan.")
            return
        if _sha(data) != expected_sha256:
            raise StorageWriteError("Quarantine checksum does not match the scan.")
        self._backend.published[storage_key] = data
        if _sha(self._backend.published[storage_key]) != expected_sha256:
            raise StorageWriteError("Promoted object failed integrity verification.")
        del self._backend.quarantine[storage_key]


# ── the doubles that stand in for infrastructure ─────────────────────────────


class _RecordingPublisher:
    def __init__(self) -> None:
        self.published: list = []

    async def publish(self, events) -> None:
        self.published.extend(events)


class _RecordingRedis:
    """Stands in for ArqRedis: wake-ups are recorded, never acted on."""

    def __init__(self) -> None:
        self.enqueued: list[tuple] = []

    async def enqueue_job(self, function: str, *args, **kwargs) -> None:
        self.enqueued.append((function, args, kwargs))


def _safe_report(artifact_id: UUID) -> ScannerReport:
    return ScannerReport(
        job_id="fake-1",
        submission_id=artifact_id,
        sha256=CONTENT_SHA256,
        etag=None,
        size=len(CONTENT),
        verdict=ScanVerdict.SAFE,
        risk_score=2,
        report_ref="fake://reports/1",
        report_sha256="b" * 64,
        scanner_version="fake-1.0",
    )


def _malicious_report(artifact_id: UUID) -> ScannerReport:
    return ScannerReport(
        job_id="fake-1",
        submission_id=artifact_id,
        sha256=CONTENT_SHA256,
        etag=None,
        size=len(CONTENT),
        verdict=ScanVerdict.MALICIOUS,
        risk_score=95,
        report_ref="fake://reports/2",
        report_sha256="c" * 64,
        scanner_version="fake-1.0",
    )


@pytest_asyncio.fixture
async def db():
    engine = create_async_engine("sqlite+aiosqlite:///:memory:")
    async with engine.begin() as conn:
        await conn.run_sync(Base.metadata.create_all)
    maker = async_sessionmaker(engine, expire_on_commit=False)
    yield maker
    await engine.dispose()


@dataclass
class _Stack:
    """The pieces the pipeline shares across its phases."""

    backend: _Backend
    quarantine: _QuarantineView
    published: _PublishedView
    promoter: _PromoterView
    publisher: _RecordingPublisher
    signer: HmacDownloadUrlSigner


@pytest.fixture
def stack() -> _Stack:
    backend = _Backend(quarantine={}, published={})
    return _Stack(
        backend=backend,
        quarantine=_QuarantineView(backend),
        published=_PublishedView(backend),
        promoter=_PromoterView(backend),
        publisher=_RecordingPublisher(),
        signer=HmacDownloadUrlSigner(
            settings=DownloadUrlSignerSettings(
                backend_url="http://testserver",
                signing_secret=SIGNING_SECRET,
                default_expiry_seconds=900,
            )
        ),
    )


def _worker_ctx(stack: _Stack, session, scanner) -> dict:
    """The context ``scan_context.build_relay_context`` would hand arq."""
    lifecycle = ArtifactLifecycleService(
        unit_of_work=UnitOfWork(session),
        event_publisher=stack.publisher,
        promoter=stack.promoter,
    )
    return {
        "relay_enabled": True,
        "scan_metrics": ScanMetrics(),
        "session": session,
        "scan_job_repository": ScanJobRepository(session),
        "scan_orchestrator": ScanOrchestrator(
            repository=ScanJobRepository(session),
            scanner=scanner,
            verifier=StrictReportVerifier(),
            lifecycle=lifecycle,
        ),
        "quarantine_store": stack.quarantine,
        "scanner": scanner,
    }


async def _upload(stack: _Stack, db) -> tuple[UUID, UUID]:
    """Phase 1: the upload commits the artifact and its durable scan job."""
    async with db() as session:
        service = SoftwareService(
            quarantine_store=stack.quarantine,
            unit_of_work=UnitOfWork(session),
            category_service=None,
            event_publisher=stack.publisher,
            scan_job_queue=ScanJobIntake(store=ScanJobRepository(session)),
            upload_max_size_bytes=1024 * 1024,
        )
        software, version = await service.upload_package(
            user_id=uuid4(),
            category_id=uuid4(),
            name="Polymorphism",
            description="A sample package",
            version_number="1.0.0",
            visibility=SoftwareVisibility.PUBLIC,
            artifacts=[
                ArtifactStreamUpload(
                    filename="polymorphism.pdf",
                    content_type="application/pdf",
                    stream=BytesIO(CONTENT),
                )
            ],
        )
    assert stack.backend.quarantine, "the upload must have stored the artifact"
    return software.id, version.artifacts[0].id


async def _queued_job_id(stack: _Stack, db) -> UUID:
    async with db() as session:
        repository = ScanJobRepository(session)
        jobs = await repository.due(now=datetime.now(UTC), states=(ScanJobState.QUEUED,))
        assert len(jobs) == 1, f"expected exactly one queued job, got {len(jobs)}"
        return jobs[0].id


# ── the happy path ───────────────────────────────────────────────────────────


async def test_upload_relay_verdict_publish_download(stack: _Stack, db) -> None:
    software_id, artifact_id = await _upload(stack, db)
    job_id = await _queued_job_id(stack, db)

    # The artifact is queued, not published: fail-closed until a verdict.
    async with db() as session:
        repository = ScanJobRepository(session)
        job = await repository.get(job_id)
        assert job.state is ScanJobState.QUEUED
        software = await UnitOfWork(session).software_repo.get(software_id)
        version = software.get_version_by_semver(SemVer.parse("1.0.0"))
        assert version.artifacts[0].status is ArtifactStatus.SCAN_PENDING
        assert version.status is VersionStatus.DRAFT
        assert stack.backend.published == {}

    # Phase 2: reconciliation is the producer — the durable row becomes a
    # Redis wake-up, and the transfer worker relays the quarantined bytes.
    scanner = FakeScannerClient(reports=[_safe_report(artifact_id)])
    redis = _RecordingRedis()
    async with db() as session:
        ctx = _worker_ctx(stack, session, scanner)
        ctx["redis"] = redis
        enqueued = await reconcile_scan_jobs(ctx)
        assert enqueued >= 1
        assert ("transfer_scan_job", (str(job_id),), {"_queue_name": "scanning-transfer"}) in redis.enqueued

        await transfer_scan_job(ctx, str(job_id))

        job = await repository.get(job_id)
        assert job.state is ScanJobState.SCANNING
        assert job.scanner_job_id == "fake-1"
        assert job.relayed_sha256 == CONTENT_SHA256
        assert job.lease_owner is None, (
            "the transfer lease must be released with the SCANNING commit, "
            "or the control pool cannot claim until it expires"
        )
        assert scanner.uploaded["fake-1"] == (CONTENT_SHA256, len(CONTENT))
        software = await UnitOfWork(session).software_repo.get(software_id)
        version = software.get_version_by_semver(SemVer.parse("1.0.0"))
        assert version.artifacts[0].status is ArtifactStatus.SCANNING

    # Phase 3: the control worker polls, the verified Safe verdict promotes
    # the object, activates the artifact, and publishes the version.
    async with db() as session:
        ctx = _worker_ctx(stack, session, scanner)
        await control_scan_job(ctx, str(job_id))

        job = await ctx["scan_job_repository"].get(job_id)
        assert job.state is ScanJobState.COMPLETED
        assert job.verdict is ScanVerdict.SAFE

        software = await UnitOfWork(session).software_repo.get(software_id)
        version = software.get_version_by_semver(SemVer.parse("1.0.0"))
        artifact = version.artifacts[0]
        assert artifact.status is ArtifactStatus.ACTIVE
        assert artifact.promoted_at is not None
        assert version.status is VersionStatus.PUBLISHED, (
            "the last artifact's activation is what completes the version"
        )

    # The object moved: quarantine empty, published holds the exact bytes.
    assert stack.backend.quarantine == {}
    assert len(stack.backend.published) == 1, "nothing was promoted"
    published_key = next(iter(stack.backend.published))
    assert published_key.startswith(f"software/{software_id}/versions/")
    assert stack.backend.published[published_key] == CONTENT

    # The events this transaction recorded were dispatched with it.
    kinds = [type(event) for event in stack.publisher.published]
    assert ArtifactStatusChangedEvent in kinds
    assert VersionPublishedEvent in kinds

    # Phase 4: the download path authorizes, signs, and serves from the
    # published area — the flow the serving E2E covers over HTTP, here from
    # the service side against the state publication actually produced.
    async with db() as session:
        uow = UnitOfWork(session)
        download_service = DownloadService(
            uow=uow, url_signer=stack.signer, published_store=stack.published
        )
        service = SoftwareService(
            download_service=download_service,
            quarantine_store=stack.quarantine,
            unit_of_work=uow,
            category_service=None,
        )
        software = await service.get(software_id)
        signed = await service.download_artifact_url(
            software_id=software_id,
            version_number="1.0.0",
            artifact_id=artifact_id,
            user_id=software.owner_id,
        )

        assert signed.url.startswith(f"http://testserver{SIGNED_DOWNLOAD_ROUTE}/")
        version = software.get_version_by_semver(SemVer.parse("1.0.0"))
        real_key = version.artifacts[0].storage_key
        verification = stack.signer.verify_token(
            storage_key=real_key,
            expires=signed.expires_at,
            token=signed.token,
            method="GET",
        )
        assert verification.valid

        handle = await download_service.read_file(storage_key=real_key)
        assert handle.read() == CONTENT
        handle.close()

        # record_download incremented the counter in its own transaction on
        # its own load of the aggregate; the instance fetched above is
        # stale by design, so the count is asserted against a fresh read.
        fresh = await service.get(software_id)
        assert fresh.download_count == 1


# ── the fail-closed path ─────────────────────────────────────────────────────


async def test_a_malicious_verdict_activates_and_publishes_nothing(stack: _Stack, db) -> None:
    software_id, artifact_id = await _upload(stack, db)
    job_id = await _queued_job_id(stack, db)

    scanner = FakeScannerClient(reports=[_malicious_report(artifact_id)])
    async with db() as session:
        ctx = _worker_ctx(stack, session, scanner)
        await transfer_scan_job(ctx, str(job_id))
        await control_scan_job(ctx, str(job_id))

        job = await ctx["scan_job_repository"].get(job_id)
        assert job.state is ScanJobState.COMPLETED
        assert job.verdict is ScanVerdict.MALICIOUS

        software = await UnitOfWork(session).software_repo.get(software_id)
        version = software.get_version_by_semver(SemVer.parse("1.0.0"))
        artifact = version.artifacts[0]
        assert artifact.status is ArtifactStatus.REJECTED_MALICIOUS
        assert artifact.promoted_at is None
        assert version.status is VersionStatus.DRAFT

    # Nothing was promoted; the quarantined object is where it always was.
    assert stack.backend.published == {}
    assert len(stack.backend.quarantine) == 1

    kinds = [type(event) for event in stack.publisher.published]
    assert ArtifactStatusChangedEvent in kinds
    assert VersionPublishedEvent not in kinds

    # And the artifact stays undownloadable: the version never left DRAFT.
    async with db() as session:
        uow = UnitOfWork(session)
        service = SoftwareService(
            download_service=DownloadService(
                uow=uow, url_signer=stack.signer, published_store=stack.published
            ),
            quarantine_store=stack.quarantine,
            unit_of_work=uow,
            category_service=None,
        )
        software = await service.get(software_id)
        with pytest.raises(VersionNotDownloadableError):
            await service.download_artifact_url(
                software_id=software_id,
                version_number="1.0.0",
                artifact_id=artifact_id,
                user_id=software.owner_id,
            )
