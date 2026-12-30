"""The artifact upload path, end to end through the service.

``SoftwareService._process_artifact`` -- filename sanitising, quarantine
persistence, scan-job enqueuing, constructing the artifact -- had no test at
all once the generation-1 staging path was removed, and the streaming path the
routers actually use (``ArtifactStreamUpload`` -> ``QuarantineStore.
save_stream``) is the only one left. These tests exercise it so that class of
break is caught: a missing import, a dropped size bound, or a scan job whose
checksum does not match what was stored.

The quarantine store is a fake that behaves like the contract: bounded writes,
hashing as it reads, and cleanup the service can rely on. The S3 adapter's own
behaviour is a separate concern; what matters here is that the service hands
the adapter the configured bound, records what the adapter reports, and
compensates when the transaction does not commit.
"""

from __future__ import annotations

import hashlib
from io import BytesIO
from uuid import uuid4

import pytest

from app.modules.scanning.application.intake import ScanJobIntake
from app.modules.scanning.domain.scan_job import ScanJobState
from app.modules.shared.enums import ArtifactStatus, SoftwareVisibility, VersionStatus
from app.modules.software_management.application.services.software_service import (
    SoftwareService,
)
from app.modules.software_management.domain.entities.software import Software
from app.modules.software_management.domain.events.events import (
    ArtifactAddedToVersion,
    VersionAddedEvent,
    VersionPublishedEvent,
)
from app.modules.software_management.domain.exceptions import (
    SoftwareDomainError,
    SoftwareValidationError,
)
from app.modules.software_management.domain.ports.artifact_upload import (
    ArtifactStreamUpload,
)
from app.modules.software_management.domain.ports.storage import (
    StoredObject,
    StorageWriteError,
)
from app.modules.software_management.domain.value_objects import SemVer


class _FakeQuarantine:
    """A dict-backed ``QuarantineStore`` that honours the port's contract.

    ``save_stream`` reads with a bound (the way the real adapters do), hashes
    what it accepts, and reports size and checksum back.
    """

    def __init__(self) -> None:
        self.saved: dict[str, bytes] = {}
        self.deleted: list[str] = []
        self.bounded_by: list[int] = []

    def save_stream(
        self, *, storage_key: str, source, max_size_bytes: int
    ) -> StoredObject:
        self.bounded_by.append(max_size_bytes)
        data = source.read(max_size_bytes + 1)
        if len(data) > max_size_bytes:
            raise StorageWriteError("Uploaded artifact exceeds the size limit.")
        self.saved[storage_key] = data
        return StoredObject(
            storage_key=storage_key,
            size_bytes=len(data),
            etag=None,
            sha256=hashlib.sha256(data).hexdigest(),
        )

    def stat(self, *, storage_key: str) -> StoredObject:
        data = self.saved[storage_key]
        return StoredObject(
            storage_key=storage_key,
            size_bytes=len(data),
            etag=None,
            sha256=hashlib.sha256(data).hexdigest(),
        )

    def exists(self, *, storage_key: str) -> bool:
        return storage_key in self.saved

    def delete(self, *, storage_key: str) -> None:
        self.saved.pop(storage_key, None)
        self.deleted.append(storage_key)

    def open_stream(self, *, storage_key: str, expected_etag: str | None = None):
        raise NotImplementedError


class _FakeRepo:
    def __init__(self, software: Software | None) -> None:
        self.software = software
        self.saved: list[Software] = []

    async def get(self, software_id):
        return self.software

    async def save(self, software: Software) -> Software:
        self.saved.append(software)
        return software


class _FakeUow:
    def __init__(self, repo: _FakeRepo) -> None:
        self.software_repo = repo
        self.session = None

    def read_only(self):
        return self

    async def __aenter__(self):
        return self

    async def __aexit__(self, *exc):
        return False


class _FakeScanJobStore:
    """Stands in for the scan-job repository: intake only ever adds."""

    def __init__(self) -> None:
        self.added: list = []

    async def add(self, job) -> None:
        self.added.append(job)


class _RecordingPublisher:
    def __init__(self) -> None:
        self.published: list = []

    async def publish(self, events) -> None:
        self.published.extend(events)


def _software() -> Software:
    return Software.create(
        name="Pkg",
        description="desc",
        owner_id=uuid4(),
        visibility=SoftwareVisibility.PUBLIC,
    )


def _upload(filename: str = "package.zip", content: bytes = b"abcd") -> ArtifactStreamUpload:
    return ArtifactStreamUpload(
        filename=filename,
        content_type="application/zip",
        stream=BytesIO(content),
    )


async def _upload_version(
    service: SoftwareService, software: Software, *, filename: str = "package.zip", content: bytes = b"abcd"
):
    return await service.upload_version(
        software_id=software.id,
        user_id=software.owner_id,
        version_number="1.0.0",
        release_notes="first",
        artifacts=[_upload(filename=filename, content=content)],
    )


async def test_upload_version_holds_artifact_until_scan_is_verified() -> None:
    software = _software()
    repo = _FakeRepo(software)
    publisher = _RecordingPublisher()
    quarantine = _FakeQuarantine()
    service = SoftwareService(
        quarantine_store=quarantine,
        unit_of_work=_FakeUow(repo),
        event_publisher=publisher,
    )

    version = await _upload_version(service, software)

    assert version.status is VersionStatus.DRAFT
    assert [a.filename for a in version.artifacts] == ["package.zip"]
    assert version.artifacts[0].status is ArtifactStatus.SCAN_PENDING
    assert version.artifacts[0].promoted_at is None
    assert repo.saved == [software]
    assert len(quarantine.saved) == 1
    # The stored bytes are the uploaded bytes, and the artifact's checksum is
    # the one the store computed -- not one the service invented.
    stored_key, stored_bytes = next(iter(quarantine.saved.items()))
    assert stored_bytes == b"abcd"
    assert (
        version.artifacts[0].sha256
        == hashlib.sha256(b"abcd").hexdigest()
    )
    assert version.artifacts[0].storage_key == stored_key

    kinds = [type(e) for e in publisher.published]
    assert ArtifactAddedToVersion in kinds
    assert VersionAddedEvent in kinds
    assert VersionPublishedEvent not in kinds
    # dispatch drains the aggregate
    assert software.pull_events() == []


async def test_the_configured_size_bound_reaches_the_storage_adapter() -> None:
    """The limit is the service's to pass, the adapter's to enforce."""
    software = _software()
    quarantine = _FakeQuarantine()
    service = SoftwareService(
        quarantine_store=quarantine,
        unit_of_work=_FakeUow(_FakeRepo(software)),
        upload_max_size_bytes=1024,
    )

    await _upload_version(service, software, content=b"x" * 512)

    assert quarantine.bounded_by == [1024]


async def test_an_oversized_upload_is_refused_and_stored_nothing() -> None:
    software = _software()
    repo = _FakeRepo(software)
    quarantine = _FakeQuarantine()
    service = SoftwareService(
        quarantine_store=quarantine,
        unit_of_work=_FakeUow(repo),
        upload_max_size_bytes=3,
    )

    with pytest.raises(SoftwareDomainError, match="could not be stored"):
        await _upload_version(service, software, content=b"abcdef")

    assert quarantine.saved == {}
    assert repo.saved == []


async def test_an_empty_upload_is_rejected_by_the_artifact_invariant() -> None:
    """Empty is the artifact's business: size must be positive.

    The stream carries no length the service could check before storing, so
    the refusal happens where the invariant lives -- and it is still a domain
    error the router can map.
    """
    software = _software()
    service = SoftwareService(
        quarantine_store=_FakeQuarantine(),
        unit_of_work=_FakeUow(_FakeRepo(software)),
    )

    with pytest.raises(SoftwareDomainError, match="empty"):
        await _upload_version(service, software, content=b"")


async def test_traversal_filename_is_reduced_to_its_basename() -> None:
    software = _software()
    service = SoftwareService(
        quarantine_store=_FakeQuarantine(),
        unit_of_work=_FakeUow(_FakeRepo(software)),
    )

    version = await _upload_version(service, software, filename="../../etc/passwd")

    assert [a.filename for a in version.artifacts] == ["passwd"]


async def test_a_failed_transaction_cleans_up_what_was_already_stored() -> None:
    """The second artifact fails; the first one's bytes must not linger.

    Compensation is tied to the commit, not the exception type, and storage
    has no rollback of its own -- the service is what keeps the store free of
    orphans when the aggregate never lands.
    """

    class _RefusingSecond:
        """Succeeds for the first stream, refuses the second."""

        def __init__(self) -> None:
            self.calls = 0

        def save_stream(self, *, storage_key, source, max_size_bytes):
            self.calls += 1
            if self.calls == 2:
                raise StorageWriteError("refused")
            data = source.read(max_size_bytes)
            return StoredObject(
                storage_key=storage_key,
                size_bytes=len(data),
                etag=None,
                sha256=hashlib.sha256(data).hexdigest(),
            )

        def stat(self, *, storage_key):
            raise AssertionError("stat must not run: nothing committed")

        def exists(self, *, storage_key):
            return False

        def delete(self, *, storage_key):
            deleted_keys.append(storage_key)

    deleted_keys: list[str] = []
    software = _software()
    repo = _FakeRepo(software)
    service = SoftwareService(
        quarantine_store=_RefusingSecond(),  # type: ignore[arg-type]
        unit_of_work=_FakeUow(repo),
    )

    with pytest.raises(SoftwareDomainError):
        await service.upload_version(
            software_id=software.id,
            user_id=software.owner_id,
            version_number="1.0.0",
            release_notes="first",
            artifacts=[_upload("a.zip", b"aaa"), _upload("b.zip", b"bbb")],
        )

    assert deleted_keys, "the stored first artifact was not cleaned up"
    assert repo.saved == []


async def test_a_scan_job_is_enqueued_with_what_the_store_reported() -> None:
    """The durable relay job carries the artifact's real checksum and size.

    A job whose expected hash does not match the stored object would fail the
    relay's integrity check later; enqueuing it is only correct when both come
    from the same ``save_stream`` result.
    """
    software = _software()
    quarantine = _FakeQuarantine()
    scan_jobs = _FakeScanJobStore()
    service = SoftwareService(
        quarantine_store=quarantine,
        unit_of_work=_FakeUow(_FakeRepo(software)),
        # The scanning context's real intake over a fake store: the service
        # talks to the ScanJobQueue port, and the job that lands in the store
        # is the one intake builds.
        scan_job_queue=ScanJobIntake(store=scan_jobs),
    )

    version = await _upload_version(service, software, content=b"relay-me")

    assert len(scan_jobs.added) == 1
    job = scan_jobs.added[0]
    artifact = version.artifacts[0]
    assert job.state is ScanJobState.QUEUED
    assert job.object_key == artifact.storage_key
    assert job.expected_sha256 == artifact.sha256 == hashlib.sha256(b"relay-me").hexdigest()
    assert job.expected_size == artifact.size_bytes == len(b"relay-me")
    assert job.expected_etag is None
    assert job.idempotency_key == f"{artifact.id}:1"
    assert job.platform == "linux"


async def test_download_dispatch_failure_does_not_fail_the_upload() -> None:
    """The transaction already committed; a logging failure is not a 500."""

    class _Exploding:
        async def publish(self, events) -> None:
            raise RuntimeError("broker down")

    software = _software()
    repo = _FakeRepo(software)
    service = SoftwareService(
        quarantine_store=_FakeQuarantine(),
        unit_of_work=_FakeUow(repo),
        event_publisher=_Exploding(),
    )

    version = await _upload_version(service, software)

    assert version.status is VersionStatus.DRAFT
    assert SemVer.parse("1.0.0") == version.number


async def test_admin_approval_cannot_publish_software() -> None:
    software = _software()
    repo = _FakeRepo(software)
    service = SoftwareService(unit_of_work=_FakeUow(repo))

    with pytest.raises(SoftwareDomainError, match="cannot publish software"):
        await service.review_admin(
            software_id=software.id,
            action="approve",
            actor_id=uuid4(),
        )

    assert software.status.value == "draft"
    assert repo.saved == []


def test_software_validation_error_is_a_domain_error() -> None:
    """The empty-upload refusal must stay mappable by the router's http_error."""
    assert issubclass(SoftwareValidationError, SoftwareDomainError)
