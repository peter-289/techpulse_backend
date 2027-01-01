"""The security scan views end to end: repository, adapters, service.

These run the real ``SQLAlchemySoftwareRepository`` and ``ScanJobRepository``
through the shared adapters against an in-memory SQLite database, so what is
pinned here is the whole read path the router uses — not a mocked stand-in
for it. The behaviours under test are the ones the security centre depends on:

- visibility: a user sees only their own artifacts, even when the package is
  public, and the single-record read admits owner or admin and nothing else;
- the display-state decision applied to real rows, including the job states
  that separate waiting from scanning;
- summary and list agreement: the bucket counts add up to the total and match
  the rows the list serves;
- bucket ordering and pagination;
- the wire contract: the rendered record carries the decided fields and
  nothing sensitive — no quarantine reason, vendor, report reference, verdict
  or error detail.
"""

from __future__ import annotations

from datetime import UTC, datetime, timedelta
from uuid import UUID, uuid4

import pytest
import pytest_asyncio
from sqlalchemy.ext.asyncio import async_sessionmaker, create_async_engine

import app.infrastructure.database.models  # noqa: F401  (registers all tables)
from app.infrastructure.database.db_setup import Base
from app.infrastructure.database.models.scan_job import ScanJobModel
from app.infrastructure.database.models.software import (
    SoftwareArtifactModel,
    SoftwareModel,
    SoftwareVersionModel,
)
from app.infrastructure.projections import (
    ScanStateDirectoryAdapter,
    SoftwareArtifactDirectory,
)
from app.modules.scanning.infrastructure.repository import ScanJobRepository
from app.modules.security.application.services.scan_query_service import (
    SecurityScanQueryService,
)
from app.modules.software_management.infrastructure.persistence.repositories.sqlalchemy_software_repository import (  # noqa: E501
    SQLAlchemySoftwareRepository,
)

_T0 = datetime(2026, 1, 1, 12, 0, 0, tzinfo=UTC)

#: Every field the wire contract allows. A rendered record carrying anything
#: else — a verdict, a quarantine reason, a vendor, a report reference, an
#: error detail — fails the contract test below.
CONTRACT_FIELDS = {
    "artifact_id",
    "scan_job_id",
    "software_id",
    "software_name",
    "version",
    "file_name",
    "sha256",
    "size_bytes",
    "display_state",
    "bucket",
    "next_action",
    "uploaded_at",
    "last_activity_at",
    "scan_completed_at",
}


def _same_instant(left: datetime | None, right: datetime | None) -> bool:
    """Compare two timestamps regardless of SQLite's naive-datetime habit."""
    if left is None or right is None:
        return left is right
    if left.tzinfo is None:
        left = left.replace(tzinfo=UTC)
    if right.tzinfo is None:
        right = right.replace(tzinfo=UTC)
    return left == right


@pytest_asyncio.fixture
async def session():
    engine = create_async_engine("sqlite+aiosqlite:///:memory:")
    async with engine.begin() as conn:
        await conn.run_sync(Base.metadata.create_all)
    async with async_sessionmaker(engine, expire_on_commit=False)() as db:
        yield db
    await engine.dispose()


@pytest_asyncio.fixture
async def service(session):
    return SecurityScanQueryService(
        artifact_directory=SoftwareArtifactDirectory(
            SQLAlchemySoftwareRepository(session)
        ),
        scan_states=ScanStateDirectoryAdapter(ScanJobRepository(session)),
    )


def _software(session, *, owner_id: UUID, name: str, visibility: str = "public"):
    """Seed one package with one draft version; return (software, version)."""
    software_id = uuid4()
    session.add(
        SoftwareModel(
            id=str(software_id),
            owner_id=str(owner_id),
            name=name,
            description="seed",
            status="active",
            visibility=visibility,
            price_cents=0,
            currency="USD",
            access_policy="free",
            row_version=1,
            created_at=_T0,
            updated_at=_T0,
        )
    )
    version_id = _version(session, software_id=software_id, status="draft")
    return software_id, version_id


def _version(session, *, software_id: UUID, status: str, number: str = "1.0.0"):
    version_id = uuid4()
    session.add(
        SoftwareVersionModel(
            id=str(version_id),
            software_id=str(software_id),
            version=number,
            release_notes="",
            status=status,
            lock_version=0,
            created_at=_T0,
            updated_at=_T0,
        )
    )
    return version_id


def _artifact(
    session,
    *,
    software_id: UUID,
    version_id: UUID,
    status: str,
    created_at: datetime | None = None,
    updated_at: datetime | None = None,
    scan_completed_at: datetime | None = None,
) -> UUID:
    artifact_id = uuid4()
    created = created_at or _T0
    session.add(
        SoftwareArtifactModel(
            id=str(artifact_id),
            version_id=str(version_id),
            storage_key=f"software/{software_id}/{version_id}/{artifact_id}",
            file_name=f"{artifact_id.hex[:8]}.bin",
            content_type="application/octet-stream",
            file_hash=artifact_id.hex + "0" * 32,
            size_bytes=1024,
            status=status,
            quarantine_reason=None,
            scan_completed_at=scan_completed_at,
            created_at=created,
            updated_at=updated_at or created,
        )
    )
    return artifact_id


def _job(
    session,
    *,
    artifact_id: UUID,
    software_id: UUID,
    version_id: UUID,
    state: str,
    created_at: datetime | None = None,
    updated_at: datetime | None = None,
    completed_at: datetime | None = None,
    verdict: str | None = None,
) -> UUID:
    job_id = uuid4()
    created = created_at or _T0
    session.add(
        ScanJobModel(
            id=str(job_id),
            artifact_id=str(artifact_id),
            version_id=str(version_id),
            software_id=str(software_id),
            attempt=1,
            idempotency_key=job_id.hex,
            state=state,
            object_key=f"software/{software_id}/{version_id}/{artifact_id}",
            expected_sha256="a" * 64,
            expected_size=1024,
            platform="linux",
            declared_filename="seed.bin",
            priority=0,
            created_at=created,
            updated_at=updated_at or created,
            completed_at=completed_at,
            verdict=verdict,
            vendor="default",
        )
    )
    return job_id


# --- visibility -------------------------------------------------------------


@pytest.mark.asyncio
async def test_a_user_sees_only_their_own_artifacts_even_when_public(
    session, service
) -> None:
    owner_a, owner_b = uuid4(), uuid4()
    sw_a, ver_a = _software(session, owner_id=owner_a, name="A's public tool")
    sw_b, ver_b = _software(session, owner_id=owner_b, name="B's public tool")
    art_a = _artifact(session, software_id=sw_a, version_id=ver_a, status="active")
    art_b = _artifact(session, software_id=sw_b, version_id=ver_b, status="active")
    await session.commit()

    page_a = await service.list_scans(viewer_id=owner_a, limit=50)
    page_b = await service.list_scans(viewer_id=owner_b, limit=50)

    # Both packages are PUBLIC, and neither owner sees the other's artifacts:
    # public visibility is a catalogue concern, not a scan-view one.
    assert [str(item["artifact_id"]) for item in page_a["items"]] == [str(art_a)]
    assert [str(item["artifact_id"]) for item in page_b["items"]] == [str(art_b)]
    assert page_a["total"] == 1 and page_b["total"] == 1


@pytest.mark.asyncio
async def test_the_single_record_read_is_owner_or_admin_only(
    session, service
) -> None:
    owner_a, owner_b = uuid4(), uuid4()
    sw_a, ver_a = _software(session, owner_id=owner_a, name="A's tool")
    art_a = _artifact(session, software_id=sw_a, version_id=ver_a, status="active")
    job_id = _job(
        session,
        artifact_id=art_a,
        software_id=sw_a,
        version_id=ver_a,
        state="completed",
        verdict="safe",
    )
    await session.commit()

    # Owner: found.
    record = await service.get_scan(scan_id=job_id, viewer_id=owner_a)
    assert record is not None and record["artifact_id"] == art_a

    # Another user: not found — a 404, not a 403, so existence is not leaked.
    assert await service.get_scan(scan_id=job_id, viewer_id=owner_b) is None

    # An administrator: found, because reviewing one record of another owner's
    # artifact is an operator task.
    admin_record = await service.get_scan(
        scan_id=job_id, viewer_id=owner_b, is_admin=True
    )
    assert admin_record is not None and admin_record["artifact_id"] == art_a

    # The artifact id works as well as the scan job id, for every role above.
    assert (
        await service.get_scan(scan_id=art_a, viewer_id=owner_a)
    )["artifact_id"] == art_a
    assert await service.get_scan(scan_id=art_a, viewer_id=owner_b) is None

    # An id that is neither a job nor an artifact is not found, admin included.
    assert await service.get_scan(scan_id=uuid4(), viewer_id=owner_a) is None
    assert (
        await service.get_scan(scan_id=uuid4(), viewer_id=owner_a, is_admin=True)
        is None
    )


# --- the state mapping, on real rows ----------------------------------------


@pytest.mark.asyncio
async def test_list_maps_every_decided_state(session, service) -> None:
    owner = uuid4()
    sw, ver = _software(session, owner_id=owner, name="Mixed tool")
    published_ver = _version(session, software_id=sw, status="published", number="2.0.0")
    # artifact status, version to hang it on, job state, expected display state
    seeds = [
        ("scan_pending", ver, None, "waiting"),
        ("scan_pending", ver, "queued", "waiting"),
        ("scan_pending", ver, "transferring", "scanning"),
        ("scanning", ver, "scanning", "scanning"),
        ("active", ver, "completed", "passed"),
        ("active", published_ver, "completed", "published"),
        ("blocked_suspicious", ver, "completed", "blocked"),
        ("quarantined", ver, None, "blocked"),
        ("rejected_malicious", ver, "completed", "rejected"),
        ("scan_failed", ver, "failed", "failed"),
        # A finished job behind a scan_pending artifact is a contradiction the
        # service refuses to guess at.
        ("scan_pending", ver, "completed", "unavailable"),
    ]
    expected: dict[UUID, str] = {}
    for index, (status, version_id, job_state, state) in enumerate(seeds):
        artifact_id = _artifact(
            session,
            software_id=sw,
            version_id=version_id,
            status=status,
            created_at=_T0 + timedelta(minutes=index),
        )
        if job_state is not None:
            _job(
                session,
                artifact_id=artifact_id,
                software_id=sw,
                version_id=version_id,
                state=job_state,
                created_at=_T0 + timedelta(minutes=index),
            )
        expected[artifact_id] = state
    await session.commit()

    page = await service.list_scans(viewer_id=owner, limit=50)
    assert len(page["items"]) == len(seeds)
    for item in page["items"]:
        artifact_id = UUID(str(item["artifact_id"]))
        assert item["display_state"] == expected[artifact_id]
        assert item["bucket"] in {"needs_action", "in_progress", "passed"}


@pytest.mark.asyncio
async def test_rendered_records_carry_no_sensitive_fields(session, service) -> None:
    owner = uuid4()
    sw, ver = _software(session, owner_id=owner, name="Sensitive tool")
    art = _artifact(
        session, software_id=sw, version_id=ver, status="blocked_suspicious"
    )
    _job(
        session,
        artifact_id=art,
        software_id=sw,
        version_id=ver,
        state="completed",
        verdict="suspicious",
    )
    await session.commit()

    page = await service.list_scans(viewer_id=owner, limit=50)
    record = page["items"][0]
    assert set(record) == CONTRACT_FIELDS
    leaked = [
        key
        for key in record
        if any(
            word in key
            for word in ("quarantine", "provider", "report", "error", "verdict")
        )
    ]
    assert leaked == []


@pytest.mark.asyncio
async def test_scan_job_id_is_the_latest_job_or_null(session, service) -> None:
    owner = uuid4()
    sw, ver = _software(session, owner_id=owner, name="Jobbed tool")
    with_job = _artifact(session, software_id=sw, version_id=ver, status="scanning")
    # The earlier job is terminal: uq_scan_jobs_one_active_artifact allows only
    # one active (queued/transferring/scanning) job per artifact, so the latest
    # job below is the sole active one for this artifact.
    _job(
        session,
        artifact_id=with_job,
        software_id=sw,
        version_id=ver,
        state="completed",
        created_at=_T0 - timedelta(days=2),
    )
    latest = _job(
        session,
        artifact_id=with_job,
        software_id=sw,
        version_id=ver,
        state="transferring",
        created_at=_T0 - timedelta(days=1),
    )
    without_job = _artifact(
        session, software_id=sw, version_id=ver, status="scan_pending"
    )
    await session.commit()

    page = await service.list_scans(viewer_id=owner, limit=50)
    by_artifact = {str(item["artifact_id"]): item for item in page["items"]}
    # The rendered record carries UUIDs; the wire layer serialises them.
    assert by_artifact[str(with_job)]["scan_job_id"] == latest
    assert by_artifact[str(with_job)]["display_state"] == "scanning"
    assert by_artifact[str(without_job)]["scan_job_id"] is None
    assert by_artifact[str(without_job)]["display_state"] == "waiting"


@pytest.mark.asyncio
async def test_timestamps_report_upload_last_activity_and_scan_completion(
    session, service
) -> None:
    owner = uuid4()
    sw, ver = _software(session, owner_id=owner, name="Timed tool")
    uploaded = _T0
    touched = _T0 + timedelta(hours=1)
    completed = _T0 + timedelta(hours=2)
    artifact_id = _artifact(
        session,
        software_id=sw,
        version_id=ver,
        status="active",
        created_at=uploaded,
        updated_at=touched,
        scan_completed_at=completed,
    )
    _job(
        session,
        artifact_id=artifact_id,
        software_id=sw,
        version_id=ver,
        state="completed",
        created_at=uploaded,
        updated_at=touched,
        completed_at=completed,
        verdict="safe",
    )
    await session.commit()

    page = await service.list_scans(viewer_id=owner, limit=50)
    record = page["items"][0]
    assert _same_instant(record["uploaded_at"], uploaded)
    assert _same_instant(record["last_activity_at"], touched)
    assert _same_instant(record["scan_completed_at"], completed)


@pytest.mark.asyncio
async def test_last_activity_follows_the_busier_of_artifact_and_job(
    session, service
) -> None:
    owner = uuid4()
    sw, ver = _software(session, owner_id=owner, name="Busy tool")
    artifact_id = _artifact(
        session,
        software_id=sw,
        version_id=ver,
        status="scan_pending",
        updated_at=_T0,
    )
    _job(
        session,
        artifact_id=artifact_id,
        software_id=sw,
        version_id=ver,
        state="queued",
        updated_at=_T0 + timedelta(minutes=30),
    )
    await session.commit()

    page = await service.list_scans(viewer_id=owner, limit=50)
    assert _same_instant(page["items"][0]["last_activity_at"], _T0 + timedelta(minutes=30))


# --- ordering, buckets and pagination ---------------------------------------


@pytest.mark.asyncio
async def test_list_is_ordered_needs_action_then_in_progress_then_passed_then_newest(
    session, service
) -> None:
    owner = uuid4()
    sw, ver = _software(session, owner_id=owner, name="Ordered tool")
    old_failed = _artifact(
        session,
        software_id=sw,
        version_id=ver,
        status="scan_failed",
        created_at=_T0,
    )
    old_waiting = _artifact(
        session,
        software_id=sw,
        version_id=ver,
        status="scan_pending",
        created_at=_T0 + timedelta(minutes=1),
    )
    new_passed = _artifact(
        session,
        software_id=sw,
        version_id=ver,
        status="active",
        created_at=_T0 + timedelta(minutes=2),
    )
    new_failed = _artifact(
        session,
        software_id=sw,
        version_id=ver,
        status="scan_failed",
        created_at=_T0 + timedelta(minutes=3),
    )
    new_waiting = _artifact(
        session,
        software_id=sw,
        version_id=ver,
        status="scan_pending",
        created_at=_T0 + timedelta(minutes=4),
    )
    await session.commit()

    page = await service.list_scans(viewer_id=owner, limit=50)
    order = [str(item["artifact_id"]) for item in page["items"]]
    buckets = [item["bucket"] for item in page["items"]]
    # Bucket order first...
    assert buckets == [
        "needs_action",
        "needs_action",
        "in_progress",
        "in_progress",
        "passed",
    ]
    # ...then newest upload inside each bucket.
    assert order == [
        str(new_failed),
        str(old_failed),
        str(new_waiting),
        str(old_waiting),
        str(new_passed),
    ]


@pytest.mark.asyncio
async def test_bucket_filter_and_pagination_agree(session, service) -> None:
    owner = uuid4()
    sw, ver = _software(session, owner_id=owner, name="Paged tool")
    for index in range(3):
        _artifact(
            session,
            software_id=sw,
            version_id=ver,
            status="scan_failed",
            created_at=_T0 + timedelta(minutes=index),
        )
    for index in range(2):
        _artifact(
            session,
            software_id=sw,
            version_id=ver,
            status="active",
            created_at=_T0 + timedelta(minutes=10 + index),
        )
    await session.commit()

    everything = await service.list_scans(viewer_id=owner, limit=50)
    assert everything["total"] == 5

    needs_action = await service.list_scans(
        viewer_id=owner, limit=50, bucket="needs_action"
    )
    assert needs_action["total"] == 3
    assert all(item["bucket"] == "needs_action" for item in needs_action["items"])
    assert needs_action["bucket"] == "needs_action"

    first_page = await service.list_scans(viewer_id=owner, limit=2, offset=0)
    second_page = await service.list_scans(viewer_id=owner, limit=2, offset=2)
    third_page = await service.list_scans(viewer_id=owner, limit=2, offset=4)
    assert len(first_page["items"]) == 2
    assert len(second_page["items"]) == 2
    assert len(third_page["items"]) == 1
    ids = [
        str(item["artifact_id"])
        for item in first_page["items"] + second_page["items"] + third_page["items"]
    ]
    assert len(set(ids)) == 5, "pages must not overlap or drop records"
    assert first_page["limit"] == 2 and second_page["offset"] == 2

    empty_bucket = await service.list_scans(
        viewer_id=owner, limit=50, bucket="in_progress"
    )
    assert empty_bucket["total"] == 0 and empty_bucket["items"] == []


@pytest.mark.asyncio
async def test_summary_counts_add_up_and_agree_with_the_list(
    session, service
) -> None:
    owner = uuid4()
    other = uuid4()
    sw, ver = _software(session, owner_id=owner, name="Counted tool")
    sw_other, ver_other = _software(session, owner_id=other, name="Not counted")
    seeds = [
        "scan_failed",
        "scan_pending",
        "active",
        "blocked_suspicious",
        "rejected_malicious",
    ]
    for index, status in enumerate(seeds):
        _artifact(
            session,
            software_id=sw,
            version_id=ver,
            status=status,
            created_at=_T0 + timedelta(minutes=index),
        )
    # The other owner's artifact must not enter these counts.
    _artifact(session, software_id=sw_other, version_id=ver_other, status="active")
    await session.commit()

    summary = await service.summary(viewer_id=owner)
    assert summary == {
        "total": 5,
        "needs_action": 3,
        "in_progress": 1,
        "passed": 1,
    }
    assert (
        summary["needs_action"] + summary["in_progress"] + summary["passed"]
        == summary["total"]
    )

    # The list, paged through completely, agrees record for record.
    listed: list[dict] = []
    offset = 0
    while True:
        page = await service.list_scans(viewer_id=owner, limit=2, offset=offset)
        listed.extend(page["items"])
        offset += 2
        if offset >= page["total"]:
            break
    assert len(listed) == summary["total"]
    counted = {"needs_action": 0, "in_progress": 0, "passed": 0}
    for item in listed:
        counted[item["bucket"]] += 1
    assert counted == {
        "needs_action": summary["needs_action"],
        "in_progress": summary["in_progress"],
        "passed": summary["passed"],
    }


@pytest.mark.asyncio
async def test_summary_and_list_empty_for_a_user_without_artifacts(
    session, service
) -> None:
    summary = await service.summary(viewer_id=uuid4())
    assert summary == {"total": 0, "needs_action": 0, "in_progress": 0, "passed": 0}
    page = await service.list_scans(viewer_id=uuid4(), limit=50)
    assert page == {
        "items": [],
        "total": 0,
        "limit": 50,
        "offset": 0,
        "bucket": None,
    }