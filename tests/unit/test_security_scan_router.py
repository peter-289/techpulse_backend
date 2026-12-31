"""The security HTTP surface: status codes, filtering and the wire shape.

The service-level behaviour (visibility, mapping, aggregation) is pinned in
``test_security_scan_queries.py`` against the real repositories. This file
checks the part only the router owns:

- ``GET /scans`` and ``GET /scan-reports`` answer with the paged envelope —
  items, total, limit, offset, bucket — and the rows carry the decided
  fields and nothing sensitive;
- the bucket filter works, and an unknown bucket is a 422 rather than an
  empty list that reads as "nothing needs your attention";
- ``GET /scan-reports/{scan_id}`` answers 200 for the owner and for an
  administrator, and 404 — not 403 — for everyone else;
- ``POST /scan`` declares and answers 501: rescan is unimplemented, and a
  client told "202 accepted" would wait for a result that never comes;
- ``GET /summary`` answers with the bucket counts that add up to the total.

The application is built here rather than imported from ``app.main`` for the
same reason as ``test_admin_api.py``: the real one installs the audit
middleware, which writes to the configured database.
"""

from __future__ import annotations

from datetime import UTC, datetime, timedelta
from uuid import UUID, uuid4

import app.infrastructure.database.models  # noqa: F401  (registers all tables)
import httpx
import pytest
import pytest_asyncio
from fastapi import FastAPI
from sqlalchemy.ext.asyncio import async_sessionmaker, create_async_engine
from sqlalchemy.pool import StaticPool

from app.infrastructure.database.db_setup import Base
from app.infrastructure.database.models.scan_job import ScanJobModel
from app.infrastructure.database.models.software import (
    SoftwareArtifactModel,
    SoftwareModel,
    SoftwareVersionModel,
)
from app.modules.security.api.router.security_router import router as security_router
from app.modules.security.dependencies import CurrentUser, get_current_user
from app.modules.shared.dependencies import get_db

_T0 = datetime(2026, 1, 1, 12, 0, 0, tzinfo=UTC)

SENSITIVE_SUBSTRINGS = ("quarantine", "provider", "report", "error", "verdict")


@pytest_asyncio.fixture
async def session_factory():
    """One in-memory database shared by every session in the test.

    ``StaticPool`` is required, not incidental: without it each connection to
    ``:memory:`` gets its own private database.
    """
    engine = create_async_engine(
        "sqlite+aiosqlite:///:memory:",
        connect_args={"check_same_thread": False},
        poolclass=StaticPool,
    )
    async with engine.begin() as conn:
        await conn.run_sync(Base.metadata.create_all)
    factory = async_sessionmaker(engine, expire_on_commit=False)
    yield factory
    await engine.dispose()


OWNER = uuid4()
STRANGER = uuid4()
ADMIN = uuid4()


@pytest_asyncio.fixture
async def seeded(session_factory) -> dict:
    """One artifact per owner, in a known state, with a scan job."""
    async with session_factory() as db:
        software_id = uuid4()
        db.add(
            SoftwareModel(
                id=str(software_id),
                owner_id=str(OWNER),
                name="Owner's tool",
                description="seed",
                status="active",
                visibility="public",
                price_cents=0,
                currency="USD",
                access_policy="free",
                row_version=1,
                created_at=_T0,
                updated_at=_T0,
            )
        )
        version_id = uuid4()
        db.add(
            SoftwareVersionModel(
                id=str(version_id),
                software_id=str(software_id),
                version="1.0.0",
                release_notes="",
                status="draft",
                lock_version=0,
                created_at=_T0,
                updated_at=_T0,
            )
        )
        artifact_id = uuid4()
        db.add(
            SoftwareArtifactModel(
                id=str(artifact_id),
                version_id=str(version_id),
                storage_key=f"software/{software_id}/{version_id}/{artifact_id}",
                file_name="owner-tool.bin",
                content_type="application/octet-stream",
                file_hash="b" * 64,
                size_bytes=2048,
                status="scan_failed",
                quarantine_reason=None,
                created_at=_T0,
                updated_at=_T0 + timedelta(minutes=5),
            )
        )
        job_id = uuid4()
        db.add(
            ScanJobModel(
                id=str(job_id),
                artifact_id=str(artifact_id),
                version_id=str(version_id),
                software_id=str(software_id),
                attempt=1,
                idempotency_key=job_id.hex,
                state="failed",
                object_key=f"software/{software_id}/{version_id}/{artifact_id}",
                expected_sha256="a" * 64,
                expected_size=2048,
                platform="linux",
                declared_filename="owner-tool.bin",
                priority=0,
                created_at=_T0,
                updated_at=_T0 + timedelta(minutes=5),
                completed_at=_T0 + timedelta(minutes=5),
                error_code="scanner_unreachable",
                error_detail="the scanner did not answer",
                vendor="default",
            )
        )
        await db.commit()
    return {
        "software_id": software_id,
        "version_id": version_id,
        "artifact_id": artifact_id,
        "job_id": job_id,
    }


def _user(user_id) -> CurrentUser:
    role = "ADMIN" if user_id == ADMIN else "USER"
    return CurrentUser(user_id=user_id, role=role)


@pytest_asyncio.fixture
async def client(session_factory, seeded):
    """The security router with the database and the principal under test swapped.

    ``get_current_user`` is overridden per test through ``app.state``-free
    dependency overrides: each test sets ``client``'s principal by re-binding
    the override before its first request.
    """
    app = FastAPI()
    app.include_router(security_router)

    async def _get_db():
        async with session_factory() as db:
            yield db

    app.dependency_overrides[get_db] = _get_db
    transport = httpx.ASGITransport(app=app)
    async with httpx.AsyncClient(transport=transport, base_url="http://test") as http:
        http.app = app
        yield http


def _login(http: httpx.AsyncClient, user_id: UUID) -> None:
    """Bind the next requests of ``http`` to ``user_id``."""
    http.app.dependency_overrides[get_current_user] = lambda: _user(user_id)


# --- list --------------------------------------------------------------------


@pytest.mark.asyncio
async def test_scans_answer_with_the_paged_envelope(client, seeded) -> None:
    _login(client, OWNER)
    response = await client.get("/api/v1/security/scans")
    assert response.status_code == 200
    body = response.json()
    assert set(body) == {"items", "total", "limit", "offset", "bucket"}
    assert body["total"] == 1
    assert body["limit"] == 50
    assert body["offset"] == 0
    assert body["bucket"] is None

    record = body["items"][0]
    assert set(record) == {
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
    assert record["artifact_id"] == str(seeded["artifact_id"])
    assert record["scan_job_id"] == str(seeded["job_id"])
    assert record["display_state"] == "failed"
    assert record["bucket"] == "needs_action"
    assert record["next_action"] == "contact_support"
    # The raw job carried an error code and detail; neither may reach the wire.
    assert not [key for key in record if any(s in key for s in SENSITIVE_SUBSTRINGS)]


@pytest.mark.asyncio
async def test_scans_only_return_the_callers_own_records(client, seeded) -> None:
    _login(client, STRANGER)
    body = (await client.get("/api/v1/security/scans")).json()
    assert body["total"] == 0
    assert body["items"] == []


@pytest.mark.asyncio
async def test_scans_accept_the_bucket_filter_and_reject_unknown_buckets(
    client, seeded
) -> None:
    _login(client, OWNER)
    filtered = await client.get(
        "/api/v1/security/scans", params={"bucket": "needs_action"}
    )
    assert filtered.status_code == 200
    assert filtered.json()["total"] == 1
    assert filtered.json()["bucket"] == "needs_action"

    empty = await client.get(
        "/api/v1/security/scans", params={"bucket": "passed"}
    )
    assert empty.json()["total"] == 0

    rejected = await client.get("/api/v1/security/scans", params={"bucket": "nope"})
    assert rejected.status_code == 422


@pytest.mark.asyncio
async def test_scan_reports_alias_answers_the_same_envelope(client, seeded) -> None:
    _login(client, OWNER)
    response = await client.get("/api/v1/security/scan-reports")
    assert response.status_code == 200
    body = response.json()
    assert body["total"] == 1
    assert body["items"][0]["artifact_id"] == str(seeded["artifact_id"])


# --- single record ------------------------------------------------------------


@pytest.mark.asyncio
async def test_single_record_read_is_owner_or_admin(client, seeded) -> None:
    # Owner: 200.
    _login(client, OWNER)
    owner_response = await client.get(f"/api/v1/security/scan-reports/{seeded['job_id']}")
    assert owner_response.status_code == 200

    # A stranger: 404, not 403 — the endpoint does not confirm the record.
    _login(client, STRANGER)
    stranger_response = await client.get(
        f"/api/v1/security/scan-reports/{seeded['job_id']}"
    )
    assert stranger_response.status_code == 404

    # An administrator: 200.
    _login(client, ADMIN)
    admin_response = await client.get(
        f"/api/v1/security/scan-reports/{seeded['job_id']}"
    )
    assert admin_response.status_code == 200
    assert admin_response.json()["artifact_id"] == str(seeded["artifact_id"])

    # An id that exists as neither job nor artifact: 404 for everyone.
    missing = uuid4()
    _login(client, OWNER)
    assert (
        await client.get(f"/api/v1/security/scan-reports/{missing}")
    ).status_code == 404


# --- rescan and summary --------------------------------------------------------


@pytest.mark.asyncio
async def test_rescan_declares_and_answers_501(client, seeded) -> None:
    _login(client, OWNER)
    response = await client.post(
        "/api/v1/security/scan", json={"artifact_id": str(seeded["artifact_id"])}
    )
    assert response.status_code == 501


@pytest.mark.asyncio
async def test_summary_answers_the_bucket_counts(client, seeded) -> None:
    _login(client, OWNER)
    body = (await client.get("/api/v1/security/summary")).json()
    assert body == {"total": 1, "needs_action": 1, "in_progress": 0, "passed": 0}

    _login(client, STRANGER)
    assert (await client.get("/api/v1/security/summary")).json() == {
        "total": 0,
        "needs_action": 0,
        "in_progress": 0,
        "passed": 0,
    }