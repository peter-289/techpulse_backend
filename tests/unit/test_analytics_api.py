"""Behaviour of the authenticated GET /api/v1/analytics endpoint."""

from __future__ import annotations

from datetime import UTC, date, datetime, timedelta
from uuid import uuid4

import app.infrastructure.database.models  # noqa: F401  (registers all tables)
import httpx
import pytest
import pytest_asyncio
from fastapi import Depends, FastAPI
from jose import jwt
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker, create_async_engine
from sqlalchemy.pool import StaticPool

from app.core.config import settings
from app.exceptions.handlers import register_exception_handlers
from app.infrastructure.database.db_setup import Base
from app.infrastructure.database.models.download_event import DownloadEventModel
from app.infrastructure.database.models.software import SoftwareModel
from app.infrastructure.database.models.session import UserSession
from app.infrastructure.database.models.user import User
from app.modules.analytics.analytics_router import router as analytics_router
from app.modules.analytics.application.services.analytics_service import AnalyticsService
from app.modules.analytics.dependencies import get_analytics_service
from app.modules.analytics.infrastructure.persistence.repositories.analytics_repo import (
    SQLAlchemyAnalyticsRepository,
)
from app.modules.security.token_manager import ACCESS_TOKEN_TYPE, EXPECTED_ISSUER
from app.modules.shared.dependencies import get_db
from app.modules.shared.enums import (
    RoleEnum,
    SoftwareStatus,
    SoftwareVisibility,
    UserStatus,
)


def _access_token(user_id: str, session_id: int) -> str:
    now = datetime.now(UTC)
    return jwt.encode(
        {
            "sub": user_id,
            "sid": session_id,
            "typ": ACCESS_TOKEN_TYPE,
            "iss": EXPECTED_ISSUER,
            "iat": now,
            "jti": "jti-for-tests",
            "exp": now + timedelta(minutes=30),
        },
        settings.SECRET_KEY,
        algorithm=settings.ALGORITHM,
    )


def _auth(token: str) -> dict[str, str]:
    return {"Authorization": f"Bearer {token}"}


@pytest_asyncio.fixture
async def session_factory():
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


@pytest.fixture
def clock():
    return {"now": datetime(2027, 1, 2, 12, 0, tzinfo=UTC)}


@pytest_asyncio.fixture
async def client(session_factory, clock):
    app = FastAPI()
    register_exception_handlers(app)
    app.include_router(analytics_router)

    async def _get_db():
        async with session_factory() as db:
            yield db

    async def _get_analytics_service(db: AsyncSession = Depends(get_db)):
        yield AnalyticsService(
            repository=SQLAlchemyAnalyticsRepository(db),
            clock=lambda: clock["now"],
        )

    app.dependency_overrides[get_db] = _get_db
    app.dependency_overrides[get_analytics_service] = _get_analytics_service
    transport = httpx.ASGITransport(app=app)
    async with httpx.AsyncClient(transport=transport, base_url="http://test") as http:
        yield http


async def _seed_user(
    session_factory,
    *,
    role: RoleEnum = RoleEnum.USER,
) -> tuple[str, str]:
    async with session_factory() as db:
        user = User(
            id=str(uuid4()),
            full_name="Analytics User",
            username=f"user_{uuid4().hex[:8]}",
            email=f"{uuid4().hex}@example.com",
            password_hash="$argon2id$fake",
            status=UserStatus.VERIFIED,
            role=role,
        )
        user_session = UserSession(
            user_id=user.id,
            refresh_token_hash=uuid4().hex,
            expires_at=datetime.now(UTC) + timedelta(days=1),
        )
        db.add_all([user, user_session])
        await db.commit()
        await db.refresh(user_session)
        return user.id, _access_token(user.id, user_session.id)


async def _seed_software(
    session_factory,
    *,
    owner_id: str,
    name: str,
    status: SoftwareStatus = SoftwareStatus.ACTIVE,
    visibility: SoftwareVisibility = SoftwareVisibility.PUBLIC,
    download_count: int = 0,
    deleted_at: datetime | None = None,
) -> str:
    now = datetime(2027, 1, 1, tzinfo=UTC)
    software_id = str(uuid4())
    async with session_factory() as db:
        db.add(
            SoftwareModel(
                id=software_id,
                owner_id=owner_id,
                name=name,
                description="desc",
                status=status,
                visibility=visibility,
                price_cents=0,
                currency="USD",
                access_policy="FREE",
                row_version=1,
                created_at=now,
                updated_at=now,
                download_count=download_count,
                deleted_at=deleted_at,
            )
        )
        await db.commit()
    return software_id


async def _seed_event(
    session_factory,
    *,
    software_id: str,
    occurred_at: datetime,
    version_id: str | None = None,
) -> None:
    async with session_factory() as db:
        db.add(
            DownloadEventModel(
                id=str(uuid4()),
                software_id=software_id,
                version_id=version_id,
                occurred_at=occurred_at,
            )
        )
        await db.commit()


@pytest.mark.asyncio
async def test_analytics_requires_authentication(client) -> None:
    response = await client.get("/api/v1/analytics")

    assert response.status_code == 401


@pytest.mark.asyncio
async def test_analytics_isolates_owner_rows_and_excludes_deleted_software(
    client, session_factory
) -> None:
    owner_a, token_a = await _seed_user(session_factory)
    owner_b, _ = await _seed_user(session_factory)
    active = await _seed_software(
        session_factory,
        owner_id=owner_a,
        name="Active Public",
        download_count=10,
    )
    private = await _seed_software(
        session_factory,
        owner_id=owner_a,
        name="Private",
        visibility=SoftwareVisibility.PRIVATE,
        download_count=4,
    )
    deleted = await _seed_software(
        session_factory,
        owner_id=owner_a,
        name="Deleted",
        status=SoftwareStatus.DELETED,
        download_count=100,
        deleted_at=datetime(2027, 1, 1, tzinfo=UTC),
    )
    other = await _seed_software(
        session_factory,
        owner_id=owner_b,
        name="Other",
        download_count=7,
    )

    today = datetime(2027, 1, 2, 10, 0, tzinfo=UTC)
    await _seed_event(session_factory, software_id=active, occurred_at=today)
    await _seed_event(
        session_factory, software_id=active, occurred_at=today - timedelta(hours=1)
    )
    await _seed_event(session_factory, software_id=private, occurred_at=today)
    await _seed_event(session_factory, software_id=deleted, occurred_at=today)
    await _seed_event(session_factory, software_id=other, occurred_at=today)

    owner_response = await client.get(
        "/api/v1/analytics?days=7", headers=_auth(token_a)
    )
    assert owner_response.status_code == 200
    owner_body = owner_response.json()
    assert owner_body["range_days"] == 7
    assert owner_body["totals"] == {
        "downloads": 3,
        "all_time_downloads": 14,
        "active_software": 1,
        "catalogue_size": 2,
    }
    assert sum(point["downloads"] for point in owner_body["series"]) == 3
    assert owner_body["top_software"] == [
        {"software_id": active, "name": "Active Public", "downloads": 2},
        {"software_id": private, "name": "Private", "downloads": 1},
    ]

    admin_id, admin_token = await _seed_user(session_factory, role=RoleEnum.ADMIN)
    assert admin_id != owner_a
    admin_response = await client.get(
        "/api/v1/analytics?days=7", headers=_auth(admin_token)
    )
    assert admin_response.status_code == 200
    admin_body = admin_response.json()
    assert admin_body["totals"]["downloads"] == 4
    assert admin_body["totals"]["all_time_downloads"] == 21
    assert admin_body["totals"]["active_software"] == 2
    assert admin_body["totals"]["catalogue_size"] == 3
    assert sum(point["downloads"] for point in admin_body["series"]) == 4
    assert {item["name"] for item in admin_body["top_software"]} == {
        "Active Public",
        "Private",
        "Other",
    }


@pytest.mark.asyncio
@pytest.mark.parametrize("days", [7, 30, 90])
async def test_analytics_ranges_are_zero_filled_and_bounded(
    client, session_factory, days: int
) -> None:
    owner_id, token = await _seed_user(session_factory)
    software_id = await _seed_software(
        session_factory, owner_id=owner_id, name="Range Package", download_count=4
    )
    today = datetime(2027, 1, 2, 9, 0, tzinfo=UTC)
    for age in (0, 5, 20, 60, 100):
        await _seed_event(
            session_factory,
            software_id=software_id,
            occurred_at=today - timedelta(days=age),
        )

    response = await client.get(
        f"/api/v1/analytics?days={days}", headers=_auth(token)
    )

    assert response.status_code == 200
    body = response.json()
    assert body["range_days"] == days
    assert len(body["series"]) == days
    expected_start = date(2027, 1, 2) - timedelta(days=days - 1)
    assert [point["date"] for point in body["series"]] == [
        (expected_start + timedelta(days=offset)).isoformat()
        for offset in range(days)
    ]
    expected_downloads = sum(1 for age in (0, 5, 20, 60, 100) if age < days)
    assert body["totals"]["downloads"] == expected_downloads
    assert sum(point["downloads"] for point in body["series"]) == expected_downloads
    assert body["totals"]["all_time_downloads"] == 4
    assert body["totals"]["catalogue_size"] == 1
    assert body["generated_at"].startswith("2027-01-02T12:00:00")


@pytest.mark.asyncio
async def test_analytics_defaults_to_thirty_days(client, session_factory) -> None:
    owner_id, token = await _seed_user(session_factory)
    await _seed_software(session_factory, owner_id=owner_id, name="Default Range")

    response = await client.get("/api/v1/analytics", headers=_auth(token))

    assert response.status_code == 200
    body = response.json()
    assert body["range_days"] == 30
    assert len(body["series"]) == 30


@pytest.mark.asyncio
@pytest.mark.parametrize("days", ["1", "12", "14", "365", "abc", ""])
async def test_analytics_rejects_unsupported_ranges(client, session_factory, days) -> None:
    owner_id, token = await _seed_user(session_factory)
    await _seed_software(session_factory, owner_id=owner_id, name="Validation")

    response = await client.get(
        f"/api/v1/analytics?days={days}", headers=_auth(token)
    )

    assert response.status_code == 422


@pytest.mark.asyncio
async def test_analytics_empty_scope_returns_zeroed_window(
    client, session_factory
) -> None:
    _, token = await _seed_user(session_factory)

    response = await client.get("/api/v1/analytics?days=7", headers=_auth(token))

    assert response.status_code == 200
    body = response.json()
    assert body["totals"] == {
        "downloads": 0,
        "all_time_downloads": 0,
        "active_software": 0,
        "catalogue_size": 0,
    }
    assert len(body["series"]) == 7
    assert all(point["downloads"] == 0 for point in body["series"])
    assert body["top_software"] == []


@pytest.mark.asyncio
async def test_analytics_uses_utc_day_boundaries(client, session_factory) -> None:
    owner_id, token = await _seed_user(session_factory)
    software_id = await _seed_software(
        session_factory, owner_id=owner_id, name="UTC Package", download_count=4
    )
    # Fixed clock: 2027-01-02T12:00Z, 7-day window is 2026-12-27..2027-01-02.
    await _seed_event(
        session_factory,
        software_id=software_id,
        occurred_at=datetime(2026, 12, 26, 23, 59, 59, tzinfo=UTC),
    )
    await _seed_event(
        session_factory,
        software_id=software_id,
        occurred_at=datetime(2026, 12, 27, 0, 0, 0, tzinfo=UTC),
    )
    await _seed_event(
        session_factory,
        software_id=software_id,
        occurred_at=datetime(2027, 1, 1, 23, 59, 59, tzinfo=UTC),
    )
    await _seed_event(
        session_factory,
        software_id=software_id,
        occurred_at=datetime(2027, 1, 2, 0, 0, 0, tzinfo=UTC),
    )
    await _seed_event(
        session_factory,
        software_id=software_id,
        occurred_at=datetime(2027, 1, 3, 0, 0, 0, tzinfo=UTC),
    )

    response = await client.get("/api/v1/analytics?days=7", headers=_auth(token))

    assert response.status_code == 200
    body = response.json()
    assert body["series"][0] == {"date": "2026-12-27", "downloads": 1}
    assert body["series"][-2] == {"date": "2027-01-01", "downloads": 1}
    assert body["series"][-1] == {"date": "2027-01-02", "downloads": 1}
    assert body["totals"]["downloads"] == 3
    assert sum(point["downloads"] for point in body["series"]) == 3
