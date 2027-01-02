"""Download events are recorded with the counters, once per successful download."""

from __future__ import annotations

from datetime import UTC, datetime
from types import SimpleNamespace
from uuid import UUID, uuid4

import app.infrastructure.database.models  # noqa: F401  (registers all tables)
import pytest
import pytest_asyncio
from sqlalchemy import select
from sqlalchemy.ext.asyncio import async_sessionmaker, create_async_engine
from sqlalchemy.pool import StaticPool

from app.infrastructure.database.db_setup import Base
from app.infrastructure.database.models.download_event import DownloadEventModel
from app.infrastructure.database.models.software import (
    SoftwareArtifactModel,
    SoftwareModel,
    SoftwareVersionModel,
)
from app.infrastructure.database.unit_of_work import UnitOfWork
from app.modules.shared.enums import (
    SoftwareStatus,
    SoftwareVisibility,
    VersionStatus,
)
from app.modules.software_management.application.services.download_service import (
    DownloadService,
)
from app.modules.software_management.domain.exceptions import (
    ArtifactNotFoundError,
    RepositoryUnavailableError,
    SoftwareAccessDeniedError,
)


class _Signer:
    def create_url(self, *, storage_key: str, method: str):
        return SimpleNamespace(
            token="signed-token",
            url=f"https://files.example/{storage_key}?method={method}",
            expires_at=0,
        )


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


async def _seed_package(
    session_factory,
    *,
    visibility: SoftwareVisibility = SoftwareVisibility.PUBLIC,
) -> tuple[str, str, str, str]:
    now = datetime.now(UTC)
    owner_id = str(uuid4())
    software_id = str(uuid4())
    version_id = str(uuid4())
    artifact_id = str(uuid4())
    async with session_factory() as db:
        db.add(
            SoftwareModel(
                id=software_id,
                owner_id=owner_id,
                name="Downloadable",
                description="desc",
                status=SoftwareStatus.ACTIVE,
                visibility=visibility,
                price_cents=0,
                currency="USD",
                access_policy="FREE",
                row_version=1,
                created_at=now,
                updated_at=now,
                download_count=0,
            )
        )
        db.add(
            SoftwareVersionModel(
                id=version_id,
                software_id=software_id,
                version="1.0.0",
                release_notes="",
                visibility=visibility,
                download_count=0,
                status=VersionStatus.PUBLISHED,
                lock_version=0,
                created_at=now,
                updated_at=now,
                published_at=now,
            )
        )
        db.add(
            SoftwareArtifactModel(
                id=artifact_id,
                version_id=version_id,
                storage_key=f"software/{software_id}/versions/{version_id}/{artifact_id}/pkg.zip",
                file_name="pkg.zip",
                content_type="application/zip",
                file_hash="a" * 64,
                size_bytes=10,
                status="ACTIVE",
                promoted_at=now,
                created_at=now,
                updated_at=now,
            )
        )
        await db.commit()
    return owner_id, software_id, version_id, artifact_id


async def _counts(session_factory, software_id: str, version_id: str):
    async with session_factory() as db:
        software_count = await db.scalar(
            select(SoftwareModel.download_count).where(SoftwareModel.id == software_id)
        )
        version_count = await db.scalar(
            select(SoftwareVersionModel.download_count).where(
                SoftwareVersionModel.id == version_id
            )
        )
        events = (
            await db.execute(
                select(DownloadEventModel).where(
                    DownloadEventModel.software_id == software_id
                )
            )
        ).scalars().all()
        return int(software_count or 0), int(version_count or 0), events


@pytest.mark.asyncio
async def test_version_and_artifact_downloads_each_record_one_event(
    session_factory,
) -> None:
    owner_id, software_id, version_id, artifact_id = await _seed_package(session_factory)

    async with session_factory() as session:
        service = DownloadService(
            uow=UnitOfWork(session),
            url_signer=_Signer(),
            published_store=object(),
        )
        await service.create_download_url(
            software_id=UUID(software_id),
            version_number="1.0.0",
            user_id=UUID(owner_id),
        )
        await service.create_artifact_download_url(
            software_id=UUID(software_id),
            version_number="1.0.0",
            artifact_id=UUID(artifact_id),
            user_id=UUID(owner_id),
        )

    software_count, version_count, events = await _counts(
        session_factory, software_id, version_id
    )
    assert software_count == 2
    assert version_count == 2
    assert len(events) == 2
    assert all(event.software_id == software_id for event in events)
    assert all(event.version_id == version_id for event in events)
    assert all(event.occurred_at is not None for event in events)


@pytest.mark.asyncio
async def test_denied_download_records_no_event_or_counter_change(
    session_factory,
) -> None:
    _, software_id, version_id, _ = await _seed_package(
        session_factory, visibility=SoftwareVisibility.PRIVATE
    )

    async with session_factory() as session:
        service = DownloadService(
            uow=UnitOfWork(session),
            url_signer=_Signer(),
            published_store=object(),
        )
        with pytest.raises(SoftwareAccessDeniedError):
            await service.create_download_url(
                software_id=UUID(software_id),
                version_number="1.0.0",
                user_id=uuid4(),
            )

    software_count, version_count, events = await _counts(
        session_factory, software_id, version_id
    )
    assert software_count == 0
    assert version_count == 0
    assert events == []


@pytest.mark.asyncio
async def test_failed_artifact_lookup_records_no_event(session_factory) -> None:
    owner_id, software_id, version_id, _ = await _seed_package(session_factory)

    async with session_factory() as session:
        service = DownloadService(
            uow=UnitOfWork(session),
            url_signer=_Signer(),
            published_store=object(),
        )
        with pytest.raises(ArtifactNotFoundError):
            await service.create_artifact_download_url(
                software_id=UUID(software_id),
                version_number="1.0.0",
                artifact_id=uuid4(),
                user_id=UUID(owner_id),
            )

    software_count, version_count, events = await _counts(
        session_factory, software_id, version_id
    )
    assert software_count == 0
    assert version_count == 0
    assert events == []


@pytest.mark.asyncio
async def test_counters_and_event_roll_back_together_on_write_failure(
    session_factory,
) -> None:
    owner_id, software_id, version_id, _ = await _seed_package(session_factory)

    async with session_factory() as session:
        uow = UnitOfWork(session)
        repo = uow.software_repo
        stage_event = repo.record_download_event

        async def _boom(**kwargs) -> None:
            # The event is already staged and flushed; raising afterwards makes
            # the surrounding transaction roll both counters and event back.
            await stage_event(**kwargs)
            raise RepositoryUnavailableError("event write failed")

        repo.record_download_event = _boom  # type: ignore[method-assign]
        service = DownloadService(
            uow=uow,
            url_signer=_Signer(),
            published_store=object(),
        )
        with pytest.raises(RepositoryUnavailableError):
            await service.record_download(
                software_id=UUID(software_id),
                version_id=UUID(version_id),
            )

    software_count, version_count, events = await _counts(
        session_factory, software_id, version_id
    )
    assert software_count == 0
    assert version_count == 0
    assert events == []
