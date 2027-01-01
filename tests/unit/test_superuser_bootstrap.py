"""Administrator creation is an explicit one-off command, not startup work."""

from __future__ import annotations

import io
from pathlib import Path

import pytest
from sqlalchemy import select
from sqlalchemy.ext.asyncio import async_sessionmaker, create_async_engine

from app.infrastructure.database.db_setup import Base
from app.infrastructure.database.models.user import User as UserModel
from app.infrastructure.scripts import superuser_seeder
from app.infrastructure.scripts.superuser_seeder import (
    SuperuserBootstrapError,
    bootstrap_superuser,
    main,
)
from app.modules.security.password_manager import verify_password
from app.modules.shared.enums import RoleEnum, UserStatus
from app.modules.user.application.services.user_service import (
    SuperuserOutcome,
    SuperuserResult,
)

import app.infrastructure.database.models  # noqa: F401


@pytest.fixture
async def session_maker():
    engine = create_async_engine("sqlite+aiosqlite:///:memory:")
    async with engine.begin() as conn:
        await conn.run_sync(Base.metadata.create_all)
    maker = async_sessionmaker(engine, expire_on_commit=False)
    yield maker
    await engine.dispose()


@pytest.mark.asyncio
async def test_bootstrap_creates_a_verified_admin(session_maker) -> None:
    async with session_maker() as session:
        result = await bootstrap_superuser(
            session,
            username="admin",
            email="Admin@Example.test",
            full_name="Admin User",
            password="Sup3rSecret!x",
        )

    assert result.outcome is SuperuserResult.CREATED
    async with session_maker() as session:
        user = (
            await session.execute(
                select(UserModel).where(UserModel.username == "admin")
            )
        ).scalar_one()
    assert user.email == "admin@example.test"
    assert user.role == RoleEnum.ADMIN
    assert user.status == UserStatus.VERIFIED
    assert verify_password(user.password_hash, "Sup3rSecret!x")


@pytest.mark.asyncio
async def test_bootstrap_reports_conflicting_identifiers_without_writing(
    session_maker,
) -> None:
    async with session_maker() as session:
        await bootstrap_superuser(
            session,
            username="admin",
            email="admin@example.test",
            full_name="Admin",
            password="Sup3rSecret!x",
        )
        await bootstrap_superuser(
            session,
            username="someone",
            email="someone@example.test",
            full_name="Someone",
            password="Sup3rSecret!x",
        )
        with pytest.raises(SuperuserBootstrapError, match="different users"):
            await bootstrap_superuser(
                session,
                username="admin",
                email="someone@example.test",
                full_name="Other",
                password="Sup3rSecret!x",
            )


def test_lifespan_no_longer_seeds_administrators() -> None:
    source = (
        Path(__file__).resolve().parents[2] / "app" / "core" / "lifespan.py"
    ).read_text(encoding="utf-8")
    assert "seed_superuser" not in source
    assert "Seeding superuser" not in source


def test_cli_reads_password_from_stdin_and_creates_admin(monkeypatch) -> None:
    captured = {}

    async def fake_bootstrap(**kwargs):
        captured.update(kwargs)
        return SuperuserOutcome(
            outcome=SuperuserResult.CREATED,
            username=kwargs["username"],
            email=kwargs["email"],
        )

    monkeypatch.setattr(superuser_seeder, "_bootstrap_from_cli", fake_bootstrap)
    out = io.StringIO()
    err = io.StringIO()
    code = main(
        [
            "--username",
            "admin",
            "--email",
            "admin@example.test",
            "--full-name",
            "Admin",
            "--password-stdin",
        ],
        stdin=io.StringIO("Sup3rSecret!x\n"),
        stdout=out,
        stderr=err,
    )

    assert code == 0
    assert "Created administrator account: admin" in out.getvalue()
    assert err.getvalue() == ""
    assert captured["password"] == "Sup3rSecret!x"
    assert captured["update_password"] is False


def test_cli_rejects_placeholder_password_before_opening_a_session(
    monkeypatch, capsys
) -> None:
    async def fake_bootstrap(**kwargs):  # pragma: no cover - must not run
        raise AssertionError("bootstrap must not run with a weak password")

    monkeypatch.setattr(superuser_seeder, "_bootstrap_from_cli", fake_bootstrap)
    code = main(
        [
            "--username",
            "admin",
            "--email",
            "admin@example.test",
            "--password-stdin",
        ],
        stdin=io.StringIO("change_me\n"),
    )

    assert code == 2
    assert "placeholder" in capsys.readouterr().err


def test_cli_returns_non_zero_on_conflict(monkeypatch, capsys) -> None:
    async def fake_bootstrap(**kwargs):
        raise SuperuserBootstrapError("conflict")

    monkeypatch.setattr(superuser_seeder, "_bootstrap_from_cli", fake_bootstrap)
    code = main(
        [
            "--username",
            "admin",
            "--email",
            "admin@example.test",
            "--password-stdin",
        ],
        stdin=io.StringIO("Sup3rSecret!x\n"),
    )

    assert code == 1
    assert "conflict" in capsys.readouterr().err
