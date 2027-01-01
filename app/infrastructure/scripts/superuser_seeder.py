"""One-off command that creates or promotes an administrator account.

This used to run automatically in the application lifespan on every process
start, which made it a per-replica start-up mutation and let a stale
``SUPERUSER_UPDATE_PASSWORD_ON_STARTUP=true`` rewrite the admin password
mid-flight. It is now an explicit, documented operator command:

    python -m app.infrastructure.scripts.superuser_seeder --password-stdin

Values default to the ``SUPERUSER_*`` settings and can be overridden with
flags. The password is only accepted from the environment or stdin, never from
a command-line flag, so it does not appear in process listings or shell
history. The decision logic lives in ``UserService.ensure_superuser``; this
module only reads configuration, opens the session and reports the outcome.
"""

from __future__ import annotations

import argparse
import asyncio
import logging
import sys
from collections.abc import Sequence
from typing import TextIO

from sqlalchemy.exc import SQLAlchemyError
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.config import settings, validate_superuser_password
from app.infrastructure.database.db_setup import SessionLocal
from app.infrastructure.database.unit_of_work import UnitOfWork
from app.modules.user.application.services.user_service import (
    SuperuserOutcome,
    SuperuserResult,
    UserService,
)

logger = logging.getLogger(__name__)


class SuperuserBootstrapError(RuntimeError):
    """The command could not produce the requested administrator account."""


async def bootstrap_superuser(
    session: AsyncSession,
    *,
    username: str,
    email: str,
    full_name: str,
    password: str,
    update_password: bool = False,
) -> SuperuserOutcome:
    """Create or promote one administrator using an explicit transaction."""
    username = (username or "").strip()
    email = (email or "").strip().lower()
    full_name = (full_name or "").strip() or username
    if not username or not email:
        raise SuperuserBootstrapError("Username and email are required.")
    validate_superuser_password(password)

    service = UserService(uow=UnitOfWork(session=session), abuse_protection=None)
    try:
        result = await service.ensure_superuser(
            username=username,
            email=email,
            full_name=full_name,
            password=password,
            update_password=update_password,
        )
    except SQLAlchemyError as exc:
        await session.rollback()
        raise SuperuserBootstrapError("Database error while bootstrapping superuser.") from exc

    if result.outcome is SuperuserResult.CONFLICT:
        raise SuperuserBootstrapError(
            f"Username {result.username!r} and email {result.email!r} belong "
            "to different users; nothing was changed."
        )
    return result


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="python -m app.infrastructure.scripts.superuser_seeder",
        description="Create or promote a TechPulse administrator account.",
    )
    parser.add_argument("--username", default=settings.SUPERUSER_USERNAME)
    parser.add_argument("--email", default=settings.SUPERUSER_EMAIL)
    parser.add_argument("--full-name", default=settings.SUPERUSER_FULL_NAME)
    parser.add_argument(
        "--password-stdin",
        action="store_true",
        help="read the password from the first line of stdin instead of SUPERUSER_PASSWORD",
    )
    parser.add_argument(
        "--update-password",
        action="store_true",
        default=settings.SUPERUSER_UPDATE_PASSWORD_ON_STARTUP,
        help="replace the password of an existing administrator",
    )
    return parser


async def _bootstrap_from_cli(
    *,
    username: str,
    email: str,
    full_name: str,
    password: str,
    update_password: bool,
) -> SuperuserOutcome:
    async with SessionLocal() as session:
        return await bootstrap_superuser(
            session,
            username=username,
            email=email,
            full_name=full_name,
            password=password,
            update_password=update_password,
        )


def main(
    argv: Sequence[str] | None = None,
    *,
    stdin: TextIO | None = None,
    stdout: TextIO | None = None,
    stderr: TextIO | None = None,
) -> int:
    args = _build_parser().parse_args(argv)
    stdin = stdin or sys.stdin
    stdout = stdout or sys.stdout
    stderr = stderr or sys.stderr

    username = (args.username or "").strip()
    email = (args.email or "").strip().lower()
    full_name = (args.full_name or "").strip() or username
    if not username or not email:
        print(
            "Username and email are required (use flags or SUPERUSER_USERNAME / "
            "SUPERUSER_EMAIL).",
            file=stderr,
        )
        return 2

    if args.password_stdin:
        password = stdin.readline().rstrip("\r\n")
    else:
        password = settings.SUPERUSER_PASSWORD
    if not password:
        print(
            "No password supplied. Set SUPERUSER_PASSWORD or use --password-stdin.",
            file=stderr,
        )
        return 2

    try:
        validate_superuser_password(password)
    except RuntimeError as exc:
        print(str(exc), file=stderr)
        return 2

    try:
        result = asyncio.run(
            _bootstrap_from_cli(
                username=username,
                email=email,
                full_name=full_name,
                password=password,
                update_password=bool(args.update_password),
            )
        )
    except SuperuserBootstrapError as exc:
        print(str(exc), file=stderr)
        return 1
    except Exception as exc:  # noqa: BLE001 -- CLI boundary
        logger.exception("Superuser bootstrap failed")
        print(f"Superuser bootstrap failed: {exc}", file=stderr)
        return 1

    if result.outcome is SuperuserResult.CREATED:
        print(f"Created administrator account: {result.username}", file=stdout)
    elif result.outcome is SuperuserResult.UPDATED:
        print(f"Updated administrator account: {result.username}", file=stdout)
    else:
        print(f"Administrator account already present: {result.username}", file=stdout)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
