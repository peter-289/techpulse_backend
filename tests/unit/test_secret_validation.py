"""Production secret validation.

The template's placeholders are long enough to satisfy the old length-only
check, so a production deployment copied from ``.env.example`` started with
three published signing keys (and often the same key for all three purposes).
"""

from __future__ import annotations

import pytest

from app.core.config import AppSettings

EXAMPLE_PLACEHOLDER = "replace_with_at_least_32_random_characters"
SECRET_A = "production-secret-key-a-0123456789abcdef"
SECRET_B = "production-secret-key-b-0123456789abcdef"
SECRET_C = "production-secret-key-c-0123456789abcdef"


def _production_settings(**overrides):
    values = dict(
        ENVIRONMENT="production",
        WORKER_POOL="transfer",
        FRONTEND_URL="https://techpulse.example",
        BACKEND_URL="https://api.techpulse.example",
        BASE_URL="https://api.techpulse.example",
        SUPERUSER_SEED_ENABLED=False,
        SECRET_KEY=SECRET_A,
        EMAIL_VERIFY_SECRET=SECRET_B,
        PASSWORD_RESET_SECRET=SECRET_C,
        DATABASE_URL_ASYNC="postgresql+asyncpg://user:prod-db-password@db:5432/techpulse",
        DATABASE_URL_SYNC="postgresql+psycopg2://user:prod-db-password@db:5432/techpulse",
        REDIS_PASSWORD="prod-redis-password",
        S3_ACCESS_KEY_ID="prod-s3-access-key",
        S3_SECRET_ACCESS_KEY="prod-s3-secret-key",
        S3_WORKER_ACCESS_KEY_ID="prod-worker-access-key",
        S3_WORKER_SECRET_ACCESS_KEY="prod-worker-secret-key",
    )
    values.update(overrides)
    return AppSettings(**values)


def test_production_rejects_example_placeholder_secrets() -> None:
    config = _production_settings(
        SECRET_KEY=EXAMPLE_PLACEHOLDER,
        EMAIL_VERIFY_SECRET=EXAMPLE_PLACEHOLDER,
        PASSWORD_RESET_SECRET=EXAMPLE_PLACEHOLDER,
    )

    with pytest.raises(RuntimeError, match="placeholder"):
        config.validate_security()


def test_production_requires_an_explicit_password_reset_secret() -> None:
    config = _production_settings(PASSWORD_RESET_SECRET="")

    # Production must not collapse the reset key onto the verification key.
    assert config.PASSWORD_RESET_SECRET == ""
    with pytest.raises(RuntimeError, match="PASSWORD_RESET_SECRET"):
        config.validate_security()


def test_production_rejects_reused_signing_secrets() -> None:
    config = _production_settings(
        SECRET_KEY=SECRET_A,
        EMAIL_VERIFY_SECRET=SECRET_A,
        PASSWORD_RESET_SECRET=SECRET_A,
    )

    with pytest.raises(RuntimeError, match="distinct"):
        config.validate_security()


def test_production_starts_with_valid_distinct_secrets() -> None:
    config = _production_settings()

    config.validate_security()
    assert config.PASSWORD_RESET_SECRET == SECRET_C


def test_development_keeps_the_fallback_for_local_convenience() -> None:
    config = AppSettings(
        ENVIRONMENT="development",
        FRONTEND_URL="http://localhost:5173",
        BACKEND_URL="http://127.0.0.1:8000",
        BASE_URL="http://127.0.0.1:8000",
        SUPERUSER_SEED_ENABLED=False,
        SECRET_KEY=SECRET_A,
        EMAIL_VERIFY_SECRET=SECRET_B,
        PASSWORD_RESET_SECRET="",
    )

    assert config.PASSWORD_RESET_SECRET == SECRET_B
    config.validate_security()
