"""Production-safe defaults and template alignment.

A deployment must not have to remember to turn off docs, disable the seeded
admin, verify SMTP certificates, or mark cookies Secure; the defaults and the
production normalisation enforce them.
"""

from __future__ import annotations

from pathlib import Path

from app.core.config import AppSettings

ENV_EXAMPLE = Path(__file__).resolve().parents[2] / ".env.example"


def _production_settings(**overrides):
    values = dict(
        _env_file=None,
        ENVIRONMENT="production",
        WORKER_POOL="transfer",
        FRONTEND_URL="https://techpulse.example",
        BACKEND_URL="https://api.techpulse.example",
        BASE_URL="https://api.techpulse.example",
        SUPERUSER_SEED_ENABLED=False,
        SECRET_KEY="production-secret-key-a-0123456789abcdef",
        EMAIL_VERIFY_SECRET="production-secret-key-b-0123456789abcdef",
        PASSWORD_RESET_SECRET="production-secret-key-c-0123456789abcdef",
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


def test_secure_field_defaults() -> None:
    fields = AppSettings.model_fields
    assert fields["SUPERUSER_SEED_ENABLED"].default is False
    assert fields["SMTP_VALIDATE_CERTS"].default is True
    assert fields["COOKIE_SECURE"].default is True
    assert fields["SERVE_API_DOCS"].default is None


def test_production_disables_api_docs_even_when_requested() -> None:
    config = _production_settings(SERVE_API_DOCS=True)

    assert config.api_docs_enabled is False


def test_production_validates_smtp_certificates() -> None:
    config = _production_settings(SMTP_VALIDATE_CERTS=False)

    assert config.SMTP_VALIDATE_CERTS is True


def test_production_always_marks_session_cookies_secure() -> None:
    config = _production_settings(
        COOKIE_SECURE=False,
        BACKEND_URL="http://api.internal:8000",
        BASE_URL="http://api.internal:8000",
    )

    assert config.COOKIE_SECURE is True


def test_local_http_still_allows_non_secure_cookies_in_development() -> None:
    config = AppSettings(
        _env_file=None,
        ENVIRONMENT="development",
        FRONTEND_URL="http://localhost:5173",
        BACKEND_URL="http://127.0.0.1:8000",
        BASE_URL="http://127.0.0.1:8000",
        COOKIE_SECURE=True,
    )

    assert config.COOKIE_SECURE is False
    assert config.api_docs_enabled is True


def test_env_example_ships_safe_values() -> None:
    declared = {}
    for line in ENV_EXAMPLE.read_text(encoding="utf-8").splitlines():
        stripped = line.strip()
        if stripped and not stripped.startswith("#") and "=" in stripped:
            key, _, value = stripped.partition("=")
            declared[key.strip()] = value.strip()

    assert declared["SERVE_API_DOCS"] == "false"
    assert declared["SUPERUSER_SEED_ENABLED"] == "false"
    assert declared["SMTP_VALIDATE_CERTS"] == "true"
    assert declared["COOKIE_SECURE"] == "true"
    assert declared["TRUST_PROXY_HEADERS"] == "false"
