"""Detect drift between .env.example and code settings.

This test ensures .env.example stays in sync with AppSettings fields.
"""

from pathlib import Path

from app.core.config import AppSettings


def _declared_env_vars() -> set[str]:
    """Variable names declared in the single root .env.example."""
    env_example_path = Path(__file__).resolve().parents[2] / ".env.example"
    names = set()
    for line in env_example_path.read_text().splitlines():
        stripped = line.strip()
        if stripped and not stripped.startswith("#") and "=" in stripped:
            names.add(stripped.partition("=")[0].strip())
    return names


def test_env_example_declares_all_settings() -> None:
    """Every AppSettings field should be declared in .env.example.

    Exceptions: fields that are computed/internal and not meant to be set via env.
    """
    declared = _declared_env_vars()

    # These are internal/computed and intentionally not in .env.example
    internal_fields = {
        "COOKIE_DOMAIN",  # computed from FRONTEND_URL
        "REDIS_USERNAME",  # optional, rarely used
        "REDIS_PASSWORD",  # required but has no default
        "S3_SERVER_SIDE_ENCRYPTION",  # optional
        "SERVE_API_DOCS",  # computed from ENVIRONMENT
        "COOKIE_DOMAIN",  # computed
    }

    settings_fields = set(AppSettings.model_fields.keys())
    missing = settings_fields - declared - internal_fields

    assert not missing, (
        "Settings fields missing from .env.example: "
        + ", ".join(sorted(missing))
    )


def test_env_example_has_no_extra_vars() -> None:
    """.env.example should not declare variables not in AppSettings.

    Allows: dev-profile variables that are only used by docker-compose.yml
    """
    declared = _declared_env_vars()
    settings_fields = set(AppSettings.model_fields.keys())

    # Variables only used by docker-compose (not AppSettings)
    compose_only = {
        "POSTGRES_HOST_PORT",
        "POSTGRES_USER",
        "POSTGRES_PASSWORD",
        "POSTGRES_DB",
        "REDIS_HOST_PORT",
        "S3_HOST_PORT",
        "S3_CONSOLE_HOST_PORT",
        "BACKEND_HOST_PORT",
        "FRONTEND_HOST_PORT",
        "MAILHOG_SMTP_HOST_PORT",
        "MAILHOG_UI_HOST_PORT",
        "PGADMIN_EMAIL",
        "PGADMIN_PASSWORD",
        "PGADMIN_HOST_PORT",
        "TECHPULSE_ALLOW_DESTRUCTIVE_MIGRATIONS",
    }

    extra = declared - set(AppSettings.model_fields.keys()) - compose_only
    assert not extra, (
        ".env.example declares variables not in AppSettings or docker-compose: "
        + ", ".join(sorted(extra))
    )


def test_no_duplicate_env_vars() -> None:
    """No duplicate variable names in .env.example."""
    env_example_path = Path(__file__).resolve().parents[2] / ".env.example"
    seen = set()
    duplicates = set()
    for line in env_example_path.read_text().splitlines():
        stripped = line.strip()
        if stripped and not stripped.startswith("#") and "=" in stripped:
            name = stripped.partition("=")[0].strip()
            if name in seen:
                duplicates.add(name)
            seen.add(name)
    assert not duplicates, f"Duplicate variables in .env.example: {duplicates}"