import pytest

from app.core.config import AppSettings, settings
from app.modules.security.abuse_protection import LOGIN_POLICY


def test_login_policy_matches_runtime_settings() -> None:
    assert LOGIN_POLICY.capacity == settings.AUTH_LOGIN_RATE_LIMIT
    assert LOGIN_POLICY.refill_rate == settings.AUTH_LOGIN_RATE_LIMIT / settings.AUTH_LOGIN_WINDOW_SECONDS


def test_local_http_cookie_settings_are_normalized() -> None:
    config = AppSettings(
        BACKEND_URL="http://localhost:8000",
        FRONTEND_URL="http://localhost:5173/",
        COOKIE_DOMAIN="COOKIE_DOMAIN",
        COOKIE_SECURE=True,
        COOKIE_SAMESITE="none",
    )

    assert config.COOKIE_DOMAIN is None
    assert config.COOKIE_SECURE is False
    assert config.COOKIE_SAMESITE == "lax"


@pytest.mark.parametrize("environment", ["production", "test"])
def test_scanner_integration_is_blocked_outside_dev_and_staging(environment: str) -> None:
    with pytest.raises(RuntimeError, match="allowed only in dev or staging"):
        AppSettings(
            ENVIRONMENT=environment,
            SCANNER_INTEGRATION_MODE="shadow",
        )


def test_scanner_integration_above_off_is_not_enabled_without_adapters() -> None:
    with pytest.raises(RuntimeError, match="transport and private object-storage adapter"):
        AppSettings(
            ENVIRONMENT="staging",
            SCANNER_INTEGRATION_MODE="enforce",
        )


def test_dev_environment_alias_is_allowed_for_scanner_rollout() -> None:
    with pytest.raises(RuntimeError, match="transport and private object-storage adapter"):
        AppSettings(
            ENVIRONMENT="dev",
            SCANNER_INTEGRATION_MODE="shadow",
        )
