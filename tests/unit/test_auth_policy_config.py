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
    with pytest.raises(RuntimeError, match="scanner transport is configured"):
        AppSettings(
            ENVIRONMENT="staging",
            SCANNER_INTEGRATION_MODE="enforce",
        )


def test_dev_environment_alias_is_allowed_for_scanner_rollout() -> None:
    with pytest.raises(RuntimeError, match="scanner transport is configured"):
        AppSettings(
            ENVIRONMENT="dev",
            SCANNER_INTEGRATION_MODE="shadow",
        )


def test_an_active_relay_requires_a_report_verification_key() -> None:
    """A report that cannot be verified is not a verdict.

    The relay verifies every scanner report against SCANNER_REPORT_PUBLIC_KEY;
    an active mode without the key would fetch reports it cannot trust, so the
    settings refuse to start. The fake-scanner opt-in is the only exemption,
    and the fake never reaches a real environment.
    """
    with pytest.raises(RuntimeError, match="SCANNER_REPORT_PUBLIC_KEY"):
        AppSettings(
            ENVIRONMENT="development",
            SCANNER_INTEGRATION_MODE="shadow",
            SCANNER_ENDPOINT_URL="https://scanner.example.test",
        )


def test_the_fake_scanner_needs_no_verification_key() -> None:
    config = AppSettings(
        ENVIRONMENT="development",
        SCANNER_INTEGRATION_MODE="shadow",
        SCANNER_ALLOW_FAKE=True,
    )
    assert config.SCANNER_ALLOW_FAKE is True


def test_bucket_names_must_be_distinct() -> None:
    """Quarantine, published, and reports are three buckets with three jobs.

    A collision would put scanner reports in the artifact lifecycle's path —
    the reports bucket belongs to the scanner environment and the marketplace
    only ever reads it.
    """
    with pytest.raises(RuntimeError, match="distinct"):
        AppSettings(S3_BUCKET_PUBLISHED="techpulse-quarantine")
    with pytest.raises(RuntimeError, match="distinct"):
        AppSettings(S3_BUCKET_REPORTS="techpulse-published")


def test_fake_scanner_is_an_explicit_dev_opt_in_instead_of_an_endpoint() -> None:
    """SCANNER_ALLOW_FAKE stands in for the endpoint in development only.

    The relay can run end-to-end against the deterministic fake scanner
    without a real scanner deployment; production rejects the flag outright
    (see the production validator), so this opt-in can never carry a verdict.
    """
    config = AppSettings(
        ENVIRONMENT="dev",
        SCANNER_INTEGRATION_MODE="shadow",
        SCANNER_ALLOW_FAKE=True,
    )
    assert config.SCANNER_ALLOW_FAKE is True


def test_production_rejects_the_fake_scanner_even_with_a_real_endpoint() -> None:
    with pytest.raises(RuntimeError, match="Fake/local scanners are forbidden"):
        AppSettings(
            ENVIRONMENT="production",
            # production rejects the default "all" pool before it reaches the
            # scanner checks; the point of this test is the scanner branch.
            WORKER_POOL="transfer",
            SCANNER_INTEGRATION_MODE="enforce",
            SCANNER_ENDPOINT_URL="https://scanner.example.test",
            SCANNER_MTLS_CERT_FILE="/etc/cert.pem",
            SCANNER_MTLS_KEY_FILE="/etc/key.pem",
            SCANNER_MTLS_CA_FILE="/etc/ca.pem",
            SCANNER_ALLOW_FAKE=True,
        )
