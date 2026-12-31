"""Credential redaction for logs written by the application and access logger.

Query strings are the main leak path: the signed-download token and the
email-verification / password-reset tokens travel in ``?token=...``. Uvicorn's
default access logger writes the full request target, and application debug
logs may include the path with its query.
"""

from __future__ import annotations

import logging

from app.core.config import settings
from app.core.logging_setup import configure_logging
from app.modules.security.infrastructure.logs.file_log_tail import sanitize

DOWNLOAD_TOKEN = "signed-download-token-7f3c2b1a"
SIGNATURE = "X-Amz-Signature-deadbeef1234"
RESET_TOKEN = "password-reset-jwt-9e8d7c6b"
VERIFY_TOKEN = "email-verify-jwt-1a2b3c4d"


def test_signed_url_query_parameters_are_removed_by_the_log_sanitizer() -> None:
    line = (
        "GET /api/v1/software-management/storage/download/software/a/app.bin"
        f"?expires=1893456000&token={DOWNLOAD_TOKEN}&X-Amz-Signature={SIGNATURE}"
        " HTTP/1.1"
    )

    sanitized = sanitize(line)

    assert DOWNLOAD_TOKEN not in sanitized
    assert SIGNATURE not in sanitized
    assert "expires=1893456000" not in sanitized
    assert "/api/v1/software-management/storage/download/software/a/app.bin" in sanitized
    assert sanitized.count("[REDACTED]") == 3


def test_configured_handlers_never_write_reset_or_download_tokens(tmp_path) -> None:
    original_log_path = settings.LOG_FILE_PATH
    original_log_level = settings.LOG_LEVEL
    settings.LOG_FILE_PATH = str(tmp_path / "app.log")
    settings.LOG_LEVEL = "DEBUG"

    try:
        configure_logging()

        access_logger = logging.getLogger("uvicorn.access")
        access_logger.info(
            '%s - "%s %s HTTP/%s" %d',
            "203.0.113.9",
            "GET",
            (
                "/api/v1/software-management/storage/download/software/a/app.bin"
                f"?expires=1893456000&token={DOWNLOAD_TOKEN}"
            ),
            "1.1",
            200,
        )

        app_logger = logging.getLogger("app.test")
        app_logger.info(
            "verification request path=%s",
            f"/api/v1/auth/verify?token={VERIFY_TOKEN}",
        )

        audit_logger = logging.getLogger("app.modules.security.audit_middleware")
        audit_logger.debug(
            "http_request method=%s path=%s status=%s",
            "POST",
            f"/api/v1/auth/password-reset/confirm?token={RESET_TOKEN}",
            200,
        )

        for name in ("", "app", "app.test", "uvicorn.access"):
            for handler in logging.getLogger(name).handlers:
                handler.flush()

        app_log = (tmp_path / "app.app.log").read_text(encoding="utf-8")
        access_log = (tmp_path / "app.access.log").read_text(encoding="utf-8")
    finally:
        settings.LOG_FILE_PATH = original_log_path
        settings.LOG_LEVEL = original_log_level
        configure_logging()

    combined = f"{app_log}\n{access_log}"
    for token in (DOWNLOAD_TOKEN, RESET_TOKEN, VERIFY_TOKEN):
        assert token not in combined, f"{token} was written to a log file"
    assert "[REDACTED]" in app_log
    assert "[REDACTED]" in access_log
    assert "/api/v1/software-management/storage/download/software/a/app.bin" in access_log
