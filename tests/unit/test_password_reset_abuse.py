"""Password-reset request and confirmation abuse protection.

The reset request endpoint used to have its abuse dependency commented out and
only one guard keyed by the raw e-mail string. That let one address spray
requests across arbitrary accounts and let casing changes bypass the per-account
limit. The confirmation endpoint injected the limiter but never invoked it.
"""

from __future__ import annotations

from types import SimpleNamespace

import pytest
from starlette.requests import Request

from app.exceptions.exceptions import TooManyRequestsError
from app.modules.authentication.api import auth_router
from app.modules.authentication.application.auth_service import AuthService
from app.modules.authentication.schemas.password_reset_request_schema import (
    PasswordResetRequestSchema,
)
from app.modules.security.abuse_protection import (
    PASSWORD_RESET_CONFIRM_POLICY,
    PASSWORD_RESET_POLICY,
    AbuseProtection,
)

GENERIC_RESPONSE = "If the e-mail is registered, you will receive a reset link."


def _request(peer: str = "198.51.100.7") -> Request:
    return Request(
        {
            "type": "http",
            "method": "POST",
            "path": "/api/v1/auth/password-reset/requests",
            "headers": [],
            "client": (peer, 51234),
            "scheme": "http",
            "server": ("testserver", 80),
            "query_string": b"",
        }
    )


class _Repo:
    def __init__(self, user=None) -> None:
        self._user = user

    async def get_user_by_email(self, email):
        return self._user


class _UoW:
    def __init__(self, user=None) -> None:
        self.user_repo = _Repo(user)

    def read_only(self):
        return self

    async def __aenter__(self):
        return self

    async def __aexit__(self, *exc):
        return False


class _Queue:
    def __init__(self) -> None:
        self.reset_emails: list[str] = []

    async def enqueue_password_reset_email(self, *, token, email, name) -> None:
        self.reset_emails.append(email)


def _service(protection: AbuseProtection, user=None) -> AuthService:
    return AuthService(
        uow=_UoW(user),
        abuse_protection=protection,
        email_queue=_Queue(),
        refresh_token_expire_days=14,
    )


@pytest.mark.asyncio
async def test_repeated_reset_requests_for_one_email_are_throttled() -> None:
    service = _service(AbuseProtection(redis_client=None))

    for _ in range(PASSWORD_RESET_POLICY.capacity):
        result = await service.request_password_reset(
            "victim@example.com", ip_address="198.51.100.7"
        )
        assert result == GENERIC_RESPONSE

    with pytest.raises(TooManyRequestsError):
        await service.request_password_reset(
            "victim@example.com", ip_address="198.51.100.7"
        )


@pytest.mark.asyncio
async def test_one_ip_cannot_spray_reset_requests_across_many_emails() -> None:
    service = _service(AbuseProtection(redis_client=None))

    for index in range(PASSWORD_RESET_POLICY.capacity):
        await service.request_password_reset(
            f"target-{index}@example.com", ip_address="198.51.100.7"
        )

    with pytest.raises(TooManyRequestsError):
        await service.request_password_reset(
            "another-target@example.com", ip_address="198.51.100.7"
        )


@pytest.mark.asyncio
async def test_one_email_cannot_be_sprayed_from_many_ips_with_case_variants() -> None:
    service = _service(AbuseProtection(redis_client=None))

    variants = [
        "Victim@Example.com",
        "victim@example.com ",
        " VICTIM@EXAMPLE.COM",
        "victim@Example.com",
        "victim@example.com",
    ]
    for index in range(PASSWORD_RESET_POLICY.capacity):
        await service.request_password_reset(
            variants[index % len(variants)], ip_address=f"203.0.113.{index}"
        )

    with pytest.raises(TooManyRequestsError):
        await service.request_password_reset(
            "victim@example.com", ip_address="203.0.113.200"
        )


@pytest.mark.asyncio
async def test_known_and_unknown_emails_receive_the_same_generic_response() -> None:
    known_user = SimpleNamespace(
        id="0f4e1b9a-6c29-4dd4-8e29-4f0b1a4f5d11",
        email="known@example.com",
        full_name="Known User",
    )
    known = _service(AbuseProtection(redis_client=None), user=known_user)
    unknown = _service(AbuseProtection(redis_client=None))

    known_response = await known.request_password_reset(
        "known@example.com", ip_address="198.51.100.7"
    )
    unknown_response = await unknown.request_password_reset(
        "missing@example.com", ip_address="198.51.100.8"
    )

    assert known_response == unknown_response == GENERIC_RESPONSE


@pytest.mark.asyncio
async def test_reset_request_route_passes_the_client_ip_to_the_service() -> None:
    class _RecordingService:
        def __init__(self) -> None:
            self.calls: list[tuple[str, str]] = []

        async def request_password_reset(self, *, email: str, ip_address: str) -> str:
            self.calls.append((email, ip_address))
            return GENERIC_RESPONSE

    service = _RecordingService()
    result = await auth_router.request_password_reset(
        request=_request(),
        email="victim@example.com",
        service=service,
        abuse=AbuseProtection(redis_client=None),
    )

    assert result == {"detail": GENERIC_RESPONSE}
    assert service.calls == [("victim@example.com", "198.51.100.7")]


@pytest.mark.asyncio
async def test_reset_confirmation_is_rate_limited_per_ip() -> None:
    protection = AbuseProtection(redis_client=None)

    for _ in range(PASSWORD_RESET_CONFIRM_POLICY.capacity):
        await protection.guard_password_reset_confirm(ip="198.51.100.7")

    with pytest.raises(TooManyRequestsError):
        await protection.guard_password_reset_confirm(ip="198.51.100.7")


@pytest.mark.asyncio
async def test_reset_confirm_route_awaits_the_confirm_guard() -> None:
    class _Abuse:
        def __init__(self) -> None:
            self.ips: list[str] = []

        def get_client_ip(self, request) -> str:
            return "198.51.100.7"

        async def guard_password_reset_confirm(self, *, ip: str) -> None:
            self.ips.append(ip)

    class _Service:
        async def reset_password(self, *, token, new_password, confirm_password):
            return object()

    abuse = _Abuse()
    payload = PasswordResetRequestSchema(
        token="token",
        new_password="NewPassword123!",
        confirm_password="NewPassword123!",
    )

    response = await auth_router.confirm_password_reset(
        request=_request(),
        payload=payload,
        service=_Service(),
        abuse=abuse,
    )

    assert response == {"detail": "Password reset successful"}
    assert abuse.ips == ["198.51.100.7"]
