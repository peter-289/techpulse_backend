"""Atomic Redis rate limiting and production fail-closed behavior.

The old Redis limiter read the bucket with HGETALL, computed the new token
count locally with ``time.monotonic()``, and wrote it back with HSET. Two
concurrent requests could both read the same pre-decrement state and both be
allowed, and replicas disagreed about the meaning of ``last_refill``. The
limiter now runs the whole check-and-decrement as one Lua script using Redis's
own TIME.
"""

from __future__ import annotations

import pytest

from app.core.config import settings
from app.exceptions.exceptions import TooManyRequestsError
from app.modules.security.abuse_protection import LOGIN_POLICY, AbuseProtection


class _ExplodingEvalRedis:
    async def eval(self, *args, **kwargs):
        raise ConnectionError("redis is down")


class _RecordingEvalRedis:
    def __init__(self, result: int = 1) -> None:
        self.result = result
        self.calls: list[tuple] = []

    async def eval(self, *args, **kwargs):
        self.calls.append(args)
        return self.result


@pytest.mark.asyncio
async def test_redis_limiter_uses_one_atomic_server_timed_script() -> None:
    redis = _RecordingEvalRedis(result=1)
    protection = AbuseProtection(redis_client=redis)

    allowed = await protection._allow("abuse:test:key", LOGIN_POLICY)

    assert allowed is True
    assert len(redis.calls) == 1
    script, numkeys, key, capacity, refill_rate, ttl = redis.calls[0]
    assert "TIME" in script
    assert numkeys == 1
    assert key == "abuse:test:key"
    assert float(capacity) == float(LOGIN_POLICY.capacity)
    assert float(refill_rate) == pytest.approx(LOGIN_POLICY.refill_rate)
    assert int(ttl) >= 1


@pytest.mark.asyncio
async def test_redis_limiter_honours_the_script_denial() -> None:
    redis = _RecordingEvalRedis(result=0)
    protection = AbuseProtection(redis_client=redis)

    assert await protection._allow("abuse:test:key", LOGIN_POLICY) is False


@pytest.mark.asyncio
async def test_production_login_guard_fails_closed_when_redis_errors(monkeypatch) -> None:
    monkeypatch.setattr(settings, "ENVIRONMENT", "production")
    protection = AbuseProtection(redis_client=_ExplodingEvalRedis())

    with pytest.raises(TooManyRequestsError):
        await protection.guard_login("198.51.100.7", "admin")


@pytest.mark.asyncio
async def test_production_guard_fails_closed_when_redis_was_never_configured(
    monkeypatch,
) -> None:
    monkeypatch.setattr(settings, "ENVIRONMENT", "production")
    protection = AbuseProtection(redis_client=None)

    with pytest.raises(TooManyRequestsError):
        await protection.guard_login("198.51.100.7", "admin")


@pytest.mark.asyncio
async def test_development_guard_keeps_the_memory_fallback(monkeypatch) -> None:
    monkeypatch.setattr(settings, "ENVIRONMENT", "development")
    protection = AbuseProtection(redis_client=_ExplodingEvalRedis())

    await protection.guard_login("198.51.100.7", "admin")
