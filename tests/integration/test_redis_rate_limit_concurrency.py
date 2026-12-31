"""Concurrency check for the Redis-backed token bucket.

Run against a throwaway Redis, never a shared one::

    TECHPULSE_TEST_REDIS_URL=redis://127.0.0.1:6399/15 \
        pytest tests/integration/test_redis_rate_limit_concurrency.py

The test only reads and deletes the unique key it creates.
"""

from __future__ import annotations

import asyncio
import os
from uuid import uuid4

import pytest
from redis.asyncio import Redis

from app.modules.security.abuse_protection import AbuseProtection, RateLimitPolicy

REDIS_URL = os.getenv("TECHPULSE_TEST_REDIS_URL")


@pytest.mark.asyncio
async def test_concurrent_requests_cannot_exceed_the_redis_limit() -> None:
    if not REDIS_URL:
        pytest.skip("set TECHPULSE_TEST_REDIS_URL to a throwaway Redis to run")

    policy = RateLimitPolicy(capacity=5, refill_rate=1e-6)
    key = f"abuse:test:concurrency:{uuid4()}"
    client = Redis.from_url(REDIS_URL, decode_responses=True)
    protection = AbuseProtection(redis_client=client)
    await client.delete(key)
    try:
        async def attempt() -> bool:
            return await protection._allow(key, policy)

        results = await asyncio.gather(*(attempt() for _ in range(50)))

        assert sum(results) == policy.capacity
        assert await client.ttl(key) > 0
    finally:
        await client.delete(key)
        await client.close()
