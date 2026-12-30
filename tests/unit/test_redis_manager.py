"""``RedisManager``: connect, fall back, disconnect.

Redis is optional infrastructure: the application degrades to in-memory
protection when it is not there, so the success path is only testable where a
Redis actually runs. The suite does not require one -- the CI test job has no
Redis service -- so the success test skips when the configured endpoint does
not answer, and the fallback test points the manager at a dead port and asserts
the degradation is clean rather than crashing.
"""

import socket

import pytest

from app.core.config import settings
from app.infrastructure.redis.client import RedisManager


def _redis_reachable() -> bool:
    """Whether the configured Redis endpoint answers, without a client.

    A plain TCP probe: the manager's own connect() would swallow the very
    failure this is deciding on, and AUTH would make a partial answer look
    like success.
    """
    host = (settings.REDIS_HOST or "localhost").strip()
    if host.startswith(("redis://", "rediss://")):  # pragma: no cover - defensive
        from urllib.parse import urlparse

        parsed = urlparse(host)
        host = parsed.hostname or "localhost"
    try:
        with socket.create_connection((host, int(settings.REDIS_PORT)), timeout=1.0):
            return True
    except OSError:
        return False


@pytest.mark.skipif(
    not _redis_reachable(),
    reason="no Redis at the configured endpoint; start one to exercise the success path",
)
@pytest.mark.asyncio
async def test_redis_connection_success():
    """Test connection when Redis is running and URL is valid."""
    manager = RedisManager()

    # Connect
    await manager.connect()

    # Assertions
    assert manager.available is True
    assert manager.client is not None

    # Test a basic command (ping equivalent or simple set/get)
    pong = await manager.client.ping()
    assert pong is True or pong == "PONG"

    # Clean disconnect
    await manager.disconnect()
    assert manager.client is None


@pytest.mark.asyncio
async def test_redis_connection_fallback(monkeypatch):
    """Test fallback behavior when Redis URL is invalid / server is down.

    The monkeypatch targets the fields ``REDIS_URL`` is computed from -- it is
    a property, so patching the property itself fails with an AttributeError
    and the test would prove nothing.
    """
    manager = RedisManager()

    # Point at a port nothing listens on to force a connection failure.
    monkeypatch.setattr(settings, "REDIS_HOST", "localhost")
    monkeypatch.setattr(settings, "REDIS_PORT", 9)  # discard; connection refused
    monkeypatch.setattr(settings, "REDIS_PASSWORD", None)
    monkeypatch.setattr(settings, "REDIS_USERNAME", None)

    # Connect (should catch the error and log a warning instead of crashing)
    await manager.connect()

    # Assertions for fallback state
    assert manager.available is False
    assert manager.client is None
