import pytest
from app.core.config import settings

# Assuming your manager is saved in app.core.redis (adjust the import to match your project)
from app.infrastructure.redis.client import RedisManager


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
    """Test fallback behavior when Redis URL is invalid / server is down."""
    manager = RedisManager()

    # Temporarily point to a bad port/URL to force a connection failure
    monkeypatch.setattr(settings, "REDIS_URL", "redis://localhost:9999/0")

    # Connect (should catch the error and log a warning instead of crashing)
    await manager.connect()

    # Assertions for fallback state
    assert manager.available is False
    assert manager.client is None
