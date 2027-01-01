import logging

import redis.asyncio as redis
from redis.asyncio import Redis
from redis.exceptions import RedisError

from app.core.config import settings

logger = logging.getLogger(__name__)


class RedisManager:
    def __init__(self) -> None:
        self._client: Redis | None = None

    async def connect(self) -> None:
        """Establish Redis connection during application startup."""
        try:
            client = redis.from_url(
                settings.REDIS_URL,
                decode_responses=True,
                socket_timeout=3.0,
                socket_connect_timeout=3.0,
            )

            await client.ping()

            self._client = client
            logger.info("[*]Redis connected successfully.")

        except (RedisError, OSError) as exc:
            logger.warning(
                "[*]Redis unavailable. Falling back to memory: %s",
                exc,
            )
            self._client = None

    async def disconnect(self) -> None:
        """Close Redis connections."""
        if self._client is not None:
            # redis-py 5.x uses close(), 4.x used aclose()
            if hasattr(self._client, 'aclose'):
                await self._client.aclose()
            else:
                await self._client.close()
            self._client = None
            logger.info("[*]Redis connection closed.")

    @property
    def client(self) -> Redis | None:
        return self._client

    @property
    def available(self) -> bool:
        return self._client is not None


redis_manager = RedisManager()
