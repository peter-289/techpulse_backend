from arq.connections import RedisSettings  # pyright: ignore[reportUnusedImport]

from app.core.config import settings

REDIS_SETTINGS = RedisSettings.from_dsn(settings.REDIS_URL)

EMAIL_QUEUE_NAME = "email"
