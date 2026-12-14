from arq.connections import ArqRedis

from app.infrastructure.queue.arq_config import EMAIL_QUEUE_NAME


class EmailQueueService:
    def __init__(self, redis: ArqRedis) -> None:
        self.redis = redis

    async def enqueue_verification_email(
        self,
        *,
        token: str,
        email: str,
        name: str,
    ):
        return await self.redis.enqueue_job(
            "send_verification_email",
            token,
            email,
            name,
            _queue_name=EMAIL_QUEUE_NAME,
        )

    async def enqueue_password_reset_email(
        self,
        *,
        token: str,
        email: str,
        name: str,
    ):
        return await self.redis.enqueue_job(
            "send_password_reset_email",
            token,
            email,
            name,
            _queue_name=EMAIL_QUEUE_NAME,
        )
