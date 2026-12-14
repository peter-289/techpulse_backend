from arq.connections import RedisSettings

from app.infrastructure.email.message_builder import (
    build_password_reset_email,
    build_verification_email,
)
from app.infrastructure.email.smtp_sender import send_email
from app.infrastructure.queue.arq_config import (
    EMAIL_QUEUE_NAME,
    REDIS_SETTINGS,
)


async def send_verification_email(
    ctx: dict,
    token: str,
    email: str,
    name: str,
) -> None:
    message = build_verification_email(
        token=token,
        email=email,
        name=name,
    )

    await send_email(message)


async def send_password_reset_email(
    ctx: dict,
    token: str,
    email: str,
    name: str,
) -> None:
    message = build_password_reset_email(
        token=token,
        email=email,
        name=name,
    )

    await send_email(message)


class WorkerSettings:
    functions = [
        send_verification_email,
        send_password_reset_email,
    ]

    redis_settings: RedisSettings = REDIS_SETTINGS

    queue_name = EMAIL_QUEUE_NAME

    max_jobs = 10
    job_timeout = 60
    max_tries = 5
