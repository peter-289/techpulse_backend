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
    """Send verification email with failure tracking.

    ARQ automatically retries on exception up to max_tries.
    We record the attempt outcome (success/failure) for monitoring.
    """
    message = build_verification_email(
        token=token,
        email=email,
        name=name,
    )

    job_id = ctx.get("job_id")
    attempt = ctx.get("job_try", 1)
    max_attempts = ctx.get("job_max_tries", 5)

    try:
        await send_email(message)
        # Log success
        from app.infrastructure.email.failure_tracker import log_email_attempt
        await log_email_attempt(
            email_type="verification",
            recipient=email,
            attempt=attempt,
            max_attempts=max_attempts,
            error=None,
            job_id=job_id,
        )
    except Exception as exc:
        from app.infrastructure.email.failure_tracker import log_email_attempt
        await log_email_attempt(
            email_type="verification",
            recipient=email,
            attempt=attempt,
            max_attempts=max_attempts,
            error=exc,
            job_id=job_id,
        )
        raise


async def send_password_reset_email(
    ctx: dict,
    token: str,
    email: str,
    name: str,
) -> None:
    """Send password reset email with failure tracking."""
    message = build_password_reset_email(
        token=token,
        email=email,
        name=name,
    )

    job_id = ctx.get("job_id")
    attempt = ctx.get("job_try", 1)
    max_attempts = ctx.get("job_max_tries", 5)

    try:
        await send_email(message)
        from app.infrastructure.email.failure_tracker import log_email_attempt
        await log_email_attempt(
            email_type="password_reset",
            recipient=email,
            attempt=attempt,
            max_attempts=max_attempts,
            error=None,
            job_id=job_id,
        )
    except Exception as exc:
        from app.infrastructure.email.failure_tracker import log_email_attempt
        await log_email_attempt(
            email_type="password_reset",
            recipient=email,
            attempt=attempt,
            max_attempts=max_attempts,
            error=exc,
            job_id=job_id,
        )
        raise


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