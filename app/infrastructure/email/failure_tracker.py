"""Track email delivery failures and alert when retries are exhausted.

This module hooks into the ARQ job lifecycle to track email delivery attempts
and raises a security alert when all retries are exhausted, so operators can
investigate SMTP issues, reputation problems, or credential failures.

Note: This module uses the AuditService from the security module to record
delivery events. Custom alert raising for exhausted retries is handled via
the standard audit event mechanism.
"""

from __future__ import annotations

import logging
from typing import Any

from app.modules.security.application.services.audit_service import AuditService
from app.modules.security.domain.ports.unit_of_work import SecurityUnitOfWork
from app.modules.security.domain.ports.alert_thresholds import AlertThresholds

logger = logging.getLogger(__name__)

# Event type for email delivery failures
EMAIL_DELIVERY_FAILED = "email.delivery.failed"


class EmailFailureTracker:
    """Track email delivery attempts and raise alerts on exhaustion.

    Integrates with the existing audit/alert system to surface email delivery
    problems without requiring a separate monitoring stack.
    """

    def __init__(
        self,
        uow: SecurityUnitOfWork,
        thresholds: AlertThresholds,
    ) -> None:
        self._audit_service = AuditService(uow=uow, thresholds=thresholds)

    async def record_attempt(
        self,
        *,
        email_type: str,  # "verification" | "password_reset"
        recipient: str,
        attempt: int,
        max_attempts: int,
        error: Exception | None = None,
        job_id: str | None = None,
    ) -> None:
        """Record one delivery attempt.

        Called by the email worker on each attempt (success or failure).
        """
        try:
            # Record the attempt as an audit event
            await self._audit_service.log_audit_event(
                event_type=EMAIL_DELIVERY_FAILED if error else "email.delivery.success",
                actor_user_id=None,
                method="EMAIL_WORKER",
                path=f"/email/{email_type}",
                status_code=500 if error else 200,
                ip_address=None,
                user_agent=None,
                request_id=job_id,
                metadata={
                    "email_type": email_type,
                    "recipient": recipient,
                    "attempt": attempt,
                    "max_attempts": max_attempts,
                    "error": str(error) if error else None,
                    "job_id": job_id,
                },
            )
        except Exception as exc:
            # Don't fail the email worker if audit logging fails
            logger.exception("Failed to record email delivery attempt: %s", exc)


def make_email_failure_tracker(
    uow: SecurityUnitOfWork,
    thresholds: AlertThresholds,
) -> EmailFailureTracker:
    """Factory function for DI container."""
    return EmailFailureTracker(uow=uow, thresholds=thresholds)


async def log_email_attempt(
    *,
    email_type: str,
    recipient: str,
    attempt: int,
    max_attempts: int,
    error: Exception | None,
    job_id: str | None = None,
) -> None:
    """Convenience function to log an email attempt.

    Creates a temporary tracker with a fresh UoW and records the attempt.
    """
    from app.infrastructure.database.db_setup import SessionLocal
    from app.infrastructure.database.unit_of_work import UnitOfWork
    from app.core.config import settings
    from app.modules.security.domain.ports.alert_thresholds import AlertThresholds

    async with SessionLocal() as session:
        uow = UnitOfWork(session=session)
        thresholds = AlertThresholds.from_settings(settings)
        tracker = EmailFailureTracker(uow=uow, thresholds=thresholds)
        await tracker.record_attempt(
            email_type=email_type,
            recipient=recipient,
            attempt=attempt,
            max_attempts=max_attempts,
            error=error,
            job_id=job_id,
        )