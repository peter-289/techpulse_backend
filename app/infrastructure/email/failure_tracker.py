"""Track email delivery failures and alert when retries are exhausted.

This module hooks into the ARQ job lifecycle to track email delivery attempts
and raises a security alert when all retries are exhausted, so operators can
investigate SMTP issues, reputation problems, or credential failures.
"""

from __future__ import annotations

import logging
from datetime import datetime, timedelta, timezone
from typing import Any

from app.modules.security.domain.entities.audit_event import AuditEvent, utc_now
from app.modules.security.domain.entities.security_alert import SecurityAlert
from app.modules.security.domain.policies.alert_rules import AlertRule
from app.modules.security.domain.policies.alert_rules import rules_for as _rules_for
from app.modules.security.domain.ports.alert_thresholds import AlertThresholds
from app.modules.security.domain.ports.unit_of_work import SecurityUnitOfWork

logger = logging.getLogger(__name__)

# Event type for email delivery failures
EMAIL_DELIVERY_FAILED = "email.delivery.failed"
EMAIL_DELIVERY_EXHAUSTED = "email.delivery.exhausted"

# Alert rule code for exhausted retries
ALERT_EMAIL_EXHAUSTED = "EMAIL_DELIVERY_EXHAUSTED"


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
        self._uow = uow
        self._thresholds = thresholds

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
        now = utc_now()

        async with self._uow:
            event = AuditEvent.create(
                event_type=EMAIL_DELIVERY_FAILED,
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
            event = await self._uow.audit_repo.save_event(event)

            # If this was the last attempt and it failed, raise exhausted alert
            if attempt >= max_attempts and error:
                await self._raise_exhausted_alert(
                    email_type=email_type,
                    recipient=recipient,
                    error=error,
                    job_id=job_id,
                    event=event,
                )
            elif attempt == max_attempts and not error:
                # Success on final attempt - log but don't alert
                logger.info(
                    "Email %s delivered on attempt %d/%d to %s",
                    email_type,
                    attempt,
                    max_attempts,
                    recipient,
                )

    async def _raise_exhausted_alert(
        self,
        *,
        email_type: str,
        recipient: str,
        error: Exception,
        job_id: str | None,
        event: AuditEvent,
    ) -> None:
        """Raise a security alert when all retries are exhausted."""
        # Create a synthetic rule for exhausted email deliveries
        class _EmailExhaustedRule:
            code = type("Code", (), {"value": ALERT_EMAIL_EXHAUSTED})()
            event_type = type("EventType", (), {"value": EMAIL_DELIVERY_EXHAUSTED})()
            lookback = timedelta(hours=24)
            dedup = timedelta(hours=1)

            def exceeded_by(self, count: int) -> bool:
                return count >= 1  # One exhaustion = alert

            def raise_alert(self, *, event: AuditEvent, count: int) -> SecurityAlert:
                return SecurityAlert.raise_(
                    rule_code=self.code,
                    event_id=event.id,
                    count=count,
                    metadata={
                        "email_type": event.metadata.get("email_type"),
                        "recipient": event.metadata.get("recipient"),
                        "error": event.metadata.get("error"),
                        "job_id": event.metadata.get("job_id"),
                    },
                )

        rule = _EmailExhaustedRule()

        # Check dedup window
        since = utc_now() - rule.dedup
        already_alerted = await self._uow.audit_repo.has_unacknowledged_alert(
            rule_code=ALERT_EMAIL_EXHAUSTED,
            since=since,
            actor_user_id=None,
            ip_address=None,
        )

        if already_alerted:
            logger.info(
                "Email exhaustion alert already raised for %s within dedup window",
                event.metadata.get("recipient"),
            )
            return

        # Raise alert
        alert = rule.raise_alert(event=event, count=1)
        await self._uow.audit_repo.save_alert(alert)
        logger.warning(
            "Email delivery exhausted for %s (%s): %s",
            event.metadata.get("email_type"),
            event.metadata.get("recipient"),
            event.metadata.get("error"),
        )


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