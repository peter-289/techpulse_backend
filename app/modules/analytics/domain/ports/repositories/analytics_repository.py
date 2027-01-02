from __future__ import annotations

from datetime import datetime
from typing import Protocol, runtime_checkable
from uuid import UUID

from app.modules.analytics.domain.value_objects.analytics_report import AnalyticsSnapshot


@runtime_checkable
class AnalyticsRepository(Protocol):
    """Read-model port for aggregate download analytics.

    ``owner_id`` is ``None`` for an administrator (all non-deleted software)
    and the owner's id for a regular user (only their own non-deleted rows).
    """

    async def fetch_window(
        self,
        *,
        start_at: datetime,
        end_at: datetime,
        owner_id: UUID | None,
        top_limit: int = 5,
    ) -> AnalyticsSnapshot:
        ...
