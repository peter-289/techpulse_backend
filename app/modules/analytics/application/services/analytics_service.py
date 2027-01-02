from __future__ import annotations

from collections.abc import Callable
from datetime import UTC, date, datetime, time, timedelta
from uuid import UUID

from app.modules.analytics.domain.ports.repositories.analytics_repository import (
    AnalyticsRepository,
)
from app.modules.analytics.domain.value_objects.analytics_report import (
    AnalyticsReport,
    AnalyticsSeriesPoint,
    AnalyticsTopSoftware,
    AnalyticsTotals,
)

ALLOWED_RANGE_DAYS = (7, 30, 90)

def _utc_now() -> datetime:
    return datetime.now(UTC)


class AnalyticsService:
    """Builds the scoped analytics report over the last N UTC calendar days."""

    def __init__(
        self,
        *,
        repository: AnalyticsRepository,
        clock: Callable[[], datetime] = _utc_now,
    ) -> None:
        self._repository = repository
        self._clock = clock

    async def build(
        self,
        *,
        days: int,
        owner_id: UUID | None,
    ) -> AnalyticsReport:
        if days not in ALLOWED_RANGE_DAYS:
            raise ValueError(f"Unsupported analytics range: {days}")
        now = self._clock().astimezone(UTC)
        today = now.date()
        start_date = today - timedelta(days=days - 1)
        end_date_exclusive = today + timedelta(days=1)
        start_at = datetime.combine(start_date, time.min, tzinfo=UTC)
        end_at = datetime.combine(end_date_exclusive, time.min, tzinfo=UTC)

        snapshot = await self._repository.fetch_window(
            start_at=start_at,
            end_at=end_at,
            owner_id=owner_id,
        )

        counts_by_day = {
            point.day: int(point.downloads)
            for point in snapshot.downloads_by_day
            if start_date <= point.day <= today
        }
        series = tuple(
            AnalyticsSeriesPoint(
                date=current,
                downloads=counts_by_day.get(current, 0),
            )
            for current in (
                start_date + timedelta(days=offset)
                for offset in range(days)
            )
        )
        downloads_in_range = sum(point.downloads for point in series)
        return AnalyticsReport(
            range_days=days,
            generated_at=now,
            totals=AnalyticsTotals(
                downloads=downloads_in_range,
                all_time_downloads=int(snapshot.all_time_downloads),
                active_software=int(snapshot.active_software),
                catalogue_size=int(snapshot.catalogue_size),
            ),
            series=series,
            top_software=tuple(
                AnalyticsTopSoftware(
                    software_id=item.software_id,
                    name=item.name,
                    downloads=int(item.downloads),
                )
                for item in snapshot.top_software
            ),
        )
