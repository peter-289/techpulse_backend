"""SQL aggregation repository for the analytics read model."""

from __future__ import annotations

from datetime import date, datetime
from uuid import UUID

from sqlalchemy import Date, and_, case, cast, func, select
from sqlalchemy.ext.asyncio import AsyncSession

from app.infrastructure.database.models.download_event import DownloadEventModel
from app.infrastructure.database.models.software import SoftwareModel
from app.modules.analytics.domain.value_objects.analytics_report import (
    AnalyticsSnapshot,
    DownloadDayCount,
    TopSoftwareDownloads,
)
from app.modules.shared.enums import SoftwareStatus, SoftwareVisibility


class SQLAlchemyAnalyticsRepository:
    def __init__(self, session: AsyncSession) -> None:
        self._session = session

    @staticmethod
    def _not_deleted() -> tuple:
        return (
            SoftwareModel.status != SoftwareStatus.DELETED,
            SoftwareModel.deleted_at.is_(None),
        )

    def _day_expression(self):
        dialect = self._session.get_bind().dialect.name
        if dialect == "postgresql":
            return cast(
                func.timezone("UTC", DownloadEventModel.occurred_at),
                Date,
            )
        return func.date(DownloadEventModel.occurred_at)

    @staticmethod
    def _normalize_day(raw: object) -> date:
        if isinstance(raw, datetime):
            return raw.date()
        if isinstance(raw, date):
            return raw
        return date.fromisoformat(str(raw)[:10])

    async def fetch_window(
        self,
        *,
        start_at: datetime,
        end_at: datetime,
        owner_id: UUID | None,
        top_limit: int = 5,
    ) -> AnalyticsSnapshot:
        scope_filters = list(self._not_deleted())
        if owner_id is not None:
            scope_filters.append(SoftwareModel.owner_id == str(owner_id))

        totals_stmt = select(
            func.coalesce(func.sum(SoftwareModel.download_count), 0),
            func.count(SoftwareModel.id),
            func.coalesce(
                func.sum(
                    case(
                        (
                            and_(
                                SoftwareModel.status == SoftwareStatus.ACTIVE,
                                SoftwareModel.visibility == SoftwareVisibility.PUBLIC,
                            ),
                            1,
                        ),
                        else_=0,
                    )
                ),
                0,
            ),
        ).where(*scope_filters)
        all_time_downloads, catalogue_size, active_software = (
            await self._session.execute(totals_stmt)
        ).one()

        day_expression = self._day_expression()
        daily_stmt = (
            select(
                day_expression.label("day"),
                func.count(DownloadEventModel.id).label("downloads"),
            )
            .join(SoftwareModel, SoftwareModel.id == DownloadEventModel.software_id)
            .where(
                *scope_filters,
                DownloadEventModel.occurred_at >= start_at,
                DownloadEventModel.occurred_at < end_at,
            )
            .group_by(day_expression)
            .order_by(day_expression)
        )
        daily_rows = (await self._session.execute(daily_stmt)).all()

        top_stmt = (
            select(
                SoftwareModel.id,
                SoftwareModel.name,
                func.count(DownloadEventModel.id).label("downloads"),
            )
            .join(DownloadEventModel, DownloadEventModel.software_id == SoftwareModel.id)
            .where(
                *scope_filters,
                DownloadEventModel.occurred_at >= start_at,
                DownloadEventModel.occurred_at < end_at,
            )
            .group_by(SoftwareModel.id, SoftwareModel.name)
            .order_by(
                func.count(DownloadEventModel.id).desc(),
                SoftwareModel.name.asc(),
                SoftwareModel.id.asc(),
            )
            .limit(top_limit)
        )
        top_rows = (await self._session.execute(top_stmt)).all()

        return AnalyticsSnapshot(
            downloads_by_day=tuple(
                DownloadDayCount(
                    day=self._normalize_day(day),
                    downloads=int(downloads or 0),
                )
                for day, downloads in daily_rows
            ),
            top_software=tuple(
                TopSoftwareDownloads(
                    software_id=str(software_id),
                    name=str(name),
                    downloads=int(downloads or 0),
                )
                for software_id, name, downloads in top_rows
            ),
            all_time_downloads=int(all_time_downloads or 0),
            active_software=int(active_software or 0),
            catalogue_size=int(catalogue_size or 0),
        )
