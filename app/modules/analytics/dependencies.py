"""Composition wiring for the analytics context."""

from __future__ import annotations

from fastapi import Depends

from app.infrastructure.database.unit_of_work import UnitOfWork
from app.modules.analytics.application.services.analytics_service import AnalyticsService
from app.modules.analytics.infrastructure.persistence.repositories.analytics_repo import (
    SQLAlchemyAnalyticsRepository,
)
from app.modules.shared.dependencies import get_unit_of_work


def get_analytics_service(
    unit_of_work: UnitOfWork = Depends(get_unit_of_work),
) -> AnalyticsService:
    return AnalyticsService(
        repository=SQLAlchemyAnalyticsRepository(unit_of_work.session),
    )
