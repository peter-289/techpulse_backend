"""Value objects returned by the analytics read model."""

from __future__ import annotations

from dataclasses import dataclass
from datetime import date, datetime


@dataclass(frozen=True, slots=True)
class DownloadDayCount:
    day: date
    downloads: int


@dataclass(frozen=True, slots=True)
class TopSoftwareDownloads:
    software_id: str
    name: str
    downloads: int


@dataclass(frozen=True, slots=True)
class AnalyticsSnapshot:
    """Raw aggregates read from persistence for one scoped window."""

    downloads_by_day: tuple[DownloadDayCount, ...]
    top_software: tuple[TopSoftwareDownloads, ...]
    all_time_downloads: int
    active_software: int
    catalogue_size: int


@dataclass(frozen=True, slots=True)
class AnalyticsTotals:
    downloads: int
    all_time_downloads: int
    active_software: int
    catalogue_size: int


@dataclass(frozen=True, slots=True)
class AnalyticsSeriesPoint:
    date: date
    downloads: int


@dataclass(frozen=True, slots=True)
class AnalyticsTopSoftware:
    software_id: str
    name: str
    downloads: int


@dataclass(frozen=True, slots=True)
class AnalyticsReport:
    range_days: int
    generated_at: datetime
    totals: AnalyticsTotals
    series: tuple[AnalyticsSeriesPoint, ...]
    top_software: tuple[AnalyticsTopSoftware, ...]
