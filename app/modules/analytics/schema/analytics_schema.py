"""Analytics HTTP schemas."""

from __future__ import annotations

from datetime import date, datetime

from pydantic import BaseModel


class AnalyticsTotalsResponse(BaseModel):
    downloads: int
    all_time_downloads: int
    active_software: int
    catalogue_size: int


class AnalyticsSeriesPointResponse(BaseModel):
    date: date
    downloads: int


class AnalyticsTopSoftwareResponse(BaseModel):
    software_id: str
    name: str
    downloads: int


class AnalyticsResponse(BaseModel):
    range_days: int
    generated_at: datetime
    totals: AnalyticsTotalsResponse
    series: list[AnalyticsSeriesPointResponse]
    top_software: list[AnalyticsTopSoftwareResponse]
