"""Typed response models for the public live observation API."""

from datetime import datetime

from pydantic import BaseModel


class LiveSourceItem(BaseModel):
    """Public source status and attribution."""

    source: str
    name: str
    state: str
    state_label: str
    last_attempt_at: datetime | None
    last_updated: datetime | None
    data_published_at: datetime | None
    age_seconds: int | None
    attribution: str | None
    licence: str | None


class LiveSourcesResponse(BaseModel):
    items: list[LiveSourceItem]
    demo_data: bool


class LiveHotspotItem(BaseModel):
    country: str
    value: float
    unit: str
    latest_at: datetime
    top_type: str


class LiveHotspotsResponse(BaseModel):
    window: str
    unit: str
    legend: str
    items: list[LiveHotspotItem]
    demo_data: bool


class LiveSignalItem(BaseModel):
    id: int
    title: str
    signal_type: str
    target_country: str | None
    cve_id: str | None
    reference_url: str | None
    source: str
    source_name: str
    attribution: str | None
    observed_at: datetime
    age_seconds: int


class LiveCountryDetailResponse(BaseModel):
    country: str
    value: float
    unit: str
    latest_at: datetime | None
    top_type: str | None
    by_type: list[dict[str, float | str]]
    signals: list[LiveSignalItem]
    demo_data: bool


class LiveSignalsResponse(BaseModel):
    items: list[LiveSignalItem]
    demo_data: bool
