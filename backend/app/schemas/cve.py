"""Pydantic schemas for CVE feed, detail, and event responses."""

from datetime import datetime
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict

Status = Literal["unverified", "corroborated", "vendor_confirmed", "patched", "disputed"]
Severity = Literal["none", "low", "medium", "high", "critical"]


class CvssSummary(BaseModel):
    """Normalized CVSS score and generated severity label."""

    score: float | None
    severity: Severity | None


class CveFeedItem(BaseModel):
    """Compact vulnerability item returned in feed and search results."""

    model_config = ConfigDict(from_attributes=True)

    id: str
    title: str | None
    status: Status
    confidence: int
    cvss: CvssSummary
    epss: float | None
    kev: bool
    source_count: int
    updated_at: datetime


class CveListResponse(BaseModel):
    """Cursor-paginated collection response."""

    items: list[CveFeedItem]
    next_cursor: str | None


class SourceSummary(BaseModel):
    """Attribution and most recent fetch for a source linked to a CVE."""

    name: str
    family: str
    fetched_at: datetime
    link: str | None
    attribution: str | None


class CveSourceItem(SourceSummary):
    """Source record with raw data included only on explicit request."""

    raw: dict[str, Any] | None = None


class CveSourceList(BaseModel):
    """Current source records attached to one CVE."""

    items: list[CveSourceItem]


class RuleSummary(BaseModel):
    """Rule that produced the current status."""

    rule_id: str
    explanation: str


class CveDetailResponse(CveFeedItem):
    """Full CVE page record with affected products and provenance."""

    summary: str | None
    affected: list[dict[str, Any]]
    fixed_versions: list[dict[str, Any]]
    sources: list[SourceSummary]
    rule: RuleSummary | None
    links: list[dict[str, Any]]


class VerificationEventItem(BaseModel):
    """Public verification trail item."""

    old_status: Status | None
    new_status: Status
    rule_id: str
    evidence: list[str]
    confidence: int
    created_at: datetime


class VerificationEventList(BaseModel):
    """Newest-first verification trail."""

    items: list[VerificationEventItem]
