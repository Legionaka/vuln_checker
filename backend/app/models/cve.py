"""CVE model and generated search/severity columns."""

from datetime import date, datetime
from decimal import Decimal
from typing import Any

from sqlalchemy import (
    Boolean,
    Computed,
    Date,
    DateTime,
    Numeric,
    SmallInteger,
    Text,
    false,
    func,
    text,
)
from sqlalchemy.dialects.postgresql import JSONB, TSVECTOR
from sqlalchemy.orm import Mapped, mapped_column

from app.core.db import Base


class Cve(Base):
    """One normalized row per CVE identifier."""

    __tablename__ = "cve"

    id: Mapped[str] = mapped_column(Text, primary_key=True)
    title: Mapped[str | None] = mapped_column(Text)
    description: Mapped[str | None] = mapped_column(Text)
    status: Mapped[str] = mapped_column(Text, nullable=False, server_default="unverified")
    confidence: Mapped[int] = mapped_column(SmallInteger, nullable=False, server_default="0")
    status_changed_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    cvss_score: Mapped[Decimal | None] = mapped_column(Numeric(3, 1))
    cvss_version: Mapped[str | None] = mapped_column(Text)
    cvss_vector: Mapped[str | None] = mapped_column(Text)
    severity: Mapped[str | None] = mapped_column(
        Text,
        Computed(
            "CASE WHEN cvss_score IS NULL THEN NULL "
            "WHEN cvss_score >= 9.0 THEN 'critical' "
            "WHEN cvss_score >= 7.0 THEN 'high' "
            "WHEN cvss_score >= 4.0 THEN 'medium' "
            "WHEN cvss_score > 0 THEN 'low' ELSE 'none' END",
            persisted=True,
        ),
    )
    epss_score: Mapped[Decimal | None] = mapped_column(Numeric(6, 5))
    epss_percentile: Mapped[Decimal | None] = mapped_column(Numeric(6, 5))
    epss_date: Mapped[date | None] = mapped_column(Date)
    in_kev: Mapped[bool] = mapped_column(Boolean, nullable=False, server_default=false())
    kev_date_added: Mapped[date | None] = mapped_column(Date)
    kev_due_date: Mapped[date | None] = mapped_column(Date)
    nvd_vuln_status: Mapped[str | None] = mapped_column(Text)
    published_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    modified_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    affected: Mapped[list[dict[str, Any]]] = mapped_column(
        JSONB, nullable=False, server_default=text("'[]'::jsonb")
    )
    fixed_versions: Mapped[list[dict[str, Any]]] = mapped_column(
        JSONB, nullable=False, server_default=text("'[]'::jsonb")
    )
    reference_links: Mapped[list[dict[str, Any]]] = mapped_column(
        JSONB, nullable=False, server_default=text("'[]'::jsonb")
    )
    source_count: Mapped[int] = mapped_column(SmallInteger, nullable=False, server_default="0")
    search_vector: Mapped[Any] = mapped_column(
        TSVECTOR,
        Computed(
            "to_tsvector('english', coalesce(id, '') || ' ' || "
            "coalesce(title, '') || ' ' || coalesce(description, '') || ' ' || "
            "coalesce(affected::text, ''))",
            persisted=True,
        ),
        nullable=False,
    )
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, server_default=func.now()
    )
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, server_default=func.now()
    )
