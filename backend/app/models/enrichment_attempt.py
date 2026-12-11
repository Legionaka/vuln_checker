"""Durable outcome tracking for targeted CVE enrichment."""

from datetime import datetime

from sqlalchemy import CheckConstraint, DateTime, ForeignKey, Integer, Text, func
from sqlalchemy.orm import Mapped, mapped_column

from app.core.db import Base


class EnrichmentAttempt(Base):
    """One persistent attempt row per CVE and source."""

    __tablename__ = "enrichment_attempt"
    __table_args__ = (
        CheckConstraint(
            "outcome IN ('found', 'not_found', 'error', 'rate_limited')",
            name="ck_enrichment_attempt_outcome",
        ),
    )

    cve_id: Mapped[str] = mapped_column(
        Text,
        ForeignKey("cve.id", ondelete="CASCADE"),
        primary_key=True,
    )
    source: Mapped[str] = mapped_column(
        Text,
        ForeignKey("source_health.source"),
        primary_key=True,
    )
    last_attempt_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        nullable=False,
        server_default=func.now(),
    )
    first_attempt_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        nullable=False,
        server_default=func.now(),
    )
    attempts: Mapped[int] = mapped_column(Integer, nullable=False, server_default="1")
    outcome: Mapped[str] = mapped_column(Text, nullable=False)
    last_error: Mapped[str | None] = mapped_column(Text)
