"""Sanitized public signals derived from live threat sources."""

from datetime import datetime

from sqlalchemy import CHAR, DateTime, ForeignKey, Text, UniqueConstraint, func
from sqlalchemy.orm import Mapped, mapped_column

from app.core.db import Base


class LiveSignal(Base):
    """Display-safe signal metadata; raw indicators stay in source records."""

    __tablename__ = "live_signal"
    __table_args__ = (UniqueConstraint("source", "external_id"),)

    id: Mapped[int] = mapped_column(primary_key=True)
    source: Mapped[str] = mapped_column(ForeignKey("source_health.source"), nullable=False)
    external_id: Mapped[str] = mapped_column(Text, nullable=False)
    signal_type: Mapped[str] = mapped_column(Text, nullable=False)
    title: Mapped[str] = mapped_column(Text, nullable=False)
    target_country: Mapped[str | None] = mapped_column(CHAR(2))
    cve_id: Mapped[str | None] = mapped_column(ForeignKey("cve.id", ondelete="SET NULL"))
    reference_url: Mapped[str | None] = mapped_column(Text)
    observed_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    fetched_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, server_default=func.now()
    )
