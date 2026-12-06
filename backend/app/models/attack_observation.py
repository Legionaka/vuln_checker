"""Time-bucketed aggregate observations of attack traffic."""

from datetime import datetime

from sqlalchemy import CHAR, DateTime, Float, ForeignKey, Integer, Text, UniqueConstraint, func
from sqlalchemy.orm import Mapped, mapped_column

from app.core.db import Base


class AttackObservation(Base):
    """Aggregated source values for a target country and time bucket."""

    __tablename__ = "attack_observation"
    __table_args__ = (
        UniqueConstraint(
            "source", "attack_type", "target_country", "bucket_start", "bucket_seconds"
        ),
    )

    id: Mapped[int] = mapped_column(primary_key=True)
    source: Mapped[str] = mapped_column(ForeignKey("source_health.source"), nullable=False)
    attack_type: Mapped[str] = mapped_column(Text, nullable=False)
    target_country: Mapped[str] = mapped_column(CHAR(2), nullable=False)
    bucket_start: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    bucket_seconds: Mapped[int] = mapped_column(Integer, nullable=False)
    value: Mapped[float] = mapped_column(Float, nullable=False)
    unit: Mapped[str] = mapped_column(Text, nullable=False)
    observed_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    fetched_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, server_default=func.now()
    )
