"""Retention policy for time-limited live threat data."""

from datetime import UTC, datetime, timedelta

from celery import shared_task  # type: ignore[import-untyped]
from sqlalchemy import delete, func, select
from sqlalchemy.orm import Session

from app.core.db import SessionLocal
from app.models.attack_observation import AttackObservation
from app.models.live_signal import LiveSignal


def prune_live_data(session: Session, now: datetime | None = None) -> tuple[int, int]:
    """Delete observations older than 30 days and signals older than 14 days."""
    reference = now or datetime.now(UTC)
    observation_cutoff = reference - timedelta(days=30)
    signal_cutoff = reference - timedelta(days=14)
    observations = session.scalar(
        select(func.count()).select_from(AttackObservation).where(
            AttackObservation.bucket_start < observation_cutoff
        )
    ) or 0
    signals = session.scalar(
        select(func.count()).select_from(LiveSignal).where(LiveSignal.observed_at < signal_cutoff)
    ) or 0
    session.execute(
        delete(AttackObservation).where(
            AttackObservation.bucket_start < observation_cutoff
        )
    )
    session.execute(delete(LiveSignal).where(LiveSignal.observed_at < signal_cutoff))
    session.commit()
    return observations, signals


@shared_task(name="vulnwatch.prune_live_data")  # type: ignore[untyped-decorator]
def prune_live_data_task() -> tuple[int, int]:
    """Run the daily live data retention sweep."""
    with SessionLocal() as session:
        return prune_live_data(session)
