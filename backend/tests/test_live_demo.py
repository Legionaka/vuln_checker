"""Tests for synthetic live demo data and idempotent retries."""

from datetime import UTC, datetime

from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app.models.attack_observation import AttackObservation
from app.models.live_signal import LiveSignal
from app.models.source_health import SourceHealth
from app.tasks.live_demo import clear_demo_data, write_demo_data


def test_demo_writer_is_idempotent_and_labels_the_sources(db_session: Session) -> None:
    """Repeated beat runs upsert the same bucket and stable signal IDs."""
    now = datetime(2026, 12, 7, 12, 31, tzinfo=UTC)
    assert write_demo_data(db_session, now) == (10, 4)
    assert write_demo_data(db_session, now) == (10, 4)
    assert db_session.scalar(select(func.count()).select_from(AttackObservation)) == 10
    assert db_session.scalar(select(func.count()).select_from(LiveSignal)) == 4
    assert db_session.scalar(
        select(func.count())
        .select_from(SourceHealth)
        .where(SourceHealth.attribution_text == "Simulated data for demonstration")
    ) == 2

    observation_count, signal_count = clear_demo_data(db_session)
    assert (observation_count, signal_count) == (10, 4)
    assert db_session.scalar(select(func.count()).select_from(AttackObservation)) == 0
    assert db_session.scalar(select(func.count()).select_from(LiveSignal)) == 0


def test_disabled_demo_task_is_noop(monkeypatch) -> None:
    """The scheduled demo task does not write unless LIVE_DEMO is enabled."""
    from app.core.config import Settings
    from app.tasks import live_demo

    monkeypatch.setattr(live_demo, "get_runtime_settings", lambda: Settings(live_demo=False))
    assert live_demo.write_live_demo_task() == {"observations": 0, "signals": 0}
