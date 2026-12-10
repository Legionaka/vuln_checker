"""Database tests for live observation and signal retention windows."""

from datetime import UTC, datetime, timedelta

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.models.attack_observation import AttackObservation
from app.models.live_signal import LiveSignal
from app.models.source_health import SourceHealth
from app.tasks.live_retention import prune_live_data


def test_retention_deletes_only_rows_outside_each_window(db_session: Session) -> None:
    """Keep observations for 30 days and signals for 14 days."""
    now = datetime(2026, 12, 7, tzinfo=UTC)
    db_session.add_all(
        [
            SourceHealth(
                source="demo_radar", family="live", display_name="Demo Radar",
                attribution_text="Simulated data for demonstration",
                licence="Synthetic demonstration data", poll_interval_seconds=900,
            ),
            SourceHealth(
                source="demo_signals", family="live", display_name="Demo signals",
                attribution_text="Simulated data for demonstration",
                licence="Synthetic demonstration data", poll_interval_seconds=900,
            ),
        ]
    )
    db_session.flush()
    db_session.add_all(
        [
            AttackObservation(
                source="cloudflare_radar", attack_type="network_layer", target_country="ZA",
                bucket_start=now - timedelta(days=31), bucket_seconds=900, value=4.0,
                unit="share_percent", observed_at=now - timedelta(days=31),
            ),
            AttackObservation(
                source="cloudflare_radar", attack_type="network_layer", target_country="GB",
                bucket_start=now - timedelta(days=29), bucket_seconds=900, value=3.0,
                unit="share_percent", observed_at=now - timedelta(days=29),
            ),
            AttackObservation(
                source="cloudflare_radar", attack_type="application_layer", target_country="US",
                bucket_start=now - timedelta(days=30), bucket_seconds=900, value=2.0,
                unit="share_percent", observed_at=now - timedelta(days=30),
            ),
            AttackObservation(
                source="demo_radar", attack_type="network_layer", target_country="ZA",
                bucket_start=now - timedelta(days=31), bucket_seconds=900, value=4.0,
                unit="share_percent", observed_at=now - timedelta(days=31),
            ),
            AttackObservation(
                source="demo_radar", attack_type="network_layer", target_country="GB",
                bucket_start=now - timedelta(days=29), bucket_seconds=900, value=3.0,
                unit="share_percent", observed_at=now - timedelta(days=29),
            ),
            LiveSignal(
                source="abusech", external_id="old", signal_type="malware_indicator",
                title="Old malware indicator reported", observed_at=now - timedelta(days=15),
            ),
            LiveSignal(
                source="abusech", external_id="recent", signal_type="malware_indicator",
                title="Recent malware indicator reported", observed_at=now - timedelta(days=13),
            ),
            LiveSignal(
                source="abusech", external_id="boundary", signal_type="malware_indicator",
                title="Boundary malware indicator reported", observed_at=now - timedelta(days=14),
            ),
            LiveSignal(
                source="demo_signals", external_id="demo-old", signal_type="malware_indicator",
                title="Old demo malware indicator reported", observed_at=now - timedelta(days=15),
            ),
            LiveSignal(
                source="demo_signals", external_id="demo-recent", signal_type="malware_indicator",
                title="Recent demo malware indicator reported",
                observed_at=now - timedelta(days=13),
            ),
        ]
    )
    db_session.flush()

    observation_count, signal_count = prune_live_data(db_session, now)

    assert (observation_count, signal_count) == (2, 2)
    observations = db_session.scalars(select(AttackObservation)).all()
    assert len(observations) == 3
    assert {row.source for row in observations} == {"cloudflare_radar", "demo_radar"}
    assert all(row.bucket_start >= now - timedelta(days=30) for row in observations)
    signals = db_session.scalars(select(LiveSignal)).all()
    assert len(signals) == 3
    assert {row.source for row in signals} == {"abusech", "demo_signals"}
    assert all(row.observed_at >= now - timedelta(days=14) for row in signals)
