"""Clearly labelled synthetic live observations for local demonstrations."""

from __future__ import annotations

import argparse
import logging
from datetime import UTC, datetime, timedelta

from celery import shared_task  # type: ignore[import-untyped]
from redis.exceptions import RedisError
from sqlalchemy import delete, func, select, update
from sqlalchemy.dialects.postgresql import insert
from sqlalchemy.orm import Session

from app.core.config import get_runtime_settings
from app.core.db import SessionLocal
from app.models.attack_observation import AttackObservation
from app.models.live_signal import LiveSignal
from app.models.source_health import SourceHealth

DEMO_ATTRIBUTION = "Simulated data for demonstration"
DEMO_LICENSE = "Synthetic demonstration data; no third-party licence"
logger = logging.getLogger(__name__)


def write_demo_data(session: Session, now: datetime | None = None) -> tuple[int, int]:
    """Upsert a small synthetic country-level view and safe display signals."""
    observed = now or datetime.now(UTC)
    bucket = observed.replace(minute=(observed.minute // 15) * 15, second=0, microsecond=0)
    signal_bucket = observed.replace(
        second=0 if observed.second < 30 else 30, microsecond=0
    )
    phase = (int(signal_bucket.timestamp()) // 30) % 4
    traffic_scale = (0.92, 0.97, 1.03, 1.08)[phase]
    source_rows = [
        {
            "source": source,
            "family": "live",
            "display_name": display_name,
            "state": "live",
            "poll_interval_seconds": interval,
            "grace_intervals": 3,
            "max_data_age_seconds": 1800,
            "last_attempt_at": observed,
            "last_success_at": observed,
            "source_last_updated_at": observed,
            "last_http_status": None,
            "consecutive_failures": 0,
            "last_error": None,
            "attribution_text": DEMO_ATTRIBUTION,
            "licence": DEMO_LICENSE,
        }
        for source, display_name, interval in (
            ("demo_radar", "Demo Radar", 30),
            ("demo_signals", "Demo Signals", 30),
        )
    ]
    source_insert = insert(SourceHealth).values(source_rows)
    session.execute(
        source_insert.on_conflict_do_update(
            index_elements=[SourceHealth.source],
            set_={
                key: getattr(source_insert.excluded, key)
                for key in source_rows[0]
                if key != "source"
            },
        )
    )

    observations = [
        ("US", "network_layer", 31.0),
        ("DE", "network_layer", 18.0),
        ("ZA", "network_layer", 11.0),
        ("JP", "network_layer", 22.0),
        ("BR", "network_layer", 15.0),
        ("US", "application_layer", 27.0),
        ("DE", "application_layer", 14.0),
        ("ZA", "application_layer", 8.0),
        ("JP", "application_layer", 19.0),
        ("BR", "application_layer", 12.0),
    ]
    observation_rows = [
        {
            "source": "demo_radar",
            "attack_type": attack_type,
            "target_country": country,
            "bucket_start": bucket,
            "bucket_seconds": 900,
            "value": round(value * traffic_scale, 2),
            "unit": "share_percent",
            "observed_at": observed,
            "fetched_at": observed,
        }
        for country, attack_type, value in observations
    ]
    observation_insert = insert(AttackObservation).values(observation_rows)
    session.execute(
        observation_insert.on_conflict_do_update(
            index_elements=[
                AttackObservation.source,
                AttackObservation.attack_type,
                AttackObservation.target_country,
                AttackObservation.bucket_start,
                AttackObservation.bucket_seconds,
            ],
            set_={
                "value": observation_insert.excluded.value,
                "observed_at": observation_insert.excluded.observed_at,
                "fetched_at": observation_insert.excluded.fetched_at,
            },
        )
    )

    signal_rows = [
        {
            "source": source,
            "external_id": f"demo:{key}:{signal_bucket.isoformat()}",
            "signal_type": kind,
            "title": title,
            "target_country": country,
            "cve_id": None,
            "reference_url": None,
            "observed_at": observed - timedelta(seconds=age),
            "fetched_at": observed,
        }
        for source, key, kind, title, country, age in (
            (
                "demo_radar", "traffic-us", "traffic_change",
                f"Application-layer traffic toward the United States reached "
                f"{27 * traffic_scale:.1f} percent of observed traffic.",
                "US", 25 + phase * 8,
            ),
            (
                "demo_signals", "malware-de", "malware_indicator",
                f"A simulated malware distribution indicator was reported toward Germany "
                f"{phase + 1} times in the observation window.", "DE", 95 + phase * 11,
            ),
            (
                "demo_signals", "c2-za", "c2_indicator",
                f"Simulated command-and-control activity was reported toward South Africa "
                f"{phase + 2} times in the observation window.", "ZA", 210 + phase * 13,
            ),
            (
                "demo_signals", "scanner-jp", "scanner_activity",
                f"Simulated scanner activity was observed toward Japan over "
                f"{15 + phase * 5} minutes.", "JP", 340 + phase * 17,
            ),
        )
    ]
    signal_insert = insert(LiveSignal).values(signal_rows)
    session.execute(
        signal_insert.on_conflict_do_update(
            index_elements=[LiveSignal.source, LiveSignal.external_id],
            set_={
                "title": signal_insert.excluded.title,
                "target_country": signal_insert.excluded.target_country,
                "observed_at": signal_insert.excluded.observed_at,
                "fetched_at": signal_insert.excluded.fetched_at,
            },
        )
    )
    session.commit()
    return len(observation_rows), len(signal_rows)


def clear_demo_data(session: Session) -> tuple[int, int]:
    """Remove synthetic rows and reset demo source health so demo and live data cannot mix."""
    signal_count = session.scalar(
        select(func.count()).select_from(LiveSignal).where(
            LiveSignal.source.in_(("demo_radar", "demo_signals"))
        )
    )
    observation_count = session.scalar(
        select(func.count()).select_from(AttackObservation).where(
            AttackObservation.source == "demo_radar"
        )
    )
    session.execute(delete(LiveSignal).where(LiveSignal.source.in_(("demo_radar", "demo_signals"))))
    session.execute(delete(AttackObservation).where(AttackObservation.source == "demo_radar"))
    session.execute(
        update(SourceHealth)
        .where(SourceHealth.source.in_(("demo_radar", "demo_signals")))
        .values(
            state="offline",
            last_attempt_at=None,
            last_success_at=None,
            source_last_updated_at=None,
            last_http_status=None,
            consecutive_failures=0,
            last_error=None,
        )
    )
    session.commit()
    return int(observation_count or 0), int(signal_count or 0)


@shared_task(name="vulnwatch.write_live_demo")  # type: ignore[untyped-decorator]
def write_live_demo_task() -> dict[str, int]:
    """Write demo rows when the environment explicitly enables demo mode."""
    if not get_runtime_settings().live_demo:
        return {"observations": 0, "signals": 0}
    from app.api.v1.live import (
        _signal_item,
        invalidate_live_response_cache,
        publish_live_event,
    )
    from app.core.redis import get_redis

    now = datetime.now(UTC)
    with SessionLocal() as session:
        observations, signals = write_demo_data(session, now)
        recent_signals = session.scalars(
            select(LiveSignal)
            .where(
                LiveSignal.source.in_(("demo_radar", "demo_signals")),
                LiveSignal.fetched_at == now,
            )
            .order_by(LiveSignal.id)
        ).all()
        health_rows = session.scalars(
            select(SourceHealth).where(
                SourceHealth.source.in_(("demo_radar", "demo_signals"))
            )
        ).all()
        health = {row.source: row for row in health_rows}
        try:
            redis_client = get_redis()
            invalidate_live_response_cache(redis_client)
            for signal in recent_signals:
                if signal.source in health:
                    item = _signal_item(signal, health[signal.source], now).model_dump(
                        mode="json"
                    )
                    publish_live_event(redis_client, "signal", item, signal.id)
            for source in health_rows:
                publish_live_event(
                    redis_client,
                    "source_state",
                    {
                        "source": source.source,
                        "name": source.display_name,
                        "state": source.state,
                        "state_label": source.state,
                        "last_updated": (
                            source.last_success_at.isoformat()
                            if source.last_success_at is not None
                            else None
                        ),
                        "attribution": source.attribution_text,
                    },
                )
        except RedisError:
            logger.warning(
                "Redis pub/sub unavailable; live clients will refresh on their next poll."
            )
        return {"observations": observations, "signals": signals}


def main() -> None:
    """Support a safe database cleanup when demo mode is switched off."""
    parser = argparse.ArgumentParser()
    parser.add_argument("--clear", action="store_true")
    parser.add_argument("--write", action="store_true")
    args = parser.parse_args()
    if args.clear:
        with SessionLocal() as session:
            clear_demo_data(session)
    elif args.write:
        write_live_demo_task()


if __name__ == "__main__":
    main()
