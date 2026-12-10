"""Recorded fixture tests for safe Cloudflare Radar ingestion."""

import json
from copy import deepcopy
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

import httpx
from sqlalchemy import func, select
from sqlalchemy.orm import Session

import app.ingestion.radar as radar_module
from app.core.config import Settings
from app.ingestion.base import BaseIngester
from app.ingestion.radar import RadarIngester, _has_non_finite_value_error
from app.models import AttackObservation, LiveSignal, SourceHealth, SourceRecord

FIXTURES = Path(__file__).parent / "fixtures"


def _read(name: str) -> dict[str, Any]:
    return json.loads((FIXTURES / name).read_text(encoding="utf-8"))


def test_radar_rate_limit_reset_header_is_honored() -> None:
    response = httpx.Response(429, headers={"Ratelimit": '"default";r=0;t=7'})
    assert BaseIngester._retry_delay(response, 0) == 7


def test_radar_non_finite_source_error_is_retained_and_retried(
    db_session: Session, monkeypatch: Any
) -> None:
    """A malformed Cloudflare bucket is retained without blocking later polls."""
    fixed_end = datetime(2026, 12, 10, 16, 0, tzinfo=UTC)
    original_floor = radar_module._floor_bucket
    monkeypatch.setattr(
        radar_module,
        "_floor_bucket",
        lambda value: fixed_end if value > fixed_end else original_floor(value),
    )
    monkeypatch.setattr(
        radar_module,
        "get_runtime_settings",
        lambda: Settings(cloudflare_api_token="fixture-token"),
    )
    requested: list[str] = []

    def handler(request: httpx.Request) -> httpx.Response:
        requested.append(request.url.path)
        return httpx.Response(
            400,
            json={
                "success": False,
                "errors": [{"code": 2001, "message": "String cannot represent value: inf"}],
            },
        )

    ingester = RadarIngester(
        db_session,
        client=httpx.Client(transport=httpx.MockTransport(handler)),
        sleeper=lambda _seconds: None,
        initial_lookback_hours=0.25,
        max_buckets=1,
    )
    stats = ingester.run()

    assert requested == ["/client/v4/radar/attacks/layer3/top/locations/target"]
    assert stats.requests == 1
    assert stats.buckets_with_invalid_values == 1
    assert stats.source_error_records == 1
    assert db_session.scalar(
        select(func.count()).select_from(SourceRecord).where(
            SourceRecord.source == "cloudflare_radar",
            SourceRecord.external_id.startswith("radar_error:"),
            SourceRecord.is_current.is_(False),
        )
    ) == 1
    assert db_session.scalar(select(func.count()).select_from(AttackObservation)) == 0
    assert _has_non_finite_value_error(
        {"errors": [{"message": "String cannot represent value: inf"}]}
    )
    assert not _has_non_finite_value_error(
        {"errors": [{"message": "Unauthorized token"}]}
    )


def test_radar_ingestion_keeps_target_aggregates_and_is_idempotent(
    db_session: Session, monkeypatch: Any
) -> None:
    layer3 = _read("radar_layer3_target.json")
    layer7 = _read("radar_layer7_target.json")
    request_urls: list[str] = []

    def handler(request: httpx.Request) -> httpx.Response:
        request_urls.append(str(request.url))
        assert request.headers["Authorization"] == "Bearer fixture-token"
        assert request.headers["User-Agent"].startswith("VulnWatch/")
        assert request.url.params["dateEnd"] > request.url.params["dateStart"]
        return httpx.Response(200, json=layer3 if "/layer3/" in request.url.path else layer7)

    monkeypatch.setattr(
        radar_module,
        "get_runtime_settings",
        lambda: Settings(cloudflare_api_token="fixture-token", radar_significant_change_percent=5),
    )
    current = datetime.now(UTC)
    floor = current.replace(minute=current.minute // 15 * 15, second=0, microsecond=0)
    history_start = floor - timedelta(hours=24)
    previous_bucket = history_start - timedelta(minutes=15)
    db_session.add(
        AttackObservation(
            source="cloudflare_radar",
            attack_type="network_layer",
            target_country="DE",
            bucket_start=previous_bucket,
            bucket_seconds=900,
            value=10,
            unit="share_percent",
            observed_at=previous_bucket + timedelta(minutes=15),
            fetched_at=previous_bucket + timedelta(minutes=15),
        )
    )
    db_session.flush()

    client = httpx.Client(transport=httpx.MockTransport(handler))
    ingester = RadarIngester(
        db_session,
        client=client,
        sleeper=lambda _: None,
        initial_lookback_hours=24,
        max_buckets=1,
    )
    stats = ingester.run()
    assert stats.requests == 2
    assert stats.buckets == 1
    assert stats.observations_new == 4
    assert stats.signals_created == 1
    assert all("target" in url and "origin" not in url for url in request_urls)
    assert httpx.URL(request_urls[0]).params["dateStart"] == history_start.isoformat().replace(
        "+00:00", "Z"
    )
    assert db_session.scalar(
        select(func.count()).select_from(SourceRecord).where(
            SourceRecord.source == "cloudflare_radar", SourceRecord.cve_id.is_(None)
        )
    ) == 2
    assert db_session.scalar(
        select(AttackObservation).where(
            AttackObservation.attack_type == "network_layer",
            AttackObservation.target_country == "DE",
            AttackObservation.bucket_start == history_start,
        )
    ).value == 20
    signal = db_session.scalar(select(LiveSignal).where(LiveSignal.source == "cloudflare_radar"))
    assert signal is not None
    assert signal.title == (
        "Network-layer attack traffic toward Germany rose to 20 percent of observed attack traffic"
    )
    assert signal.reference_url == "https://radar.cloudflare.com/attacks"
    assert db_session.get(SourceHealth, "cloudflare_radar").source_last_updated_at is not None

    count_before = db_session.scalar(select(func.count()).select_from(AttackObservation))
    next_stats = RadarIngester(
        db_session,
        client=client,
        sleeper=lambda _: None,
        initial_lookback_hours=24,
        max_buckets=1,
    ).run()
    assert next_stats.requests == 2
    assert next_stats.buckets == 1
    assert (
        db_session.scalar(select(func.count()).select_from(AttackObservation))
        == count_before + 4
    )
    assert db_session.scalar(select(func.count()).select_from(LiveSignal)) == 1

    changed_payload = deepcopy(layer3)
    changed_payload["result"]["meta"]["lastUpdated"] = "1900-01-01T00:00:00Z"
    bucket_start = history_start
    ingester._store_response("network_layer", bucket_start, changed_payload, current)
    ingester._store_response("network_layer", bucket_start, layer3, current)
    db_session.flush()
    versions = db_session.scalars(
        select(SourceRecord).where(
            SourceRecord.source == "cloudflare_radar",
            SourceRecord.external_id == f"radar:network_layer:{bucket_start.isoformat()}",
        )
    ).all()
    assert len(versions) == 2
    assert sum(record.is_current for record in versions) == 1
    client.close()
    client.close()
