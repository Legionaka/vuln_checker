"""Recorded fixture tests for safe Cloudflare Radar ingestion."""

import json
from copy import deepcopy
from datetime import UTC, datetime, timedelta
from hashlib import sha256
from pathlib import Path
from typing import Any

import httpx
from sqlalchemy import func, select
from sqlalchemy.orm import Session

import app.ingestion.radar as radar_module
from app.core.config import Settings
from app.ingestion.base import BaseIngester
from app.ingestion.radar import ENDPOINTS, RadarIngester
from app.models import AttackObservation, LiveSignal, SourceHealth, SourceRecord

FIXTURES = Path(__file__).parent / "fixtures"


def _read(name: str) -> dict[str, Any]:
    return json.loads((FIXTURES / name).read_text(encoding="utf-8"))


def test_radar_rate_limit_reset_header_is_honored() -> None:
    response = httpx.Response(429, headers={"Ratelimit": '"default";r=0;t=7'})
    assert BaseIngester._retry_delay(response, 0) == 7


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
    previous_bucket = floor - timedelta(minutes=30)
    for attack_type in ENDPOINTS:
        payload = {"bucket_start": previous_bucket.isoformat()}
        db_session.add(
            SourceRecord(
                source="cloudflare_radar",
                family="live",
                external_id=f"radar:{attack_type}:{previous_bucket.isoformat()}",
                cve_id=None,
                payload=payload,
                content_hash=sha256(json.dumps(payload).encode()).hexdigest(),
                fetched_at=previous_bucket,
                is_current=True,
            )
        )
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
    ingester = RadarIngester(db_session, client=client, sleeper=lambda _: None, max_buckets=1)
    stats = ingester.run()
    assert stats.requests == 2
    assert stats.buckets == 1
    assert stats.observations_new == 4
    assert stats.signals_created == 1
    assert all("target" in url and "origin" not in url for url in request_urls)
    assert db_session.scalar(
        select(func.count()).select_from(SourceRecord).where(
            SourceRecord.source == "cloudflare_radar", SourceRecord.cve_id.is_(None)
        )
    ) == 4
    assert db_session.scalar(
        select(AttackObservation).where(
            AttackObservation.attack_type == "network_layer",
            AttackObservation.target_country == "DE",
            AttackObservation.bucket_start == floor - timedelta(minutes=15),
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
        db_session, client=client, sleeper=lambda _: None, max_buckets=1
    ).run()
    assert next_stats.requests == 0
    assert db_session.scalar(select(func.count()).select_from(AttackObservation)) == count_before
    assert db_session.scalar(select(func.count()).select_from(LiveSignal)) == 1

    changed_payload = deepcopy(layer3)
    changed_payload["result"]["meta"]["lastUpdated"] = "1900-01-01T00:00:00Z"
    bucket_start = floor - timedelta(minutes=15)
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
