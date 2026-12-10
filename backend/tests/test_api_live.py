"""HTTP-level tests for live source health and window aggregation."""

import ipaddress
import json
import re
from collections.abc import Generator
from contextlib import contextmanager
from datetime import UTC, datetime, timedelta
from pathlib import Path

import httpx
import pytest
from fastapi.testclient import TestClient
from redis.exceptions import RedisError
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.api.v1 import live as live_module
from app.api.v1.live import (
    _acquire_stream,
    _parse_last_event_id,
    _read_live_cache,
    _sse,
    invalidate_live_response_cache,
    publish_live_event,
)
from app.core.config import Settings, get_settings
from app.core.db import get_db
from app.core.redis import get_redis
from app.ingestion.abusech import AbuseChIngester
from app.main import app
from app.models import Cve, SourceRecord
from app.models.attack_observation import AttackObservation
from app.models.live_signal import LiveSignal
from app.models.source_health import SourceHealth

_INDICATOR_PATTERN = re.compile(
    r"https?://|(?:\b\d{1,3}\.){3}\d{1,3}\b|"
    r"\b(?:[A-Za-z0-9-]+\.)+[A-Za-z]{2,}\b|\b[0-9a-fA-F]{32,}\b"
)
_IPV6_CANDIDATE = re.compile(r"(?<![\w:])[0-9A-Fa-f:]{3,}(?![\w:])")


def _has_indicator(value: str) -> bool:
    if _INDICATOR_PATTERN.search(value):
        return True
    for candidate in _IPV6_CANDIDATE.findall(value):
        try:
            ipaddress.IPv6Address(candidate)
            return True
        except ipaddress.AddressValueError:
            continue
    return False


class FakeRedis:
    """Request quota fake; streaming tests do not open a successful stream."""

    def __init__(self) -> None:
        self.values: dict[str, int | str] = {}
        self.increments = 0

    def incr(self, key: str) -> int:
        self.increments += 1
        value = int(self.values.get(key, 0)) + 1
        self.values[key] = value
        return value

    def expire(self, _key: str, _seconds: int) -> bool:
        return True

    def get(self, key: str) -> str | None:
        value = self.values.get(key)
        return value if isinstance(value, str) else None

    def setex(self, key: str, _seconds: int, value: str) -> bool:
        self.values[key] = value
        return True

    def scan_iter(self, match: str):
        prefix = match.removesuffix("*")
        return iter([key for key in self.values if key.startswith(prefix)])

    def delete(self, key: str) -> int:
        return int(self.values.pop(key, None) is not None)

    def eval(self, *_args: object) -> int:
        return 1


class SlotRedis:
    """Small in-memory stand-in for the stream lease Lua operation."""

    def __init__(self) -> None:
        self.members: dict[str, set[str]] = {}

    def eval(
        self,
        _script: str,
        _keys: int,
        key: str,
        token: str,
        _now: int,
        _expires: int,
        cap: int,
        action: str,
    ) -> int:
        slots = self.members.setdefault(key, set())
        if action == "release":
            slots.discard(token)
            return 1
        if action == "acquire" and token not in slots and len(slots) >= cap:
            return 0
        slots.add(token)
        return 1

    def publish(self, channel: str, message: str) -> int:
        self.published = (channel, message)
        return 1


class EventPubSub:
    """One-message stream fake used to exercise SSE payload sanitization."""

    def __init__(self, message: str) -> None:
        self.message = message
        self.sent = False

    def __enter__(self):
        return self

    def __exit__(self, *_args: object) -> None:
        return None

    def subscribe(self, _channel: str) -> None:
        return None

    def get_message(self, **_kwargs: object):
        if self.sent:
            return None
        self.sent = True
        return {"data": self.message}


class EventRedis(FakeRedis):
    def __init__(self, message: str) -> None:
        super().__init__()
        self.message = message

    def eval(self, *_args: object) -> int:
        return 1

    def pubsub(self) -> EventPubSub:
        return EventPubSub(self.message)


@pytest.fixture
def live_client(
    db_session: Session, monkeypatch: pytest.MonkeyPatch
) -> Generator[tuple[TestClient, FakeRedis], None, None]:
    def override_db() -> Generator[Session, None, None]:
        yield db_session

    redis_client = FakeRedis()
    app.dependency_overrides[get_db] = override_db
    app.dependency_overrides[get_redis] = lambda: redis_client
    app.dependency_overrides[get_settings] = lambda: Settings(live_demo=False)
    monkeypatch.setattr("app.main.settings", Settings(live_demo=False))
    with TestClient(app) as client:
        yield client, redis_client
    app.dependency_overrides.clear()


def _add_observation(
    session: Session, country: str, attack_type: str, value: float, bucket: datetime
) -> None:
    session.add(
        AttackObservation(
            source="cloudflare_radar",
            attack_type=attack_type,
            target_country=country,
            bucket_start=bucket,
            bucket_seconds=900,
            value=value,
            unit="share_percent",
            observed_at=min(bucket + timedelta(minutes=14), datetime.now(UTC)),
        )
    )


def test_hotspots_aggregate_percentages_by_window(live_client, db_session: Session) -> None:
    client, _ = live_client
    now = datetime.now(UTC).replace(second=0, microsecond=0)
    _add_observation(db_session, "US", "network_layer", 25, now - timedelta(minutes=20))
    _add_observation(db_session, "US", "network_layer", 30, now - timedelta(minutes=5))
    _add_observation(db_session, "US", "application_layer", 20, now - timedelta(minutes=5))
    _add_observation(db_session, "DE", "application_layer", 12, now - timedelta(minutes=5))
    db_session.flush()

    recent = client.get("/api/v1/live/hotspots", params={"window": "15m"}).json()
    assert recent["unit"] == "share_percent"
    assert recent["demo_data"] is False
    united_states = next(item for item in recent["items"] if item["country"] == "US")
    assert united_states["value"] == 30
    assert united_states["top_type"] == "network_layer"
    assert "share of observed attack traffic" in recent["legend"]

    hour = client.get("/api/v1/live/hotspots", params={"window": "1h"}).json()
    united_states_hour = next(item for item in hour["items"] if item["country"] == "US")
    assert united_states_hour["value"] == 27.5
    assert united_states_hour["top_type"] == "network_layer"


def test_real_map_observations_are_cloudflare_only(live_client, db_session: Session) -> None:
    client, _ = live_client
    now = datetime.now(UTC).replace(second=0, microsecond=0)
    _add_observation(db_session, "US", "network_layer", 20, now - timedelta(minutes=5))
    db_session.add(
        AttackObservation(
            source="abusech",
            attack_type="network_layer",
            target_country="DE",
            bucket_start=now - timedelta(minutes=5),
            bucket_seconds=900,
            value=99,
            unit="share_percent",
            observed_at=now - timedelta(minutes=1),
        )
    )
    db_session.flush()

    response = client.get("/api/v1/live/hotspots?window=1h")

    assert [item["country"] for item in response.json()["items"]] == ["US"]


def test_live_response_cache_is_invalidated_after_new_ingestion(
    live_client, db_session: Session
) -> None:
    client, redis_client = live_client
    initial = client.get("/api/v1/live/hotspots", params={"window": "15m"}).json()
    assert initial["items"] == []
    assert any(key.startswith("vulnwatch:live:response:hotspots:") for key in redis_client.values)

    now = datetime.now(UTC).replace(second=0, microsecond=0)
    _add_observation(db_session, "US", "network_layer", 20, now - timedelta(minutes=5))
    db_session.flush()

    still_cached = client.get("/api/v1/live/hotspots", params={"window": "15m"}).json()
    assert still_cached["items"] == []

    invalidate_live_response_cache(redis_client)  # type: ignore[arg-type]
    updated = client.get("/api/v1/live/hotspots", params={"window": "15m"}).json()
    assert updated["items"][0]["country"] == "US"


def test_live_response_reads_database_when_redis_cache_is_unavailable(
    live_client,
) -> None:  # type: ignore[no-untyped-def]
    client, redis_client = live_client

    def unavailable(_key: str) -> None:
        raise RedisError("cache unavailable")

    redis_client.get = unavailable  # type: ignore[method-assign]
    assert (
        _read_live_cache(
            redis_client, "vulnwatch:live:response:sources:demo=0", live_module.LiveSourcesResponse
        )
        is None
    )
    response = client.get("/api/v1/live/hotspots?window=15m")
    assert response.status_code == 200


def test_live_source_state_details_and_safe_signal_fields(live_client, db_session: Session) -> None:
    client, _ = live_client
    now = datetime.now(UTC)
    radar = db_session.get(SourceHealth, "cloudflare_radar")
    assert radar is not None
    radar.last_attempt_at = now
    radar.last_success_at = now - timedelta(minutes=25)
    radar.source_last_updated_at = now - timedelta(minutes=25)
    _add_observation(db_session, "DE", "application_layer", 17, now - timedelta(minutes=5))
    db_session.add(
        LiveSignal(
            source="cloudflare_radar",
            external_id="fixture-safe-signal",
            signal_type="traffic_change",
            title="Application-layer traffic toward Germany reached 17 percent.",
            target_country="DE",
            reference_url="https://radar.cloudflare.com/attacks",
            observed_at=now - timedelta(seconds=5),
        )
    )
    db_session.add(
        LiveSignal(
            source="abusech",
            external_id="abusech-no-map-location",
            signal_type="other",
            title="Abuse.ch signal without map location.",
            target_country="DE",
            reference_url="https://urlhaus.abuse.ch/",
            observed_at=now - timedelta(seconds=1),
        )
    )
    db_session.add(
        LiveSignal(
            source="cloudflare_radar",
            external_id="unsafe-indicator-title",
            signal_type="malware_indicator",
            title="Indicator 198.51.100.10 with digest aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
            target_country="DE",
            reference_url="https://malicious.example.invalid/path",
            observed_at=now - timedelta(seconds=2),
        )
    )
    db_session.flush()

    sources = client.get("/api/v1/live/sources").json()
    radar_json = next(item for item in sources["items"] if item["source"] == "cloudflare_radar")
    assert radar_json["state_label"] == "delayed"
    never_run_abusech = next(item for item in sources["items"] if item["source"] == "abusech")
    assert never_run_abusech["state_label"] == "Not checked yet"

    details = client.get("/api/v1/live/hotspots/DE", params={"window": "1h"}).json()
    assert details["value"] == 17
    assert details["by_type"] == [
        {"type": "application_layer", "value": 17, "unit": "share_percent"}
    ]
    assert details["signals"][0]["source_name"] == "Cloudflare Radar"
    assert all(item["source"] != "abusech" for item in details["signals"])
    assert details["signals"][0]["age_seconds"] >= 0
    assert "fixture-safe-signal" not in str(details)
    unsafe_signal = next(
        item for item in details["signals"] if item["signal_type"] == "malware_indicator"
    )
    assert "198.51.100.10" not in str(unsafe_signal)
    assert "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa" not in str(unsafe_signal)
    assert unsafe_signal["reference_url"] is None


def test_signal_limit_validation_and_last_event_id_parser(live_client) -> None:
    client, redis_client = live_client
    assert client.get("/api/v1/live/signals", params={"limit": 1}).json() == {
        "items": [],
        "demo_data": False,
    }
    assert client.get("/api/v1/live/signals", params={"limit": 101}).status_code == 400
    invalid_stream = client.get("/api/v1/live/stream", headers={"Last-Event-ID": "not-a-cursor"})
    assert invalid_stream.status_code == 400
    assert redis_client.increments == 2


def test_live_signal_source_filter_and_balanced_default_order(
    live_client, db_session: Session
) -> None:
    client, _ = live_client
    now = datetime.now(UTC)
    db_session.add(Cve(id="CVE-2026-76543"))
    db_session.add_all(
        [
            LiveSignal(
                source="abusech",
                external_id="abusech:malware_indicator:bucket-a",
                signal_type="malware_indicator",
                title="12 new malware distribution URLs reported by URLhaus.",
                observed_at=now,
            ),
            LiveSignal(
                source="cloudflare_radar",
                external_id="radar:bucket-a",
                signal_type="traffic_change",
                title="Traffic changed toward Germany.",
                target_country="DE",
                observed_at=now - timedelta(seconds=2),
            ),
            LiveSignal(
                source="abusech",
                external_id="abusech:malware_indicator:bucket-b",
                signal_type="malware_indicator",
                title="8 new malware distribution URLs reported by URLhaus.",
                observed_at=now - timedelta(seconds=1),
            ),
            LiveSignal(
                source="abusech",
                external_id="abusech:cve:CVE-2026-76543:2026-12-11",
                signal_type="other",
                title="CVE-2026-76543 was tagged in an abuse.ch report.",
                cve_id="CVE-2026-76543",
                observed_at=now - timedelta(seconds=3),
            ),
        ]
    )
    db_session.flush()

    all_signals = client.get("/api/v1/live/signals").json()["items"]
    assert all_signals[0]["source"] == "cloudflare_radar"
    abusech = client.get("/api/v1/live/signals", params={"source": "abusech"}).json()["items"]
    assert len(abusech) == 3
    assert {item["source"] for item in abusech} == {"abusech"}
    cve_signal = next(item for item in abusech if item["cve_id"])
    assert cve_signal["title"] == "CVE-2026-76543 was tagged in an abuse.ch report."
    assert client.get("/api/v1/live/signals", params={"source": "nvd"}).status_code == 400


def test_sse_format_replay_cursor_and_three_stream_lease_cap() -> None:
    """SSE events carry resumable IDs and Redis leases cap clients at three."""
    assert _parse_last_event_id(None) is None
    assert _parse_last_event_id("42") == 42
    assert _sse("signal", {"title": "A safe signal"}, 42) == (
        'id: 42\nevent: signal\ndata: {"title":"A safe signal"}\n\n'
    )
    redis_client = SlotRedis()
    key = "streams:test-client"
    assert _acquire_stream(redis_client, key, "a", "acquire", 3)
    assert _acquire_stream(redis_client, key, "b", "acquire", 3)
    assert _acquire_stream(redis_client, key, "c", "acquire", 3)
    assert not _acquire_stream(redis_client, key, "d", "acquire", 3)
    assert _acquire_stream(redis_client, key, "a", "release", 3)
    assert _acquire_stream(redis_client, key, "d", "acquire", 3)
    publish_live_event(redis_client, "source_state", {"source": "cloudflare_radar"})
    channel, message = redis_client.published
    assert channel == "vulnwatch:live:events"
    assert '"event":"source_state"' in message


def test_fixture_indicators_are_safe_on_every_live_endpoint(
    live_client, db_session: Session, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Raw indicator values stay in source_record and never reach REST or SSE."""
    monkeypatch.setattr(
        "app.ingestion.abusech.get_runtime_settings",
        lambda: Settings(abusech_auth_key="fixture-key"),
    )
    fixture_dir = Path(__file__).parent / "fixtures"

    responses = {
        "urlhaus": json.loads((fixture_dir / "urlhaus_recent.json").read_text(encoding="utf-8")),
        "threatfox": json.loads(
            (fixture_dir / "threatfox_recent.json").read_text(encoding="utf-8")
        ),
    }

    def handler(request: httpx.Request) -> httpx.Response:
        key = "urlhaus" if request.url.host == "urlhaus-api.abuse.ch" else "threatfox"
        return httpx.Response(200, json=responses[key])

    client = httpx.Client(transport=httpx.MockTransport(handler))
    AbuseChIngester(db_session, client=client, sleeper=lambda _: None).run()
    client.close()
    assert db_session.scalar(select(SourceRecord.id).where(SourceRecord.source == "abusech"))

    api_client, _ = live_client
    paths = (
        "/api/v1/live/sources",
        "/api/v1/live/hotspots",
        "/api/v1/live/hotspots/DE",
        "/api/v1/live/signals",
    )
    bodies = [api_client.get(path).json() for path in paths]

    signals = bodies[-1]["items"]
    signal = next(item for item in signals if item["source"] == "abusech")
    event = {"event": "signal", "data": signal, "id": signal["id"]}
    stream_redis = EventRedis(json.dumps(event, separators=(",", ":")))

    @contextmanager
    def session_context():
        yield db_session

    monkeypatch.setattr(live_module, "SessionLocal", lambda: session_context())
    from app.core.redis import get_redis
    from app.main import app

    app.dependency_overrides[get_redis] = lambda: stream_redis
    try:
        with api_client.stream("GET", "/api/v1/live/stream") as response:
            assert response.status_code == 200
            lines = []
            for line in response.iter_lines():
                lines.append(line)
                if line.startswith("data:") and '"signal_type"' in line:
                    break
        bodies.append(
            {
                "sse": [
                    json.loads(line.removeprefix("data: "))
                    for line in lines
                    if line.startswith("data: ")
                ]
            }
        )
    finally:
        app.dependency_overrides[get_redis] = lambda: live_client[0]

    def visible_strings(value: object, key: str | None = None) -> list[str]:
        if isinstance(value, dict):
            return [
                text
                for child_key, child in value.items()
                for text in visible_strings(child, child_key)
            ]
        if isinstance(value, list):
            return [text for child in value for text in visible_strings(child, key)]
        if isinstance(value, str) and key not in {
            "reference_url",
            "attribution",
            "source",
            "source_name",
            "name",
            "licence",
        }:
            return [value]
        if isinstance(value, str):
            return []
        return []

    for body in bodies:
        content = " ".join(visible_strings(body))
        assert not _has_indicator(content)
