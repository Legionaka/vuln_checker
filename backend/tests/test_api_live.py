"""HTTP-level tests for live source health and window aggregation."""

from collections.abc import Generator
from datetime import UTC, datetime, timedelta

import pytest
from fastapi.testclient import TestClient
from sqlalchemy.orm import Session

from app.api.v1.live import _acquire_stream, _parse_last_event_id, _sse, publish_live_event
from app.core.config import Settings, get_settings
from app.core.db import get_db
from app.core.redis import get_redis
from app.main import app
from app.models.attack_observation import AttackObservation
from app.models.live_signal import LiveSignal
from app.models.source_health import SourceHealth


class FakeRedis:
    """Request quota fake; streaming tests do not open a successful stream."""

    def __init__(self) -> None:
        self.values: dict[str, int] = {}
        self.increments = 0

    def incr(self, key: str) -> int:
        self.increments += 1
        self.values[key] = self.values.get(key, 0) + 1
        return self.values[key]

    def expire(self, _key: str, _seconds: int) -> bool:
        return True

    def eval(self, *_args: object) -> int:
        return 1


class SlotRedis:
    """Small in-memory stand-in for the stream lease Lua operation."""

    def __init__(self) -> None:
        self.members: dict[str, set[str]] = {}

    def eval(self, _script: str, _keys: int, key: str, token: str, _now: int,
             _expires: int, cap: int, action: str) -> int:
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


def test_live_source_state_details_and_safe_signal_fields(
    live_client, db_session: Session
) -> None:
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
    invalid_stream = client.get(
        "/api/v1/live/stream", headers={"Last-Event-ID": "not-a-cursor"}
    )
    assert invalid_stream.status_code == 400
    assert redis_client.increments == 2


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
