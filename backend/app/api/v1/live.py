"""Aggregated live observation endpoints and Redis-backed SSE updates."""

from __future__ import annotations

import json
import re
import time
from collections import defaultdict
from collections.abc import Iterator
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from typing import Annotated, Literal
from urllib.parse import urlsplit, urlunsplit
from uuid import uuid4

from fastapi import APIRouter, Depends, Header, HTTPException, Query, Request
from fastapi import Path as ApiPath
from fastapi.responses import StreamingResponse
from pydantic import BaseModel, ValidationError
from redis import Redis
from redis.exceptions import RedisError
from sqlalchemy import select
from sqlalchemy.orm import Session
from sqlalchemy.sql.elements import ColumnElement

from app.api.rate_limit import enforce_rate_limit
from app.core.config import Settings, get_settings
from app.core.db import SessionLocal, get_db
from app.core.redis import get_redis
from app.ingestion.source_state import calculate_source_state
from app.models.attack_observation import AttackObservation
from app.models.live_signal import LiveSignal
from app.models.source_health import SourceHealth
from app.schemas.live import (
    LiveCountryDetailResponse,
    LiveHotspotItem,
    LiveHotspotsResponse,
    LiveSignalItem,
    LiveSignalsResponse,
    LiveSourceItem,
    LiveSourcesResponse,
)

router = APIRouter(prefix="/live", tags=["live"], dependencies=[Depends(enforce_rate_limit)])
stream_router = APIRouter(prefix="/live", tags=["live"])
WINDOWS: dict[str, timedelta] = {
    "15m": timedelta(minutes=15),
    "1h": timedelta(hours=1),
    "24h": timedelta(hours=24),
}
COUNTRY_PATTERN = re.compile(r"^[A-Z]{2}$")
_RAW_INDICATOR_PATTERN = re.compile(
    r"https?://|(?:\b\d{1,3}\.){3}\d{1,3}\b|"
    r"\b(?:[A-Za-z0-9-]+\.)+[A-Za-z]{2,}\b|\b[0-9a-fA-F]{32,}\b|"
    r"\b(?:[0-9a-fA-F]{0,4}:){2,7}[0-9a-fA-F]{0,4}\b"
)
_SOURCE_LINK_HOSTS = {
    "cloudflare_radar": {"radar.cloudflare.com", "developers.cloudflare.com"},
    "abusech": {"urlhaus.abuse.ch", "threatfox.abuse.ch"},
    "demo_radar": set(),
    "demo_signals": set(),
}
LIVE_RESPONSE_CACHE_TTL_SECONDS = 30
LIVE_RESPONSE_CACHE_PREFIX = "vulnwatch:live:response"
EVENT_CHANNEL = "vulnwatch:live:events"
STREAM_TTL_SECONDS = 60
_SLOT_SCRIPT = """
local key = KEYS[1]
local token = ARGV[1]
local now = tonumber(ARGV[2])
local expires = tonumber(ARGV[3])
local cap = tonumber(ARGV[4])
local action = ARGV[5]
redis.call('ZREMRANGEBYSCORE', key, '-inf', now)
if action == 'release' then
  redis.call('ZREM', key, token)
  return 1
end
if action == 'acquire' and redis.call('ZCARD', key) >= cap then return 0 end
redis.call('ZADD', key, expires, token)
redis.call('EXPIRE', key, 60)
return 1
"""


def _demo_active(session: Session, settings: Settings) -> bool:
    """Only treat synthetic rows as active after the demo task has populated health."""
    if not settings.live_demo:
        return False
    return (
        session.scalar(
            select(SourceHealth.source)
            .where(
                SourceHealth.source.in_(("demo_radar", "demo_signals")),
                SourceHealth.last_success_at.is_not(None),
            )
            .limit(1)
        )
        is not None
    )


def _signal_scope(demo_active: bool) -> ColumnElement[bool]:
    if demo_active:
        return LiveSignal.source.in_(("demo_radar", "demo_signals"))
    return LiveSignal.source.not_in(("demo_radar", "demo_signals"))


def _signal_item(signal: LiveSignal, health: SourceHealth, now: datetime) -> LiveSignalItem:
    age = max(0, int((now - signal.observed_at).total_seconds()))
    title = signal.title
    safe_title = re.sub(r"\babuse\.ch\b", "", title, flags=re.IGNORECASE)
    if _RAW_INDICATOR_PATTERN.search(safe_title):
        title = {
            "traffic_change": "Observed attack traffic changed toward a target country.",
            "malware_indicator": "A malware distribution indicator was reported.",
            "c2_indicator": "A command-and-control indicator was reported.",
            "scanner_activity": "Scanner activity was observed.",
        }.get(signal.signal_type, "A live threat signal was reported.")
    reference_url = None
    if signal.reference_url is not None:
        parsed_url = urlsplit(signal.reference_url)
        if (
            parsed_url.scheme == "https"
            and parsed_url.hostname in _SOURCE_LINK_HOSTS.get(signal.source, set())
            and not parsed_url.username
            and not parsed_url.password
            and not parsed_url.query
            and not parsed_url.fragment
            and not _RAW_INDICATOR_PATTERN.search(parsed_url.path)
        ):
            reference_url = urlunsplit(
                ("https", parsed_url.hostname or "", parsed_url.path, "", "")
            )
    return LiveSignalItem(
        id=signal.id,
        title=title,
        signal_type=signal.signal_type,
        target_country=signal.target_country,
        cve_id=signal.cve_id,
        reference_url=reference_url,
        source=signal.source,
        source_name=health.display_name,
        attribution=health.attribution_text,
        observed_at=signal.observed_at,
        age_seconds=age,
    )


def _legend(unit: str) -> str:
    if unit == "share_percent":
        return (
            "Point size shows the highest mean layer share of observed attack traffic toward "
            "that country in the selected window. Brighter points were observed more recently."
        )
    return (
        f"Point size represents the highest mean {unit} value reported for that country. "
        "Brighter points were observed more recently."
    )


def _read_live_cache[T: BaseModel](
    redis_client: Redis, key: str, response_type: type[T]
) -> T | None:
    """Read a short-lived response; Redis errors fall through to PostgreSQL."""
    try:
        payload = redis_client.get(key)
    except RedisError:
        return None
    if not isinstance(payload, str):
        return None
    try:
        return response_type.model_validate_json(payload)
    except (ValidationError, ValueError):
        try:
            redis_client.delete(key)
        except RedisError:
            pass
        return None


def _write_live_cache(redis_client: Redis, key: str, response: BaseModel) -> None:
    """Cache serialized public response data for at most 30 seconds."""
    try:
        redis_client.setex(key, LIVE_RESPONSE_CACHE_TTL_SECONDS, response.model_dump_json())
    except RedisError:
        pass


def invalidate_live_response_cache(redis_client: Redis) -> None:
    """Remove live endpoint responses after a successful live-source ingestion."""
    try:
        for key in redis_client.scan_iter(match=f"{LIVE_RESPONSE_CACHE_PREFIX}:*"):
            redis_client.delete(key)
    except RedisError:
        pass


@dataclass(frozen=True)
class TypeAggregate:
    """Mean value for one country and attack category."""

    type: str
    value: float
    unit: str
    latest_at: datetime


@dataclass(frozen=True)
class CountryAggregate:
    """Map point aggregate and its per-type values."""

    value: float
    unit: str
    latest_at: datetime
    top_type: str
    by_type: list[TypeAggregate]


def _aggregate(
    rows: list[AttackObservation],
) -> dict[str, CountryAggregate]:
    values: dict[tuple[str, str, str], list[AttackObservation]] = defaultdict(list)
    for row in rows:
        values[(row.target_country, row.attack_type, row.unit)].append(row)

    per_country: dict[str, CountryAggregate] = {}
    per_type: dict[str, list[TypeAggregate]] = defaultdict(list)
    for (country, attack_type, unit), observations in values.items():
        mean_value = sum(row.value for row in observations) / len(observations)
        latest = max(row.observed_at for row in observations)
        per_type[country].append(TypeAggregate(attack_type, mean_value, unit, latest))

    for country, types in per_type.items():
        top = max(types, key=lambda item: item.value)
        per_country[country] = CountryAggregate(
            value=top.value,
            unit=top.unit,
            latest_at=max(item.latest_at for item in types),
            top_type=top.type,
            by_type=types,
        )
    return per_country


def _load_observations(
    session: Session,
    window: str,
    demo_active: bool,
    country: str | None = None,
) -> list[AttackObservation]:
    now = datetime.now(UTC)
    statement = select(AttackObservation).where(
        AttackObservation.bucket_start >= now - WINDOWS[window],
        AttackObservation.bucket_start <= now,
    )
    if demo_active:
        statement = statement.where(AttackObservation.source == "demo_radar")
    else:
        statement = statement.where(AttackObservation.source == "cloudflare_radar")
    if country is not None:
        statement = statement.where(AttackObservation.target_country == country)
    return list(session.scalars(statement))


@router.get("/sources", response_model=LiveSourcesResponse)
def get_live_sources(
    session: Annotated[Session, Depends(get_db)],
    settings: Annotated[Settings, Depends(get_settings)],
    redis_client: Annotated[Redis, Depends(get_redis)],
) -> LiveSourcesResponse:
    """List live source freshness, availability and attribution."""
    now = datetime.now(UTC)
    demo = _demo_active(session, settings)
    cache_key = f"{LIVE_RESPONSE_CACHE_PREFIX}:sources:demo={int(demo)}"
    cached = _read_live_cache(redis_client, cache_key, LiveSourcesResponse)
    if cached is not None:
        return cached
    rows = session.scalars(
        select(SourceHealth).where(SourceHealth.family == "live").order_by(SourceHealth.source)
    ).all()
    response = LiveSourcesResponse(
        items=[
            LiveSourceItem(
                source=row.source,
                name=row.display_name,
                state=calculate_source_state(row, now),
                state_label=(
                    "Not checked yet"
                    if row.last_attempt_at is None
                    else calculate_source_state(row, now)
                ),
                last_attempt_at=row.last_attempt_at,
                last_updated=row.last_success_at,
                data_published_at=row.source_last_updated_at,
                age_seconds=(
                    max(0, int((now - row.last_success_at).total_seconds()))
                    if row.last_success_at is not None
                    else None
                ),
                attribution=row.attribution_text,
                licence=row.licence,
            )
            for row in rows
        ],
        demo_data=demo,
    )
    _write_live_cache(redis_client, cache_key, response)
    return response


@router.get("/hotspots", response_model=LiveHotspotsResponse)
def get_hotspots(
    session: Annotated[Session, Depends(get_db)],
    settings: Annotated[Settings, Depends(get_settings)],
    redis_client: Annotated[Redis, Depends(get_redis)],
    window: Literal["15m", "1h", "24h"] = Query(default="1h"),
) -> LiveHotspotsResponse:
    """Return one target-country point with mean source values for the selected window."""
    demo = _demo_active(session, settings)
    cache_key = f"{LIVE_RESPONSE_CACHE_PREFIX}:hotspots:{window}:demo={int(demo)}"
    cached = _read_live_cache(redis_client, cache_key, LiveHotspotsResponse)
    if cached is not None:
        return cached
    aggregates = _aggregate(_load_observations(session, window, demo))
    items = [
        LiveHotspotItem(
            country=country,
            value=item.value,
            unit=item.unit,
            latest_at=item.latest_at,
            top_type=item.top_type,
        )
        for country, item in aggregates.items()
    ]
    items.sort(key=lambda item: (-item.value, item.country))
    units = {item.unit for item in items}
    unit = next(iter(units)) if len(units) == 1 else "mixed"
    response = LiveHotspotsResponse(
        window=window,
        unit=unit,
        legend=_legend(unit),
        items=items,
        demo_data=demo,
    )
    _write_live_cache(redis_client, cache_key, response)
    return response


@router.get("/hotspots/{country}", response_model=LiveCountryDetailResponse)
def get_country_hotspot(
    country: Annotated[str, ApiPath(pattern=COUNTRY_PATTERN.pattern)],
    session: Annotated[Session, Depends(get_db)],
    settings: Annotated[Settings, Depends(get_settings)],
    redis_client: Annotated[Redis, Depends(get_redis)],
    window: Literal["15m", "1h", "24h"] = Query(default="1h"),
) -> LiveCountryDetailResponse:
    """Return the selected country's aggregate breakdown and latest safe signals."""
    if not COUNTRY_PATTERN.fullmatch(country):
        raise HTTPException(
            status_code=400,
            detail={
                "error": {
                    "code": "invalid_parameter",
                    "message": "Country must be an ISO alpha-2 code.",
                }
            },
        )
    demo = _demo_active(session, settings)
    cache_key = f"{LIVE_RESPONSE_CACHE_PREFIX}:country:{country}:{window}:demo={int(demo)}"
    cached = _read_live_cache(redis_client, cache_key, LiveCountryDetailResponse)
    if cached is not None:
        return cached
    aggregate = _aggregate(_load_observations(session, window, demo, country)).get(country)
    now = datetime.now(UTC)
    signal_rows = session.scalars(
        select(LiveSignal)
        .where(
            LiveSignal.target_country == country,
            LiveSignal.source == "cloudflare_radar",
            LiveSignal.observed_at >= now - WINDOWS[window],
            _signal_scope(demo),
        )
        .order_by(LiveSignal.observed_at.desc(), LiveSignal.id.desc())
        .limit(5)
    ).all()
    health = {
        row.source: row
        for row in session.scalars(
            select(SourceHealth).where(SourceHealth.source.in_({row.source for row in signal_rows}))
        )
    }
    signals = [
        _signal_item(row, health[row.source], now) for row in signal_rows if row.source in health
    ]
    if aggregate is None:
        response = LiveCountryDetailResponse(
            country=country,
            value=0,
            unit="share_percent",
            latest_at=None,
            top_type=None,
            by_type=[],
            signals=signals,
            demo_data=demo,
        )
        _write_live_cache(redis_client, cache_key, response)
        return response
    response = LiveCountryDetailResponse(
        country=country,
        value=aggregate.value,
        unit=aggregate.unit,
        latest_at=aggregate.latest_at,
        top_type=aggregate.top_type,
        by_type=[
            {"type": item.type, "value": item.value, "unit": item.unit}
            for item in aggregate.by_type
        ],
        signals=signals,
        demo_data=demo,
    )
    _write_live_cache(redis_client, cache_key, response)
    return response


@router.get("/signals", response_model=LiveSignalsResponse)
def get_live_signals(
    session: Annotated[Session, Depends(get_db)],
    settings: Annotated[Settings, Depends(get_settings)],
    limit: Annotated[int, Query(ge=1, le=100)] = 10,
    source: Annotated[Literal["cloudflare_radar", "abusech"] | None, Query()] = None,
) -> LiveSignalsResponse:
    """Return recent signals with one representative per source and CVE links prioritized."""
    now = datetime.now(UTC)
    demo = _demo_active(session, settings)
    conditions = [_signal_scope(demo)]
    if source is not None:
        conditions.append(LiveSignal.source == source)
    recent = list(
        session.scalars(
            select(LiveSignal)
            .where(*conditions)
            .order_by(LiveSignal.observed_at.desc(), LiveSignal.id.desc())
            .limit(200)
        ).all()
    )
    source_names = [source] if source else ["cloudflare_radar", "abusech"]
    newest_by_source = [
        row
        for source_name in source_names
        if (
            row := session.scalar(
                select(LiveSignal)
                .where(*conditions, LiveSignal.source == source_name)
                .order_by(LiveSignal.observed_at.desc(), LiveSignal.id.desc())
                .limit(1)
            )
        )
        is not None
    ]
    representative_ids = {row.id for row in newest_by_source}
    newest_cve = [row for row in recent if row.cve_id is not None][:limit]
    candidates = {row.id: row for row in [*newest_by_source, *newest_cve, *recent]}
    rows = sorted(
        candidates.values(),
        key=lambda row: (
            0
            if row.source == "cloudflare_radar" and row.id in representative_ids
            else 1
            if row.id in representative_ids
            else 2
            if row.cve_id is not None
            else 3,
            -row.observed_at.timestamp(),
            -row.id,
        ),
    )[:limit]
    health = {
        row.source: row
        for row in session.scalars(
            select(SourceHealth).where(SourceHealth.source.in_({row.source for row in rows}))
        )
    }
    return LiveSignalsResponse(
        items=[_signal_item(row, health[row.source], now) for row in rows if row.source in health],
        demo_data=demo,
    )


def publish_live_event(
    redis_client: Redis,
    event: str,
    data: dict[str, object],
    event_id: int | None = None,
) -> None:
    """Publish a display-safe signal or source-state event to all API workers."""
    if event not in {"signal", "source_state"}:
        raise ValueError("Unsupported live event.")
    payload: dict[str, object] = {"event": event, "data": data}
    if event_id is not None:
        payload["id"] = event_id
    redis_client.publish(EVENT_CHANNEL, json.dumps(payload, separators=(",", ":")))


def _sse(event: str, data: dict[str, object], event_id: int | None = None) -> str:
    lines = []
    if event_id is not None:
        lines.append(f"id: {event_id}")
    lines.extend((f"event: {event}", f"data: {json.dumps(data, separators=(',', ':'))}", "", ""))
    return "\n".join(lines)


def _acquire_stream(redis_client: Redis, key: str, token: str, action: str, cap: int) -> bool:
    now = int(time.time())
    result = redis_client.eval(
        _SLOT_SCRIPT, 1, key, token, now, now + STREAM_TTL_SECONDS, cap, action
    )
    return bool(result)


def _parse_last_event_id(value: str | None) -> int | None:
    """Validate the numeric live-signal cursor used for reconnect replay."""
    if value is None:
        return None
    try:
        parsed = int(value)
        if parsed < 0:
            raise ValueError
        return parsed
    except ValueError as exc:
        raise HTTPException(
            status_code=400,
            detail={
                "error": {
                    "code": "invalid_parameter",
                    "message": "Invalid Last-Event-ID.",
                }
            },
        ) from exc


def _stream_events(
    redis_client: Redis,
    client_ip: str,
    token: str,
    last_id: int | None,
    demo_active: bool,
    stream_limit: int,
) -> Iterator[str]:
    """Replay recent signals then forward Redis events and heartbeat comments."""
    key = f"vulnwatch:live:streams:{client_ip}"
    try:
        with redis_client.pubsub() as pubsub:
            pubsub.subscribe(EVENT_CHANNEL)
            with SessionLocal() as session:
                now = datetime.now(UTC)
                source_rows = session.scalars(
                    select(SourceHealth).where(SourceHealth.family == "live")
                ).all()
                for source in source_rows:
                    state = calculate_source_state(source, now)
                    yield _sse(
                        "source_state",
                        {
                            "source": source.source,
                            "name": source.display_name,
                            "state": state,
                            "state_label": (
                                "Not checked yet" if source.last_attempt_at is None else state
                            ),
                            "last_updated": (
                                source.last_success_at.isoformat()
                                if source.last_success_at is not None
                                else None
                            ),
                            "attribution": source.attribution_text,
                        },
                    )
                if last_id is not None:
                    replay = session.scalars(
                        select(LiveSignal)
                        .where(LiveSignal.id > last_id, _signal_scope(demo_active))
                        .order_by(LiveSignal.id)
                        .limit(100)
                    ).all()
                    health = {
                        row.source: row
                        for row in session.scalars(
                            select(SourceHealth).where(
                                SourceHealth.source.in_({row.source for row in replay})
                            )
                        )
                    }
                    now = datetime.now(UTC)
                    for row in replay:
                        if row.source in health:
                            item = _signal_item(row, health[row.source], now).model_dump(
                                mode="json"
                            )
                            yield _sse("signal", item, row.id)
                while True:
                    message = pubsub.get_message(ignore_subscribe_messages=True, timeout=15)
                    _acquire_stream(redis_client, key, token, "refresh", stream_limit)
                    if message and message.get("data"):
                        try:
                            payload = json.loads(message["data"])
                            event = payload["event"]
                            if event in {"signal", "source_state"}:
                                event_id = payload.get("id")
                                yield _sse(
                                    event,
                                    payload["data"],
                                    int(event_id) if event_id is not None else None,
                                )
                        except (TypeError, ValueError, KeyError, json.JSONDecodeError):
                            continue
                    else:
                        yield ": heartbeat\n\n"
    finally:
        try:
            _acquire_stream(redis_client, key, token, "release", stream_limit)
        except RedisError:
            pass


@stream_router.get("/stream")
def live_stream(
    request: Request,
    redis_client: Annotated[Redis, Depends(get_redis)],
    session: Annotated[Session, Depends(get_db)],
    settings: Annotated[Settings, Depends(get_settings)],
    last_event_id: Annotated[str | None, Header(alias="Last-Event-ID")] = None,
) -> StreamingResponse:
    """Stream Redis pub/sub events; use a Redis lease for per-client connection caps."""
    client_ip = request.client.host if request.client is not None else "unknown"
    parsed_id = _parse_last_event_id(last_event_id)
    key = f"vulnwatch:live:streams:{client_ip}"
    token = uuid4().hex
    try:
        acquired = _acquire_stream(redis_client, key, token, "acquire", settings.live_stream_limit)
    except RedisError as exc:
        raise HTTPException(
            status_code=503,
            detail={"error": {"code": "redis_unavailable", "message": "Live stream unavailable."}},
        ) from exc
    if not acquired:
        raise HTTPException(
            status_code=429,
            detail={
                "error": {
                    "code": "stream_limit",
                    "message": "Too many live streams for this client.",
                }
            },
            headers={"Retry-After": "15"},
        )
    demo = _demo_active(session, settings)

    def generate() -> Iterator[str]:
        yield from _stream_events(
            redis_client, client_ip, token, parsed_id, demo, settings.live_stream_limit
        )

    return StreamingResponse(
        generate(),
        media_type="text/event-stream",
        headers={
            "Cache-Control": "no-cache, no-transform",
            "X-Accel-Buffering": "no",
        },
    )
