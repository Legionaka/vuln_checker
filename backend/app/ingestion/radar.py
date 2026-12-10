"""Ingest Cloudflare Radar's country-level target attack aggregates."""

from __future__ import annotations

import math
from dataclasses import asdict, dataclass
from datetime import UTC, datetime, timedelta
from typing import Any

import httpx
from sqlalchemy import func, select
from sqlalchemy.dialects.postgresql import insert
from sqlalchemy.orm import Session

from app.core.config import get_runtime_settings
from app.ingestion.base import BaseIngester, SourceFetchError
from app.ingestion.source_state import calculate_source_state
from app.models import AttackObservation, LiveSignal, SourceHealth, SourceRecord

SOURCE = "cloudflare_radar"
BASE_URL = "https://api.cloudflare.com/client/v4/radar/attacks"
RADAR_REFERENCE = "https://radar.cloudflare.com/attacks"
BUCKET_SECONDS = 900
REQUEST_INTERVAL_SECONDS = 1.0
ENDPOINTS = {
    "network_layer": f"{BASE_URL}/layer3/top/locations/target",
    "application_layer": f"{BASE_URL}/layer7/top/locations/target",
}
LAYER_LABELS = {
    "network_layer": "Network-layer",
    "application_layer": "Application-layer",
}


@dataclass(slots=True)
class RadarStats:
    """Sanitized counts from one Radar sync run."""

    requests: int = 0
    buckets: int = 0
    observations_new: int = 0
    observations_changed: int = 0
    observations_unchanged: int = 0
    source_records_new: int = 0
    source_records_changed: int = 0
    source_records_unchanged: int = 0
    source_error_records: int = 0
    buckets_with_invalid_values: int = 0
    signals_created: int = 0


class RadarIngester(BaseIngester):
    """Fetch bounded 15-minute target-location windows and persist aggregates."""

    def __init__(
        self,
        session: Session,
        *,
        client: httpx.Client | None = None,
        sleeper: Any = None,
        initial_lookback_hours: int | None = None,
        max_buckets: int | None = None,
    ) -> None:
        kwargs: dict[str, Any] = {"request_interval_seconds": REQUEST_INTERVAL_SECONDS}
        if sleeper is not None:
            kwargs["sleeper"] = sleeper
        if client is not None:
            kwargs["client"] = client
        super().__init__(session, SOURCE, **kwargs)
        settings = get_runtime_settings()
        self.api_token = settings.cloudflare_api_token
        self.initial_lookback_hours = (
            initial_lookback_hours or settings.radar_initial_lookback_hours
        )
        self.max_buckets = max_buckets or settings.radar_max_buckets_per_run
        self.change_threshold = settings.radar_significant_change_percent
        self.radar_stats = RadarStats()

    def run(self) -> RadarStats:
        """Fetch complete windows, upsert their data, and refresh source health."""
        if not self.api_token:
            raise SourceFetchError("Cloudflare Radar API token is not configured.")

        now = datetime.now(UTC)
        end = _floor_bucket(now)
        history_start = _floor_bucket(
            end - timedelta(hours=self.initial_lookback_hours)
        )
        required_buckets = int(
            self.initial_lookback_hours * 3600 / BUCKET_SECONDS
        )
        known_buckets = self._known_buckets()
        covered_buckets = sum(
            all(
                history_start + timedelta(seconds=BUCKET_SECONDS * offset)
                in known_buckets[attack_type]
                for attack_type in ENDPOINTS
            )
            for offset in range(required_buckets)
        )
        backfill = covered_buckets < required_buckets
        cursor = history_start if backfill else self._next_bucket(end)
        windows: list[tuple[datetime, datetime, dict[str, dict[str, Any]]]] = []
        partial_errors = 0
        latest_source_update: datetime | None = None
        processed = 0

        while cursor < end and processed < self.max_buckets:
            if backfill and all(
                cursor in known_buckets[attack_type] for attack_type in ENDPOINTS
            ):
                cursor += timedelta(seconds=BUCKET_SECONDS)
                continue
            bucket_end = cursor + timedelta(seconds=BUCKET_SECONDS)
            payloads: dict[str, dict[str, Any]] = {}
            bucket_invalid = False
            for attack_type, url in ENDPOINTS.items():
                payload = self.fetch_json(
                    url,
                    params={
                        "dateStart": cursor.isoformat().replace("+00:00", "Z"),
                        "dateEnd": bucket_end.isoformat().replace("+00:00", "Z"),
                        "format": "JSON",
                    },
                    headers={"Authorization": f"Bearer {self.api_token}"},
                    allow_error_statuses={400},
                )
                self.radar_stats.requests += 1
                result = payload.get("result")
                if (
                    payload.get("success") is False
                    and _has_non_finite_value_error(payload)
                ):
                    self._store_source_error(attack_type, cursor, payload)
                    self.radar_stats.source_error_records += 1
                    self.radar_stats.buckets_with_invalid_values += 1
                    partial_errors += 1
                    for received_type, received_payload in payloads.items():
                        self._store_response(received_type, cursor, received_payload, now)
                        known_buckets[received_type].add(cursor)
                    bucket_invalid = True
                    break
                if payload.get("success") is not True or not isinstance(result, dict):
                    raise SourceFetchError("Cloudflare Radar returned an invalid response.")
                countries = result.get("top_0", [])
                if not isinstance(countries, list):
                    raise SourceFetchError("Cloudflare Radar returned an invalid target list.")
                payloads[attack_type] = payload
                source_updated = _parse_datetime(result.get("meta", {}).get("lastUpdated"))
                if source_updated and (
                    latest_source_update is None or source_updated > latest_source_update
                ):
                    latest_source_update = source_updated
            if bucket_invalid:
                cursor = bucket_end
                processed += 1
                continue
            windows.append((cursor, bucket_end, payloads))
            for attack_type in ENDPOINTS:
                known_buckets[attack_type].add(cursor)
            cursor = bucket_end
            processed += 1

        if not windows and not partial_errors:
            return self.radar_stats

        fetched_at = datetime.now(UTC)
        for bucket_start, bucket_end, payloads in windows:
            self.radar_stats.buckets += 1
            for attack_type, payload in payloads.items():
                self._store_response(attack_type, bucket_start, payload, fetched_at)
                self._store_observations(attack_type, bucket_start, bucket_end, payload, fetched_at)

        health = self.session.get(SourceHealth, SOURCE)
        if health is None:
            raise SourceFetchError("Cloudflare Radar source health row is missing.")
        health.last_attempt_at = fetched_at
        if windows:
            health.last_success_at = fetched_at
        if latest_source_update is not None:
            health.source_last_updated_at = latest_source_update
        health.last_http_status = 400 if partial_errors else 200
        health.consecutive_failures = 0 if windows else health.consecutive_failures + 1
        health.last_error = (
            f"Partial Radar sync: {partial_errors} bucket(s) had non-finite values"
            if partial_errors
            else None
        )
        if partial_errors:
            health.last_failure_at = fetched_at
            health.last_failure_reason = "HTTP 400: non-finite source value"
        health.state = calculate_source_state(health, fetched_at)
        self.session.commit()
        return self.radar_stats

    def _store_source_error(
        self, attack_type: str, bucket_start: datetime, payload: dict[str, Any]
    ) -> None:
        """Retain a source's malformed aggregate response without treating it as data."""
        external_id = f"radar_error:{attack_type}:{bucket_start.isoformat()}"
        content_hash = self.content_hash(payload)
        exists = self.session.scalar(
            select(SourceRecord.id).where(
                SourceRecord.source == SOURCE,
                SourceRecord.external_id == external_id,
                SourceRecord.content_hash == content_hash,
            )
        )
        if exists is None:
            self.session.add(
                SourceRecord(
                    source=SOURCE,
                    family="live",
                    external_id=external_id,
                    cve_id=None,
                    payload=payload,
                    content_hash=content_hash,
                    fetched_at=datetime.now(UTC),
                    is_current=False,
                )
            )

    def _known_buckets(self) -> dict[str, set[datetime]]:
        """Return current stored bucket starts by attack layer."""
        known: dict[str, set[datetime]] = {}
        for attack_type in ENDPOINTS:
            external_ids = self.session.scalars(
                select(SourceRecord.external_id).where(
                    SourceRecord.source == SOURCE,
                    SourceRecord.is_current.is_(True),
                    SourceRecord.external_id.like(f"radar:{attack_type}:%"),
                )
            ).all()
            known[attack_type] = {
                bucket
                for external_id in external_ids
                if (bucket := _parse_external_bucket(external_id))
                != datetime.min.replace(tzinfo=UTC)
            }
        return known

    def _next_bucket(self, end: datetime) -> datetime:
        maxima: list[str | None] = []
        for attack_type in ENDPOINTS:
            maxima.append(
                self.session.scalar(
                    select(func.max(SourceRecord.external_id)).where(
                        SourceRecord.source == SOURCE,
                        SourceRecord.is_current.is_(True),
                        SourceRecord.external_id.like(f"radar:{attack_type}:%"),
                    )
                )
            )
        known = [_parse_external_bucket(value) for value in maxima if value]
        if len(known) == len(ENDPOINTS):
            return min(known) + timedelta(seconds=BUCKET_SECONDS)
        from_setting = end - timedelta(hours=self.initial_lookback_hours)
        return _floor_bucket(from_setting)

    def _store_response(
        self,
        attack_type: str,
        bucket_start: datetime,
        payload: dict[str, Any],
        fetched_at: datetime,
    ) -> None:
        external_id = f"radar:{attack_type}:{bucket_start.isoformat()}"
        content_hash = self.content_hash(payload)
        current = self.session.scalar(
            select(SourceRecord).where(
                SourceRecord.source == SOURCE,
                SourceRecord.external_id == external_id,
                SourceRecord.is_current.is_(True),
            )
        )
        if current is not None and current.content_hash == content_hash:
            self.radar_stats.source_records_unchanged += 1
            return
        historical = self.session.scalar(
            select(SourceRecord).where(
                SourceRecord.source == SOURCE,
                SourceRecord.external_id == external_id,
                SourceRecord.content_hash == content_hash,
            )
        )
        if current is not None or historical is not None:
            if current is not None:
                current.is_current = False
                self.session.flush()
            self.radar_stats.source_records_changed += 1
        else:
            self.radar_stats.source_records_new += 1
        result = payload.get("result", {})
        if historical is not None:
            historical.is_current = True
            historical.fetched_at = fetched_at
            historical.source_modified_at = _parse_datetime(
                result.get("meta", {}).get("lastUpdated")
            )
        else:
            self.session.add(
                SourceRecord(
                    source=SOURCE,
                    family="live",
                    external_id=external_id,
                    cve_id=None,
                    payload=payload,
                    content_hash=content_hash,
                    source_modified_at=_parse_datetime(result.get("meta", {}).get("lastUpdated")),
                    fetched_at=fetched_at,
                    is_current=True,
                )
            )

    def _store_observations(
        self,
        attack_type: str,
        bucket_start: datetime,
        bucket_end: datetime,
        payload: dict[str, Any],
        fetched_at: datetime,
    ) -> None:
        countries = payload.get("result", {}).get("top_0", [])
        for item in countries:
            if not isinstance(item, dict):
                continue
            country = item.get("targetCountryAlpha2")
            country_name = item.get("targetCountryName")
            raw_value = item.get("value")
            if not isinstance(raw_value, (str, int, float)):
                continue
            try:
                value = float(raw_value)
            except (TypeError, ValueError):
                continue
            if (
                not isinstance(country, str)
                or len(country) != 2
                or not country.isalpha()
                or not math.isfinite(value)
            ):
                continue
            if value < 0 or value > 100:
                continue
            country = country.upper()
            prior = self.session.scalar(
                select(AttackObservation)
                .where(
                    AttackObservation.source == SOURCE,
                    AttackObservation.attack_type == attack_type,
                    AttackObservation.target_country == country,
                    AttackObservation.bucket_start
                    == bucket_start - timedelta(seconds=BUCKET_SECONDS),
                    AttackObservation.bucket_seconds == BUCKET_SECONDS,
                )
            )
            statement = insert(AttackObservation).values(
                source=SOURCE,
                attack_type=attack_type,
                target_country=country,
                bucket_start=bucket_start,
                bucket_seconds=BUCKET_SECONDS,
                value=value,
                unit="share_percent",
                observed_at=bucket_end,
                fetched_at=fetched_at,
            )
            existing_bucket = self.session.scalar(
                select(AttackObservation).where(
                    AttackObservation.source == SOURCE,
                    AttackObservation.attack_type == attack_type,
                    AttackObservation.target_country == country,
                    AttackObservation.bucket_start == bucket_start,
                    AttackObservation.bucket_seconds == BUCKET_SECONDS,
                )
            )
            self.session.execute(
                statement.on_conflict_do_update(
                    index_elements=[
                        AttackObservation.source,
                        AttackObservation.attack_type,
                        AttackObservation.target_country,
                        AttackObservation.bucket_start,
                        AttackObservation.bucket_seconds,
                    ],
                    set_={
                        "value": statement.excluded.value,
                        "observed_at": statement.excluded.observed_at,
                        "fetched_at": statement.excluded.fetched_at,
                    },
                ).returning(AttackObservation.id)
            )
            if existing_bucket is None:
                self.radar_stats.observations_new += 1
            elif existing_bucket.value == value:
                self.radar_stats.observations_unchanged += 1
            else:
                self.radar_stats.observations_changed += 1
            if prior is not None and abs(value - prior.value) >= self.change_threshold:
                title = (
                    f"{LAYER_LABELS[attack_type]} attack traffic toward {country_name or country} "
                    f"rose to {value:g} percent of observed attack traffic"
                    if value > prior.value
                    else (
                        f"{LAYER_LABELS[attack_type]} attack traffic toward "
                        f"{country_name or country} fell to {value:g} percent of "
                        "observed attack traffic"
                    )
                )
                self._store_signal(
                    attack_type, country, bucket_start, title, bucket_end, fetched_at
                )

    def _store_signal(
        self,
        attack_type: str,
        country: str,
        bucket_start: datetime,
        title: str,
        observed_at: datetime,
        fetched_at: datetime,
    ) -> None:
        existing_id = f"radar:{attack_type}:{country}:{bucket_start.isoformat()}"
        if self.session.scalar(
            select(LiveSignal.id).where(
                LiveSignal.source == SOURCE, LiveSignal.external_id == existing_id
            )
        ) is not None:
            return
        latest_title = self.session.scalar(
            select(LiveSignal.title)
            .where(LiveSignal.source == SOURCE)
            .order_by(LiveSignal.observed_at.desc(), LiveSignal.id.desc())
            .limit(1)
        )
        if latest_title == title:
            return
        self.session.add(
            LiveSignal(
                source=SOURCE,
                external_id=existing_id,
                signal_type="traffic_change",
                title=title,
                target_country=country,
                cve_id=None,
                reference_url=RADAR_REFERENCE,
                observed_at=observed_at,
                fetched_at=fetched_at,
            )
        )
        self.radar_stats.signals_created += 1


def _floor_bucket(value: datetime) -> datetime:
    """Round a UTC timestamp down to the start of its 15-minute bucket."""
    normalized = value.astimezone(UTC)
    return normalized.replace(minute=normalized.minute // 15 * 15, second=0, microsecond=0)


def _parse_datetime(value: object) -> datetime | None:
    if not isinstance(value, str):
        return None
    try:
        parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError:
        return None
    return parsed.astimezone(UTC)


def _parse_external_bucket(value: str) -> datetime:
    return _parse_datetime(value.split(":", 2)[2]) or datetime.min.replace(tzinfo=UTC)


def _has_non_finite_value_error(payload: dict[str, Any]) -> bool:
    """Recognize Cloudflare's GraphQL serialization failure for infinite values."""
    errors = payload.get("errors")
    if not isinstance(errors, list) or not errors:
        return False
    return any(
        isinstance(error, dict)
        and error.get("message") == "String cannot represent value: inf"
        for error in errors
    )


def stats_json(stats: RadarStats) -> dict[str, int]:
    """Serialize counts without source payloads, credentials or error details."""
    return asdict(stats)
