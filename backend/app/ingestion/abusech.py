"""Ingest display-safe indicator signals from URLhaus and ThreatFox."""

from __future__ import annotations

import re
from dataclasses import asdict, dataclass
from datetime import UTC, datetime
from typing import Any, NoReturn

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.core.config import get_runtime_settings
from app.ingestion.base import BaseIngester, SourceFetchError
from app.models import Cve, LiveSignal, SourceRecord

SOURCE = "abusech"
URLHAUS_URL = "https://urlhaus-api.abuse.ch/v1/urls/recent/limit/1000/"
THREATFOX_URL = "https://threatfox-api.abuse.ch/api/v1/"
_CVE_TAG = re.compile(r"^CVE-\d{4}-\d{4,}$", re.IGNORECASE)


@dataclass(slots=True)
class AbuseChStats:
    """Safe run counters; never includes indicator values."""

    urlhaus_fetched: int = 0
    urlhaus_new: int = 0
    urlhaus_changed: int = 0
    urlhaus_unchanged: int = 0
    threatfox_fetched: int = 0
    threatfox_new: int = 0
    threatfox_changed: int = 0
    threatfox_unchanged: int = 0
    signals_created: int = 0
    urlhaus_error: str | None = None
    threatfox_error: str | None = None


class AbuseChIngester(BaseIngester):
    """Fetch URLhaus and ThreatFox independently and retain raw data internally."""

    def __init__(self, session: Session, **kwargs: Any) -> None:
        super().__init__(session, SOURCE, request_interval_seconds=1.0, **kwargs)
        self.auth_key = get_runtime_settings().abusech_auth_key
        self._auth_header: dict[str, str] = {}
        self.abusech_stats = AbuseChStats()
        self._latest_published: datetime | None = None

    def run(self) -> AbuseChStats:
        """Run both feeds; one feed's failure does not block the other."""
        auth_key = self.auth_key
        if not auth_key:
            raise SourceFetchError("abuse.ch Auth-Key is not configured.")
        self._auth_header = {"Auth-Key": auth_key}

        for name, fetcher in (
            ("urlhaus", self._fetch_urlhaus),
            ("threatfox", self._fetch_threatfox),
        ):
            try:
                fetcher()
            except SourceFetchError as exc:
                setattr(self.abusech_stats, f"{name}_error", type(exc).__name__)

        if self.abusech_stats.urlhaus_error and self.abusech_stats.threatfox_error:
            raise SourceFetchError("Both abuse.ch feeds failed.")

        self.mark_success(self._latest_published)
        return self.abusech_stats

    def _fetch_urlhaus(self) -> None:
        payload = self.fetch_json(
            URLHAUS_URL, headers=self._auth_header
        )
        rows = payload.get("urls")
        if payload.get("query_status") not in {"ok", "no_results"} or not isinstance(
            rows, list
        ):
            self._invalid_response("URLhaus")
        for item in rows:
            if not isinstance(item, dict):
                continue
            self.abusech_stats.urlhaus_fetched += 1
            self._store_indicator("urlhaus", item)

    def _fetch_threatfox(self) -> None:
        payload = self.fetch_json(
            THREATFOX_URL,
            method="POST",
            json_body={"query": "get_iocs", "days": 1},
            headers=self._auth_header,
        )
        rows = payload.get("data", [])
        if payload.get("query_status") not in {"ok", "no_result"} or not isinstance(
            rows, list
        ):
            self._invalid_response("ThreatFox")
        for item in rows:
            if not isinstance(item, dict):
                continue
            self.abusech_stats.threatfox_fetched += 1
            self._store_indicator("threatfox", item)

    def _invalid_response(self, source_name: str) -> NoReturn:
        self._mark_failure(200, "InvalidPayload")
        raise SourceFetchError(f"{source_name} returned an invalid response.")

    def _store_indicator(self, provider: str, item: dict[str, Any]) -> None:
        raw_id = item.get("id")
        if not isinstance(raw_id, (str, int)) or not str(raw_id).isdigit():
            return
        external_id = f"{provider}:{raw_id}"
        source_date = item.get("date_added") or item.get("first_seen")
        published_at = _parse_source_date(source_date)
        if published_at and (
            self._latest_published is None or published_at > self._latest_published
        ):
            self._latest_published = published_at

        prior = self.session.scalar(
            select(SourceRecord).where(
                SourceRecord.source == SOURCE,
                SourceRecord.external_id == external_id,
                SourceRecord.is_current.is_(True),
            )
        )
        # ThreatFox's country field describes the indicator host, not a target.
        # Do not persist geographic origin metadata under the project hard rule.
        stored_item = {
            key: value for key, value in item.items() if key not in {"country", "country_code"}
        }
        digest = self.content_hash(stored_item)
        prefix = "urlhaus" if provider == "urlhaus" else "threatfox"
        new_key = f"{prefix}_new"
        changed_key = f"{prefix}_changed"
        unchanged_key = f"{prefix}_unchanged"
        if prior is not None and prior.content_hash == digest:
            setattr(
                self.abusech_stats,
                unchanged_key,
                getattr(self.abusech_stats, unchanged_key) + 1,
            )
            return
        historical = self.session.scalar(
            select(SourceRecord).where(
                SourceRecord.source == SOURCE,
                SourceRecord.external_id == external_id,
                SourceRecord.content_hash == digest,
            )
        )
        if prior is None and historical is None:
            setattr(self.abusech_stats, new_key, getattr(self.abusech_stats, new_key) + 1)
        else:
            if prior is not None:
                prior.is_current = False
                self.session.flush()
            setattr(
                self.abusech_stats,
                changed_key,
                getattr(self.abusech_stats, changed_key) + 1,
            )
        if historical is not None:
            historical.is_current = True
            historical.fetched_at = datetime.now(UTC)
            historical.source_modified_at = published_at
        else:
            self.session.add(
                SourceRecord(
                    source=SOURCE,
                    family="live",
                    external_id=external_id,
                    cve_id=None,
                    payload=stored_item,
                    content_hash=digest,
                    source_modified_at=published_at,
                    fetched_at=datetime.now(UTC),
                    is_current=True,
                )
            )
        self._create_signal(provider, str(raw_id), item, published_at)

    def _create_signal(
        self, provider: str, source_id: str, item: dict[str, Any], published_at: datetime | None
    ) -> None:
        signal_id = f"{provider}:{source_id}"
        if self.session.scalar(
            select(LiveSignal.id).where(
                LiveSignal.source == SOURCE, LiveSignal.external_id == signal_id
            )
        ) is not None:
            return

        cve_id = _linked_cve(self.session, item.get("tags"))
        is_c2 = provider == "threatfox" and "botnet_cc" in str(
            item.get("threat_type", "")
        ).lower()
        signal_type = "c2_indicator" if is_c2 else "malware_indicator"
        title = (
            "A command-and-control indicator was reported"
            if is_c2
            else "A malware distribution indicator was reported"
        )
        reference = (
            f"https://urlhaus.abuse.ch/url/{source_id}/"
            if provider == "urlhaus"
            else f"https://threatfox.abuse.ch/ioc/{source_id}/"
        )
        self.session.add(
            LiveSignal(
                source=SOURCE,
                external_id=signal_id,
                signal_type=signal_type,
                title=title,
                target_country=None,
                cve_id=cve_id,
                reference_url=reference,
                observed_at=published_at or datetime.now(UTC),
                fetched_at=datetime.now(UTC),
            )
        )
        self.abusech_stats.signals_created += 1


def _linked_cve(session: Session, tags: object) -> str | None:
    if not isinstance(tags, list):
        return None
    for tag in tags:
        if isinstance(tag, str) and _CVE_TAG.fullmatch(tag):
            normalized = tag.upper()
            if session.get(Cve, normalized) is not None:
                return normalized
    return None


def _parse_source_date(value: object) -> datetime | None:
    if not isinstance(value, str):
        return None
    try:
        parsed = datetime.strptime(value.removesuffix(" UTC"), "%Y-%m-%d %H:%M:%S")
    except ValueError:
        return None
    return parsed.replace(tzinfo=UTC)


def stats_json(stats: AbuseChStats) -> dict[str, int | str | None]:
    """Return counts and exception class names only, never raw feed content."""
    return asdict(stats)
