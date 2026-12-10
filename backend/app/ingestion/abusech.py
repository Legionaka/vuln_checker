"""Ingest display-safe indicator signals from URLhaus and ThreatFox."""

from __future__ import annotations

import re
from dataclasses import asdict, dataclass
from datetime import UTC, datetime, timedelta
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
        self._touched_buckets: set[tuple[str, str, datetime]] = set()
        self._linked_cves: set[str] = set()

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

        for provider, signal_type, bucket_start in sorted(self._touched_buckets):
            self._upsert_bucket_summary(provider, signal_type, bucket_start)
        for cve_id in sorted(self._linked_cves):
            self._upsert_cve_signal(cve_id)

        self.mark_success(self._latest_published)
        return self.abusech_stats

    def _fetch_urlhaus(self) -> None:
        payload = self.fetch_json(URLHAUS_URL, headers=self._auth_header)
        rows = payload.get("urls")
        if payload.get("query_status") not in {"ok", "no_results"} or not isinstance(rows, list):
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
        if payload.get("query_status") not in {"ok", "no_result"} or not isinstance(rows, list):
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
        observed = datetime.now(UTC)
        bucket = observed.replace(minute=(observed.minute // 15) * 15, second=0, microsecond=0)
        is_c2 = provider == "threatfox" and "botnet_cc" in str(item.get("threat_type", "")).lower()
        signal_type = "c2_indicator" if is_c2 else "malware_indicator"
        self._touched_buckets.add((provider, signal_type, bucket))
        self._linked_cves.update(_linked_cves(self.session, item.get("tags")))

    def _upsert_bucket_summary(
        self, provider: str, signal_type: str, bucket_start: datetime
    ) -> None:
        bucket_end = bucket_start + timedelta(minutes=15)
        records = self.session.scalars(
            select(SourceRecord).where(
                SourceRecord.source == SOURCE,
                SourceRecord.external_id.like(f"{provider}:%"),
                SourceRecord.is_current.is_(True),
                SourceRecord.fetched_at >= bucket_start,
                SourceRecord.fetched_at < bucket_end,
            )
        ).all()
        matching = [
            row
            for row in records
            if (
                row.external_id.startswith("threatfox:")
                and "botnet_cc" in str(row.payload.get("threat_type", "")).lower()
            )
            == (signal_type == "c2_indicator")
        ]
        if not matching:
            return
        provider_name = "URLhaus" if provider == "urlhaus" else "ThreatFox"
        families: dict[str, int] = {}
        for row in matching:
            payload = row.payload
            candidates = payload.get("malware_printable") or payload.get("malware")
            if isinstance(candidates, str):
                for family in candidates.split(","):
                    value = _safe_family(family)
                    if value:
                        families[value] = families.get(value, 0) + 1
        top_families = sorted(families.items(), key=lambda item: (-item[1], item[0]))[:3]
        family_text = (
            "; Most reported families: "
            + ", ".join(f"{name} ({count})" for name, count in top_families)
            if top_families
            else ""
        )
        category = (
            "command-and-control indicators"
            if signal_type == "c2_indicator"
            else ("malware distribution URLs" if provider == "urlhaus" else "malware indicators")
        )
        title = (
            f"{len(matching)} new {category} reported by {provider_name} "
            f"in the last 15 minutes{family_text}."
        )
        external_id = f"{provider}:{signal_type}:{bucket_start.isoformat()}"
        existing = self.session.scalar(
            select(LiveSignal).where(
                LiveSignal.source == SOURCE, LiveSignal.external_id == external_id
            )
        )
        if existing is None:
            self.session.add(
                LiveSignal(
                    source=SOURCE,
                    external_id=external_id,
                    signal_type=signal_type,
                    title=title,
                    target_country=None,
                    cve_id=None,
                    reference_url="https://urlhaus.abuse.ch/"
                    if provider == "urlhaus"
                    else "https://threatfox.abuse.ch/",
                    observed_at=bucket_start,
                    fetched_at=datetime.now(UTC),
                )
            )
            self.abusech_stats.signals_created += 1
        else:
            existing.title = title
            existing.fetched_at = datetime.now(UTC)
            existing.observed_at = bucket_start

    def _upsert_cve_signal(self, cve_id: str) -> None:
        day = datetime.now(UTC).date().isoformat()
        external_id = f"{SOURCE}:cve:{cve_id}:{day}"
        existing = self.session.scalar(
            select(LiveSignal).where(
                LiveSignal.source == SOURCE, LiveSignal.external_id == external_id
            )
        )
        if existing is None:
            self.session.add(
                LiveSignal(
                    source=SOURCE,
                    external_id=external_id,
                    signal_type="other",
                    title=f"{cve_id} was tagged in an abuse.ch report.",
                    target_country=None,
                    cve_id=cve_id,
                    reference_url="https://abuse.ch/",
                    observed_at=datetime.now(UTC),
                    fetched_at=datetime.now(UTC),
                )
            )
            self.abusech_stats.signals_created += 1
        else:
            existing.fetched_at = datetime.now(UTC)


def _safe_family(value: str) -> str | None:
    name = " ".join(value.split()).strip(" .,:;-")
    if not name or len(name) > 60 or _RAW_VALUE.search(name):
        return None
    return name


_RAW_VALUE = re.compile(
    r"https?://|(?:\b\d{1,3}\.){3}\d{1,3}\b|\b(?:[A-Za-z0-9-]+\.)+[A-Za-z]{2,}\b|"
    r"\b[0-9a-fA-F]{32,}\b|\b(?:[0-9a-fA-F]{0,4}:){2,7}[0-9a-fA-F]{0,4}\b"
)


def _linked_cves(session: Session, tags: object) -> set[str]:
    linked: set[str] = set()
    if not isinstance(tags, list):
        return linked
    for tag in tags:
        if isinstance(tag, str) and _CVE_TAG.fullmatch(tag):
            normalized = tag.upper()
            if session.get(Cve, normalized) is not None:
                linked.add(normalized)
    return linked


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
