"""Shared HTTP fetching, source health, and hash-based record history."""

from __future__ import annotations

import hashlib
import json
import logging
import re
import time
from collections.abc import Callable
from dataclasses import dataclass, field
from datetime import UTC, date, datetime
from email.utils import parsedate_to_datetime
from typing import Any, cast

import httpx
from sqlalchemy import select, update
from sqlalchemy.dialects.postgresql import insert
from sqlalchemy.orm import Session
from sqlalchemy.orm.session import SessionTransaction

from app.core.config import get_settings
from app.ingestion.source_state import calculate_source_state
from app.models import Cve, SourceHealth, SourceRecord

logger = logging.getLogger(__name__)


class SourceFetchError(RuntimeError):
    """A source could not be fetched or did not return valid JSON."""


@dataclass(slots=True)
class IngestionStats:
    """Record-level counters exposed to manual ingestion smoke reports."""

    records_fetched: int = 0
    new_records: int = 0
    changed_records: int = 0
    unchanged_records: int = 0
    cves_created: int = 0
    kept_records: int = 0
    withdrawn_records: int = 0
    skipped_reasons: dict[str, int] = field(default_factory=dict)

    def skip(self, reason: str) -> None:
        """Count records intentionally excluded by a source-specific policy."""

        self.skipped_reasons[reason] = self.skipped_reasons.get(reason, 0) + 1


class BaseIngester:
    """Common HTTP and persistence behaviour for one data source."""

    max_attempts = 4
    retryable_statuses = {403, 429}

    def __init__(
        self,
        session: Session,
        source: str,
        *,
        client: httpx.Client | None = None,
        request_interval_seconds: float = 0,
        sleeper: Callable[[float], None] = time.sleep,
        track_source_health: bool = True,
    ) -> None:
        self.session = session
        self.source = source
        self.settings = get_settings()
        self.request_interval_seconds = request_interval_seconds
        self.sleeper = sleeper
        self.track_source_health = track_source_health
        self._last_request_at: float | None = None
        self._run_transaction: SessionTransaction | None = None
        self._owns_client = client is None
        self.client = client or httpx.Client(timeout=httpx.Timeout(30.0))
        self.stats = IngestionStats()

    def close(self) -> None:
        """Close a client created by this ingester."""

        if self._owns_client:
            self.client.close()

    def _wait_for_rate_limit(self) -> None:
        if self._last_request_at is None or self.request_interval_seconds <= 0:
            return
        elapsed = time.monotonic() - self._last_request_at
        delay = self.request_interval_seconds - elapsed
        if delay > 0:
            self.sleeper(delay)

    def _mark_attempt(self) -> None:
        if not self.track_source_health:
            return
        if self._run_transaction is None or not self._run_transaction.is_active:
            self._run_transaction = self.session.begin_nested()
        now = datetime.now(UTC)
        result = self.session.execute(
            update(SourceHealth)
            .where(SourceHealth.source == self.source)
            .values(last_attempt_at=now)
            .returning(SourceHealth.source)
        ).scalar_one_or_none()
        if result is None:
            self.rollback_run()
            raise SourceFetchError(f"Source health row is missing for {self.source}.")
        self.session.flush()

    def _mark_failure(self, status_code: int | None, error_type: str) -> None:
        self.rollback_run()
        if not self.track_source_health:
            logger.warning("Enrichment fetch failed for %s (%s)", self.source, error_type)
            return
        health = self.session.execute(
            select(SourceHealth).where(SourceHealth.source == self.source)
        ).scalar_one_or_none()
        if health is None:
            logger.error("Source health row is missing for %s", self.source)
            return
        now = datetime.now(UTC)
        health.last_attempt_at = now
        health.last_http_status = status_code
        health.consecutive_failures += 1
        health.last_failure_at = now
        health.last_failure_reason = (
            f"HTTP {status_code}"
            if status_code is not None and status_code >= 400
            else (error_type if error_type.isidentifier() else "SourceFetchError")
        )
        health.last_error = (
            error_type
            if error_type.startswith("HTTP ")
            else (
                f"HTTP {status_code}"
                if status_code is not None
                else f"Network or response error ({error_type})"
            )
        )
        health.state = calculate_source_state(health, now)
        self.session.commit()
        logger.warning("Ingestion fetch failed for %s (%s)", self.source, health.last_error)

    def mark_success(self, source_updated_at: datetime | None = None) -> None:
        """Record a successful run and calculate its visible feed state."""

        if not self.track_source_health:
            return
        now = datetime.now(UTC)
        health = self.session.execute(
            select(SourceHealth).where(SourceHealth.source == self.source)
        ).scalar_one_or_none()
        if health is None:
            raise SourceFetchError(f"Source health row is missing for {self.source}.")
        health.last_attempt_at = now
        health.last_success_at = now
        if source_updated_at is not None:
            health.source_last_updated_at = source_updated_at
        health.last_http_status = 200
        health.consecutive_failures = 0
        health.last_error = None
        health.state = calculate_source_state(health, now)
        self.session.commit()

    def rollback_run(self) -> None:
        """Roll back only this ingester's savepoint, preserving caller work."""

        if self._run_transaction is not None and self._run_transaction.is_active:
            self._run_transaction.rollback()

    def fetch_response(
        self,
        url: str,
        *,
        method: str = "GET",
        params: dict[str, str | int] | None = None,
        data: dict[str, str | int] | None = None,
        json_body: dict[str, object] | None = None,
        headers: dict[str, str] | None = None,
        api_key: str | None = None,
        allow_error_statuses: set[int] | None = None,
    ) -> httpx.Response:
        """GET a response with a descriptive User-Agent and bounded retry."""

        request_headers = {"User-Agent": self.settings.user_agent}
        if headers:
            request_headers.update(headers)
        if api_key:
            request_headers["apiKey"] = api_key

        for attempt in range(self.max_attempts):
            self._wait_for_rate_limit()
            self._last_request_at = time.monotonic()
            self._mark_attempt()
            try:
                response = self.client.request(
                    method,
                    url,
                    params=params,
                    data=data,
                    json=json_body,
                    headers=request_headers,
                )
            except httpx.RequestError as exc:
                if attempt + 1 < self.max_attempts:
                    self._mark_failure(None, type(exc).__name__)
                    self.sleeper(min(2**attempt, 30))
                    continue
                self._mark_failure(None, type(exc).__name__)
                raise SourceFetchError(f"Request failed for source {self.source}.") from exc

            if response.status_code in self.retryable_statuses or response.status_code >= 500:
                if attempt + 1 < self.max_attempts:
                    self._mark_failure(response.status_code, "HTTPStatusError")
                    self.sleeper(self._retry_delay(response, attempt))
                    continue
                self._mark_failure(response.status_code, "HTTPStatusError")
                raise SourceFetchError(
                    f"Source {self.source} returned HTTP {response.status_code}."
                )

            if response.is_error and response.status_code not in (allow_error_statuses or set()):
                self._mark_failure(response.status_code, "HTTPStatusError")
                raise SourceFetchError(
                    f"Source {self.source} returned HTTP {response.status_code}."
                )

            return response

        raise AssertionError("Retry loop exited without a result")

    @staticmethod
    def _retry_delay(response: httpx.Response, attempt: int) -> float:
        """Honor source-provided retry timing, then fall back to bounded backoff."""

        retry_after = cast(str | None, response.headers.get("Retry-After"))
        if retry_after:
            try:
                return min(max(float(str(retry_after)), 0), 300)
            except ValueError:
                retry_date = parse_datetime(retry_after)
                if retry_date is not None:
                    return min(max((retry_date - datetime.now(UTC)).total_seconds(), 0), 300)
        reset_at = cast(str | None, response.headers.get("X-RateLimit-Reset"))
        if reset_at:
            try:
                delay = float(reset_at) - time.time()
                return max(0.0, min(delay, 300.0))
            except ValueError:
                pass
        rate_limit = cast(str | None, response.headers.get("Ratelimit"))
        if rate_limit:
            reset_match = re.search(r"(?:^|[;,])\s*t=(\d+)", rate_limit)
            if reset_match is not None:
                return float(min(int(reset_match.group(1)), 300))
        return float(min(2**attempt, 30))

    def fetch_json(
        self,
        url: str,
        *,
        params: dict[str, str | int] | None = None,
        headers: dict[str, str] | None = None,
        api_key: str | None = None,
        method: str = "GET",
        data: dict[str, str | int] | None = None,
        json_body: dict[str, object] | None = None,
        allow_error_statuses: set[int] | None = None,
    ) -> dict[str, Any]:
        """GET a JSON object, using shared retry and source health handling."""

        response = self.fetch_response(
            url,
            params=params,
            headers=headers,
            api_key=api_key,
            method=method,
            data=data,
            json_body=json_body,
            allow_error_statuses=allow_error_statuses,
        )
        try:
            payload = response.json()
        except ValueError as exc:
            self._mark_failure(response.status_code, "InvalidJSON")
            raise SourceFetchError(f"Source {self.source} returned invalid JSON.") from exc
        if not isinstance(payload, dict):
            self._mark_failure(response.status_code, "InvalidJSONShape")
            raise SourceFetchError(f"Source {self.source} returned an unexpected JSON value.")
        return payload

    @staticmethod
    def content_hash(payload: dict[str, Any]) -> str:
        """Hash a stable UTF-8 JSON serialization of one source record."""

        canonical = json.dumps(
            payload, sort_keys=True, separators=(",", ":"), ensure_ascii=False
        ).encode("utf-8")
        return hashlib.sha256(canonical).hexdigest()

    def source_record_changed(self, external_id: str, payload: dict[str, Any]) -> bool:
        """Check whether this payload differs from the current or withdrawn version."""

        digest = self.content_hash(payload)
        current = self.session.execute(
            select(SourceRecord).where(
                SourceRecord.source == self.source,
                SourceRecord.external_id == external_id,
                SourceRecord.is_current.is_(True),
            )
        ).scalar_one_or_none()
        return (
            current is None
            or current.content_hash.strip() != digest
        )

    def count_record(self, external_id: str, cve_id: str, payload: dict[str, Any]) -> None:
        """Track whether an ingested record is new, changed, or unchanged."""

        digest = self.content_hash(payload)
        current = self.session.execute(
            select(SourceRecord).where(
                SourceRecord.source == self.source,
                SourceRecord.external_id == external_id,
                SourceRecord.is_current.is_(True),
            )
        ).scalar_one_or_none()
        self.stats.records_fetched += 1
        if current is not None and current.content_hash.strip() == digest:
            self.stats.unchanged_records += 1
            return
        else:
            history_exists = self.session.execute(
                select(SourceRecord.id)
                .where(
                    SourceRecord.source == self.source,
                    SourceRecord.external_id == external_id,
                )
                .limit(1)
            ).scalar_one_or_none()
            if current is None and history_exists is None:
                self.stats.new_records += 1
            else:
                self.stats.changed_records += 1

        cve_exists = self.session.get(Cve, cve_id) is not None
        if not cve_exists:
            self.stats.cves_created += 1

    def ensure_cve_aliases(self, aliases: list[str], primary_cve_id: str) -> None:
        """Create minimal CVE rows for aliases before their NVD details arrive."""

        for alias in aliases:
            existed = self.session.get(Cve, alias) is not None
            self.session.execute(
                insert(Cve).values(id=alias).on_conflict_do_nothing(index_elements=[Cve.id])
            )
            if alias != primary_cve_id and not existed:
                self.stats.cves_created += 1

    def store_source_record(
        self,
        *,
        family: str,
        external_id: str,
        cve_id: str,
        payload: dict[str, Any],
        source_modified_at: datetime | None = None,
    ) -> bool:
        """Store a changed record version and retain the prior version as history."""

        digest = self.content_hash(payload)
        current = self.session.execute(
            select(SourceRecord).where(
                SourceRecord.source == self.source,
                SourceRecord.external_id == external_id,
                SourceRecord.is_current.is_(True),
            )
        ).scalar_one_or_none()
        if current is not None and current.content_hash.strip() == digest:
            if current.withdrawn_at is not None:
                current.withdrawn_at = None
                self.session.flush()
                return True
            return False

        if current is not None:
            current.is_current = False
            self.session.flush()

        previous_version = self.session.execute(
            select(SourceRecord).where(
                SourceRecord.source == self.source,
                SourceRecord.external_id == external_id,
                SourceRecord.content_hash == digest,
            )
        ).scalar_one_or_none()
        if previous_version is None:
            self.session.add(
                SourceRecord(
                    source=self.source,
                    family=family,
                    external_id=external_id,
                    cve_id=cve_id,
                    payload=payload,
                    content_hash=digest,
                    source_modified_at=source_modified_at,
                    is_current=True,
                )
            )
        else:
            previous_version.is_current = True
            previous_version.fetched_at = datetime.now(UTC)
            previous_version.withdrawn_at = None
        self.session.flush()
        return True


def parse_datetime(value: str | None) -> datetime | None:
    """Parse an ISO timestamp or RFC 2822 Last-Modified value as UTC."""

    if not value:
        return None
    try:
        parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError:
        try:
            parsed = parsedate_to_datetime(value)
        except (TypeError, ValueError, OverflowError):
            return None
    if parsed.tzinfo is None:
        return parsed.replace(tzinfo=UTC)
    return parsed.astimezone(UTC)


def parse_date(value: str | None) -> date | None:
    """Parse a YYYY-MM-DD source value."""

    if not value:
        return None
    try:
        return date.fromisoformat(value)
    except ValueError:
        return None
