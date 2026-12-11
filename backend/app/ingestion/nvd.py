"""NVD CVE API 2.0 incremental ingestion."""

from __future__ import annotations

import logging
import re
import time
from datetime import UTC, datetime, timedelta
from decimal import Decimal, InvalidOperation
from typing import Any

from redis.exceptions import RedisError
from sqlalchemy import case, func, select
from sqlalchemy.dialects.postgresql import insert
from sqlalchemy.orm import Session

from app.core.config import get_runtime_settings
from app.core.redis import get_redis
from app.ingestion.base import BaseIngester, SourceFetchError, parse_datetime
from app.models import Cve, SourceHealth

SOURCE = "nvd"
FAMILY = "cve-record"
API_URL = "https://services.nvd.nist.gov/rest/json/cves/2.0"
PAGE_SIZE = 2000
INITIAL_LOOKBACK_DAYS = 119
_NVD_PACING_KEY = "vulnwatch:nvd:next_request_at"
_NVD_PERIODIC_WAITING_KEY = "vulnwatch:nvd:periodic_waiting"
_NVD_PACING_SCRIPT = """
local now = tonumber(ARGV[1])
local interval = tonumber(ARGV[2])
local priority = ARGV[3]
local next_at = tonumber(redis.call('GET', KEYS[1]) or '0')
if priority == 'periodic' then
  redis.call('SET', KEYS[2], '1', 'EX', 60)
end
if now < next_at then return math.max(1, math.ceil((next_at - now) * 1000)) end
if priority ~= 'periodic' and redis.call('GET', KEYS[2]) then return 100 end
if priority == 'periodic' then redis.call('DEL', KEYS[2]) end
redis.call('SET', KEYS[1], now + interval, 'EX', 60)
return 0
"""
logger = logging.getLogger(__name__)


class NvdIngester(BaseIngester):
    """Fetch CVE records in bounded modified-date windows and page through results."""

    def __init__(self, session: Session, **kwargs: Any) -> None:
        settings = get_runtime_settings()
        self.modified_since: datetime | None = kwargs.pop("modified_since", None)
        interval = 0.6 if settings.nvd_api_key else 6.0
        interval = kwargs.pop("request_interval_seconds", interval)
        super().__init__(
            session,
            SOURCE,
            request_interval_seconds=interval,
            **kwargs,
        )
        self.api_key = settings.nvd_api_key
        # Carry the request gap across separate serial tasks on the dedicated NVD worker.
        self._last_request_at = time.monotonic()
        self._pacing_priority = "backfill"

    def _wait_for_rate_limit(self) -> None:
        """Share one runtime-key-aware NVD request pace across all workers."""
        if self.request_interval_seconds <= 0:
            return
        try:
            redis_client = get_redis()
            while True:
                delay_ms = int(
                    redis_client.eval(
                        _NVD_PACING_SCRIPT,
                        2,
                        _NVD_PACING_KEY,
                        _NVD_PERIODIC_WAITING_KEY,
                        time.time(),
                        self.request_interval_seconds,
                        self._pacing_priority,
                    )
                )
                if delay_ms <= 0:
                    return
                self.sleeper(delay_ms / 1000)
        except RedisError as exc:
            logger.warning(
                "Shared NVD pacing unavailable; using local fallback (%s)",
                type(exc).__name__,
            )
            super()._wait_for_rate_limit()
            return

    def run(self) -> int:
        """Ingest CVEs modified since the last success and return changed records."""

        now = datetime.now(UTC)
        health = self.session.execute(
            select(SourceHealth).where(SourceHealth.source == SOURCE)
        ).scalar_one()
        lower_bound = self.modified_since or (
            health.last_success_at - timedelta(minutes=2)
            if health.last_success_at is not None
            else now - timedelta(days=INITIAL_LOOKBACK_DAYS)
        )
        # NVD rejects date windows longer than 120 days. Keep a small overlap for safety.
        start = max(lower_bound, now - timedelta(days=INITIAL_LOOKBACK_DAYS))
        start_text = _nvd_datetime(start)
        end_text = _nvd_datetime(now)
        self._pacing_priority = "periodic"
        start_index = 0
        changed_count = 0
        source_updated_at: datetime | None = None

        try:
            while True:
                payload = self.fetch_json(
                    API_URL,
                    params={
                        "lastModStartDate": start_text,
                        "lastModEndDate": end_text,
                        "resultsPerPage": PAGE_SIZE,
                        "startIndex": start_index,
                    },
                    api_key=self.api_key,
                )
                results = payload.get("vulnerabilities")
                total = payload.get("totalResults")
                if not isinstance(results, list) or not isinstance(total, int):
                    raise SourceFetchError("NVD response is missing pagination data.")
                for result in results:
                    if not isinstance(result, dict):
                        raise SourceFetchError(
                            "NVD response contains an invalid vulnerability entry."
                        )
                    raw_cve = result.get("cve")
                    cve_id = raw_cve.get("id") if isinstance(raw_cve, dict) else None
                    if isinstance(raw_cve, dict) and isinstance(cve_id, str):
                        modified_at = parse_datetime(raw_cve.get("lastModified"))
                        if modified_at is not None and (
                            source_updated_at is None or modified_at > source_updated_at
                        ):
                            source_updated_at = modified_at
                        self.count_record(cve_id.upper(), cve_id.upper(), result)
                    changed_count += int(self._ingest_entry(result))

                if not results or start_index + len(results) >= total:
                    break
                start_index += len(results)

            self.mark_success(source_updated_at)
            return changed_count
        except Exception:
            self.rollback_run()
            raise
        finally:
            self.close()

    def ingest_cve(self, cve_id: str) -> int:
        """Fetch one CVE through NVD's documented cveId filter."""

        self.track_source_health = False
        self._pacing_priority = "backfill"
        normalized_id = cve_id.upper()
        try:
            payload = self.fetch_json(
                API_URL,
                params={"cveId": normalized_id},
                api_key=self.api_key,
            )
            results = payload.get("vulnerabilities")
            if not isinstance(results, list):
                raise SourceFetchError("NVD response is missing vulnerabilities.")
            changed = 0
            for result in results:
                if not isinstance(result, dict):
                    raise SourceFetchError("NVD response contains an invalid vulnerability entry.")
                raw_cve = result.get("cve")
                found_id = raw_cve.get("id") if isinstance(raw_cve, dict) else None
                if isinstance(found_id, str) and found_id.upper() == normalized_id:
                    self.count_record(normalized_id, normalized_id, result)
                    changed += int(self._ingest_entry(result))
            self.session.commit()
            return changed
        except Exception:
            self.rollback_run()
            raise
        finally:
            self.close()

    def _ingest_entry(self, raw_entry: dict[str, Any]) -> bool:
        raw_cve = raw_entry.get("cve")
        if not isinstance(raw_cve, dict):
            raise SourceFetchError("NVD vulnerability entry has no CVE object.")
        cve_id = raw_cve.get("id")
        if not isinstance(cve_id, str):
            raise SourceFetchError("NVD CVE object has no ID.")
        cve_id = cve_id.upper()
        modified_at = parse_datetime(raw_cve.get("lastModified"))
        if not self.source_record_changed(cve_id, raw_entry):
            return False

        description = _description(raw_cve.get("descriptions"))
        values: dict[str, Any] = {
            "id": cve_id,
            "title": _title(description),
            "description": description,
            "cvss_score": None,
            "cvss_version": None,
            "cvss_vector": None,
            "nvd_vuln_status": raw_cve.get("vulnStatus"),
            "published_at": parse_datetime(raw_cve.get("published")),
            "modified_at": modified_at,
            "affected": _affected(raw_cve.get("configurations")),
            "reference_links": _references(raw_cve.get("references")),
        }
        values.update(_cvss(raw_cve.get("metrics")))
        statement = insert(Cve).values(**values)
        statement = statement.on_conflict_do_update(
            index_elements=[Cve.id],
            set_={
                "title": func.coalesce(Cve.title, statement.excluded.title),
                "description": func.coalesce(statement.excluded.description, Cve.description),
                "cvss_score": func.coalesce(statement.excluded.cvss_score, Cve.cvss_score),
                "cvss_version": func.coalesce(statement.excluded.cvss_version, Cve.cvss_version),
                "cvss_vector": func.coalesce(statement.excluded.cvss_vector, Cve.cvss_vector),
                "nvd_vuln_status": statement.excluded.nvd_vuln_status,
                "published_at": func.coalesce(Cve.published_at, statement.excluded.published_at),
                "modified_at": statement.excluded.modified_at,
                "affected": case(
                    (statement.excluded.affected != [], statement.excluded.affected),
                    else_=Cve.affected,
                ),
                "reference_links": statement.excluded.reference_links,
            },
        )
        self.session.execute(statement)
        self.store_source_record(
            family=FAMILY,
            external_id=cve_id,
            cve_id=cve_id,
            payload=raw_entry,
            source_modified_at=modified_at,
        )
        return True


def _nvd_datetime(value: datetime) -> str:
    """Return the extended UTC timestamp format accepted by the NVD API."""

    return value.astimezone(UTC).isoformat(timespec="milliseconds").replace("+00:00", "Z")


def _description(raw_descriptions: Any) -> str | None:
    if not isinstance(raw_descriptions, list):
        return None
    descriptions = [item for item in raw_descriptions if isinstance(item, dict)]
    for item in descriptions:
        value = item.get("value")
        if item.get("lang") == "en" and isinstance(value, str):
            return value.strip()
    for item in descriptions:
        value = item.get("value")
        if isinstance(value, str):
            return value.strip()
    return None


def _title(description: str | None) -> str | None:
    if not description:
        return None
    text = description.strip()
    text = re.sub(
        r"^In the Linux kernel, the following vulnerability has been resolved:\s*",
        "",
        text,
        flags=re.IGNORECASE,
    ).strip()
    if not text:
        return None
    lines = [line.strip() for line in text.splitlines() if line.strip()]
    text = lines[0] if lines else text

    end = len(text)
    depth = 0
    for index, character in enumerate(text):
        if character == "(":
            depth += 1
        elif character == ")":
            depth = max(0, depth - 1)
        elif (
            character in ".!?"
            and depth == 0
            and index + 1 < len(text)
            and text[index + 1].isspace()
        ):
            end = index + 1
            break
    title = text[:end].strip()
    if len(title) <= 120:
        return title or None

    boundary = title.rfind(" ", 0, 120)
    if boundary <= 0:
        boundary = 119
    shortened = title[:boundary].rstrip()
    depth = 0
    for character in shortened:
        if character == "(":
            depth += 1
        elif character == ")":
            depth = max(0, depth - 1)
    if depth:
        opening = shortened.rfind("(")
        if opening >= 0:
            shortened = shortened[:opening].rstrip()
    if not shortened:
        shortened = title[:117].rstrip()
    return f"{shortened}…"


def _cvss(raw_metrics: Any) -> dict[str, Any]:
    if not isinstance(raw_metrics, dict):
        return {"cvss_score": None, "cvss_version": None, "cvss_vector": None}
    candidates: list[tuple[Decimal, str, Decimal, str | None]] = []
    for metric_group in raw_metrics.values():
        if not isinstance(metric_group, list):
            continue
        for metric in metric_group:
            data = metric.get("cvssData") if isinstance(metric, dict) else None
            if not isinstance(data, dict):
                continue
            version = data.get("version")
            score = data.get("baseScore")
            if not isinstance(version, str) or score is None:
                continue
            try:
                version_num = Decimal(version)
                base_score = Decimal(str(score))
            except (InvalidOperation, ValueError):
                continue
            vector = data.get("vectorString")
            candidates.append(
                (version_num, version, base_score, vector if isinstance(vector, str) else None)
            )
    if not candidates:
        return {"cvss_score": None, "cvss_version": None, "cvss_vector": None}
    _, version, score, vector = max(candidates, key=lambda item: item[0])
    return {"cvss_score": score, "cvss_version": version, "cvss_vector": vector}


def _affected(configurations: Any) -> list[dict[str, Any]]:
    items: dict[tuple[str, str], set[str]] = {}
    if not isinstance(configurations, list):
        return []

    def visit(value: Any) -> None:
        if isinstance(value, list):
            for item in value:
                visit(item)
        elif isinstance(value, dict):
            cpe_matches = value.get("cpeMatch")
            if isinstance(cpe_matches, list):
                for match in cpe_matches:
                    if not isinstance(match, dict):
                        continue
                    criteria = match.get("criteria")
                    if not isinstance(criteria, str):
                        continue
                    parts = criteria.split(":")
                    if len(parts) < 6 or parts[0:2] != ["cpe", "2.3"]:
                        continue
                    vendor, product, version = parts[3], parts[4], parts[5]
                    if vendor in {"*", "-"} or product in {"*", "-"}:
                        continue
                    versions = items.setdefault((vendor, product), set())
                    if version not in {"*", "-"}:
                        versions.add(version)
                    for bound in (
                        "versionStartIncluding",
                        "versionStartExcluding",
                        "versionEndIncluding",
                        "versionEndExcluding",
                    ):
                        bound_value = match.get(bound)
                        if isinstance(bound_value, str):
                            versions.add(f"{bound.removeprefix('version')}: {bound_value}")
            for key, child in value.items():
                if key != "cpeMatch":
                    visit(child)

    visit(configurations)
    return [
        {"vendor": vendor, "product": product, "versions": sorted(versions)}
        for (vendor, product), versions in sorted(items.items())
    ]


def _references(raw_references: Any) -> list[dict[str, str]]:
    if not isinstance(raw_references, list):
        return []
    references: list[dict[str, str]] = []
    for item in raw_references:
        if not isinstance(item, dict) or not isinstance(item.get("url"), str):
            continue
        tags = item.get("tags")
        label = (
            ", ".join(tag for tag in tags if isinstance(tag, str)) if isinstance(tags, list) else ""
        )
        references.append({"url": item["url"], "label": label})
    return references
