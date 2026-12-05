"""OSV.dev advisory ingestion through its incremental GCS export."""

from __future__ import annotations

import csv
import io
import logging
import re
from datetime import UTC, datetime, timedelta
from typing import Any
from urllib.parse import quote

from sqlalchemy import select
from sqlalchemy.dialects.postgresql import insert
from sqlalchemy.orm import Session

from app.core.config import get_settings
from app.core.redis import get_redis
from app.ingestion.base import BaseIngester, SourceFetchError, parse_datetime
from app.models import Advisory, SourceHealth, SourceRecord

logger = logging.getLogger(__name__)

SOURCE = "osv"
FAMILY = "advisory"
CVE_ID = re.compile(r"^CVE-[0-9]{4}-[0-9]{4,}$", re.IGNORECASE)
RESTRICTED_ECOSYSTEMS = {"chainguard", "wolfi"}


class OsvIngester(BaseIngester):
    """Fetch recent OSV records and normalize only CVE-linked entries."""

    def __init__(
        self,
        session: Session,
        *,
        modified_id_url: str | None = None,
        record_base_url: str | None = None,
        modified_since: datetime | None = None,
        initial_lookback_days: int = 30,
        max_records_per_run: int = 500,
        **kwargs: Any,
    ) -> None:
        settings = get_settings()
        self.modified_id_url = modified_id_url or settings.osv_modified_id_url
        self.record_base_url = (record_base_url or settings.osv_record_base_url).rstrip("/")
        self.modified_since = modified_since
        self.initial_lookback_days = initial_lookback_days
        self.max_records_per_run = max_records_per_run
        super().__init__(session, SOURCE, **kwargs)

    def _since(self) -> datetime:
        if self.modified_since is not None:
            return self.modified_since.astimezone(UTC)
        cursor = get_redis().get("vulnwatch:osv:modified_cursor")
        if cursor:
            cursor_text = cursor.decode("utf-8") if isinstance(cursor, bytes) else cursor
            parsed = parse_datetime(cursor_text)
            if parsed is not None:
                return parsed - timedelta(minutes=5)
        health = self.session.get(SourceHealth, SOURCE)
        if health is not None and health.last_success_at is not None:
            return health.last_success_at - timedelta(minutes=5)
        return datetime.now(UTC) - timedelta(days=self.initial_lookback_days)

    def run(self) -> int:
        """Consume the recent-change index, then fetch each selected OSV record."""

        since = self._since()
        changed_count = 0
        skipped_count = 0
        latest_modified: datetime | None = None
        oldest_modified: datetime | None = None
        processed_count = 0
        index_response = self.fetch_response(self.modified_id_url)
        logger.info("OSV periodic run starting; maximum %d records", self.max_records_per_run)
        try:
            text = index_response.content.decode("utf-8-sig")
        except UnicodeDecodeError as exc:
            self._mark_failure(index_response.status_code, "InvalidCSVEncoding")
            raise SourceFetchError("OSV modified index was not UTF-8.") from exc

        try:
            for row in csv.reader(io.StringIO(text)):
                if len(row) != 2:
                    raise SourceFetchError("OSV modified index contained an invalid row.")
                modified_at = parse_datetime(row[0])
                if modified_at is None:
                    raise SourceFetchError("OSV modified index contained an invalid timestamp.")
                if modified_at < since:
                    break
                # Advance the bounded cursor for every index row, including
                # records excluded before their JSON payload is fetched.
                if oldest_modified is None or modified_at < oldest_modified:
                    oldest_modified = modified_at
                relative_path = row[1]
                if "/" not in relative_path:
                    raise SourceFetchError("OSV modified index contained an invalid record path.")
                ecosystem, external_id = relative_path.split("/", 1)
                if ecosystem.casefold() in RESTRICTED_ECOSYSTEMS:
                    skipped_count += 1
                    self.stats.skip("excluded_ecosystem")
                    logger.info(
                        "Skipped OSV record %s from restricted ecosystem %s",
                        external_id,
                        ecosystem,
                    )
                    continue

                # The per-run bound applies to HTTP record fetches. Excluded
                # ecosystems are cheap index rows and must not starve usable
                # records when they occupy the newest part of the index.
                if processed_count >= self.max_records_per_run:
                    break
                processed_count += 1

                path = f"{quote(ecosystem, safe='')}/{quote(external_id, safe='')}.json"
                response = self.fetch_response(f"{self.record_base_url}/{path}")
                try:
                    record = response.json()
                except ValueError as exc:
                    self._mark_failure(response.status_code, "InvalidJSON")
                    raise SourceFetchError("OSV record response was invalid JSON.") from exc
                if not isinstance(record, dict):
                    self._mark_failure(response.status_code, "InvalidJSONShape")
                    raise SourceFetchError("OSV record response was not a JSON object.")
                record_modified = parse_datetime(record.get("modified")) or modified_at
                if latest_modified is None or record_modified > latest_modified:
                    latest_modified = record_modified
                normalized = self._normalize(record)
                if normalized is None:
                    self.stats.records_fetched += 1
                    skipped_count += 1
                    self.stats.skip("no_cve_alias")
                else:
                    self.stats.kept_records += 1
                    if normalized["withdrawn_at"] is not None:
                        self.stats.withdrawn_records += 1
                if self._ingest_record(record, record_modified):
                    changed_count += 1
                    logger.info("Skipped OSV record %s because it has no CVE alias", external_id)

                if processed_count % 50 == 0:
                    logger.info(
                        "OSV progress: processed=%d changed=%d skipped=%d",
                        processed_count,
                        changed_count,
                        skipped_count,
                    )

            self.session.commit()
            if oldest_modified is not None:
                get_redis().set("vulnwatch:osv:modified_cursor", oldest_modified.isoformat())
            self.mark_success(latest_modified)
            logger.info(
                "OSV run complete: processed=%d changed=%d skipped=%d",
                processed_count,
                changed_count,
                skipped_count,
            )
            if skipped_count:
                logger.info(
                    "Skipped %d OSV records without a usable CVE or excluded by terms",
                    skipped_count,
                )
            logger.info("OSV periodic run completed; processed %d records", processed_count)
            return changed_count
        except Exception:
            self.rollback_run()
            raise
        finally:
            self.close()

    @staticmethod
    def _cve_aliases(record: dict[str, Any]) -> list[str]:
        aliases: set[str] = set()
        direct_id = record.get("id")
        if isinstance(direct_id, str) and CVE_ID.fullmatch(direct_id):
            aliases.add(direct_id.upper())
        raw_aliases = record.get("aliases", [])
        if isinstance(raw_aliases, list):
            aliases.update(
                alias.upper()
                for alias in raw_aliases
                if isinstance(alias, str) and CVE_ID.fullmatch(alias)
            )
        return sorted(aliases)

    @staticmethod
    def _affected(record: dict[str, Any]) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
        affected: list[dict[str, Any]] = []
        fixed_versions: list[dict[str, Any]] = []
        raw_affected = record.get("affected", [])
        if not isinstance(raw_affected, list):
            return affected, fixed_versions
        for item in raw_affected:
            if not isinstance(item, dict):
                continue
            package = item.get("package", {})
            if not isinstance(package, dict):
                package = {}
            ecosystem = package.get("ecosystem")
            package_name = package.get("name")
            ranges = item.get("ranges", [])
            versions = item.get("versions", [])
            affected.append(
                {
                    "ecosystem": ecosystem,
                    "package": package_name,
                    "ranges": ranges,
                    "versions": versions,
                }
            )
            if not isinstance(ranges, list):
                continue
            for version_range in ranges:
                if not isinstance(version_range, dict):
                    continue
                events = version_range.get("events", [])
                if not isinstance(events, list):
                    continue
                for event in events:
                    if isinstance(event, dict) and isinstance(event.get("fixed"), str):
                        fixed_versions.append({"package": package_name, "version": event["fixed"]})
        return affected, fixed_versions

    @classmethod
    def _normalize(cls, record: dict[str, Any]) -> dict[str, Any] | None:
        aliases = cls._cve_aliases(record)
        if not aliases:
            return None
        affected, fixed_versions = cls._affected(record)
        references = record.get("references", [])
        url = None
        if isinstance(references, list):
            for reference in references:
                if (
                    isinstance(reference, dict)
                    and reference.get("type") == "WEB"
                    and isinstance(reference.get("url"), str)
                ):
                    url = reference["url"]
                    break
        withdrawn = record.get("withdrawn")
        withdrawn_at = parse_datetime(withdrawn) if isinstance(withdrawn, str) else None
        return {
            "source": SOURCE,
            "external_id": record.get("id"),
            "cve_id": aliases[0],
            "aliases": aliases,
            "summary": record.get("summary"),
            "url": url,
            "affected": affected,
            "fixed_versions": fixed_versions,
            "published_at": parse_datetime(record.get("published")),
            "modified_at": parse_datetime(record.get("modified")),
            "withdrawn_at": withdrawn_at,
        }

    def _ingest_record(self, record: dict[str, Any], modified_at: datetime) -> bool:
        normalized = self._normalize(record)
        if normalized is None:
            return False
        external_id = normalized["external_id"]
        cve_id = normalized["cve_id"]
        if not isinstance(external_id, str) or not external_id:
            raise SourceFetchError("OSV advisory has no ID.")
        self.count_record(external_id, cve_id, record)
        if not self.source_record_changed(external_id, record):
            return False

        self.ensure_cve_aliases(normalized["aliases"], cve_id)
        self.store_source_record(
            family=FAMILY,
            external_id=external_id,
            cve_id=cve_id,
            payload=record,
            source_modified_at=normalized["modified_at"] or modified_at,
        )
        source_record = self.session.execute(
            select(SourceRecord).where(
                SourceRecord.source == SOURCE,
                SourceRecord.external_id == external_id,
                SourceRecord.is_current.is_(True),
            )
        ).scalar_one()
        normalized["source_record_id"] = source_record.id
        values = {key: value for key, value in normalized.items() if key != "source_record_id"}
        statement = insert(Advisory).values(**normalized)
        statement = statement.on_conflict_do_update(
            index_elements=[Advisory.source, Advisory.external_id],
            set_={**values, "source_record_id": source_record.id},
        )
        self.session.execute(statement)
        if normalized["withdrawn_at"] is not None:
            source_record.withdrawn_at = normalized["withdrawn_at"]
        return True
