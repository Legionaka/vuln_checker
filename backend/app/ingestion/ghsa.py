"""GitHub Security Advisories REST API ingestion."""

from __future__ import annotations

import logging
import re
from datetime import UTC, datetime, timedelta
from typing import Any
from urllib.parse import urlparse

from sqlalchemy import select
from sqlalchemy.dialects.postgresql import insert
from sqlalchemy.orm import Session

from app.core.config import get_runtime_settings
from app.ingestion.base import BaseIngester, SourceFetchError, parse_datetime
from app.models import Advisory, Cve, SourceHealth, SourceRecord

logger = logging.getLogger(__name__)

SOURCE = "ghsa"
FAMILY = "advisory"
URL = "https://api.github.com/advisories"
CVE_ALIAS = re.compile(r"^CVE-[0-9]{4}-[0-9]{4,}$", re.IGNORECASE)


class GhsaIngester(BaseIngester):
    """Incrementally fetch GHSA records and retain only CVE-linked advisories."""

    def __init__(
        self,
        session: Session,
        *,
        url: str = URL,
        modified_since: datetime | None = None,
        initial_lookback_days: int = 30,
        per_page: int = 100,
        **kwargs: Any,
    ) -> None:
        self.url = url
        self.modified_since = modified_since
        self.initial_lookback_days = initial_lookback_days
        self.per_page = per_page
        settings = get_runtime_settings()
        interval = kwargs.pop(
            "request_interval_seconds", 0.72 if settings.github_token else 60.0
        )
        super().__init__(session, SOURCE, request_interval_seconds=interval, **kwargs)

    def _since(self) -> datetime:
        if self.modified_since is not None:
            return self.modified_since.astimezone(UTC)
        health = self.session.get(SourceHealth, SOURCE)
        if health is not None and health.last_success_at is not None:
            return health.last_success_at - timedelta(minutes=5)
        return datetime.now(UTC) - timedelta(days=self.initial_lookback_days)

    def run(self) -> int:
        """Fetch modified pages and return the number of changed advisories."""

        since = self._since()
        changed_count = 0
        skipped_count = 0
        latest_modified: datetime | None = None
        page_url: str | None = self.url
        params: dict[str, str | int] | None = {
            "per_page": self.per_page,
            "sort": "updated",
            "direction": "asc",
            "modified": f">={since.isoformat(timespec='seconds').replace('+00:00', 'Z')}",
        }
        settings = get_runtime_settings()
        request_headers = {
            "Accept": "application/vnd.github+json",
            "X-GitHub-Api-Version": "2022-11-28",
        }
        if settings.github_token:
            request_headers["Authorization"] = f"Bearer {settings.github_token}"

        try:
            while page_url is not None:
                response = self.fetch_response(page_url, params=params, headers=request_headers)
                try:
                    page = response.json()
                except ValueError as exc:
                    self._mark_failure(response.status_code, "InvalidJSON")
                    raise SourceFetchError("GitHub advisories response was invalid JSON.") from exc
                if not isinstance(page, list):
                    self._mark_failure(response.status_code, "InvalidJSONShape")
                    raise SourceFetchError("GitHub advisories response was not a JSON array.")

                for raw_advisory in page:
                    if not isinstance(raw_advisory, dict):
                        raise SourceFetchError("GitHub returned an invalid advisory entry.")
                    modified_at = parse_datetime(raw_advisory.get("updated_at"))
                    if modified_at is not None and (
                        latest_modified is None or modified_at > latest_modified
                    ):
                        latest_modified = modified_at
                    if self._ingest_advisory(raw_advisory):
                        changed_count += 1
                    elif not self._has_cve_alias(raw_advisory):
                        skipped_count += 1
                        advisory_id = raw_advisory.get("ghsa_id", "unknown")
                        logger.info("Skipped GHSA %s because it has no CVE alias", advisory_id)

                page_url = self._next_page(response.headers.get("Link"))
                params = None

            self.session.commit()
            self.mark_success(latest_modified)
            if skipped_count:
                logger.info("Skipped %d GitHub advisories without CVE aliases", skipped_count)
            return changed_count
        except Exception:
            self.rollback_run()
            raise
        finally:
            self.close()

    def ingest_cve(self, cve_id: str) -> int:
        """Fetch advisories filtered to a CVE using GitHub's cve_id parameter."""

        normalized_id = cve_id.upper()
        self.track_source_health = False
        self._last_request_at = None
        settings = get_runtime_settings()
        headers = {
            "Accept": "application/vnd.github+json",
            "X-GitHub-Api-Version": "2022-11-28",
        }
        if settings.github_token:
            headers["Authorization"] = f"Bearer {settings.github_token}"

        page_url: str | None = self.url
        params: dict[str, str | int] | None = {"cve_id": normalized_id, "per_page": self.per_page}
        latest_modified: datetime | None = None
        changed = 0
        try:
            while page_url is not None:
                response = self.fetch_response(page_url, params=params, headers=headers)
                try:
                    page = response.json()
                except ValueError as exc:
                    self._mark_failure(response.status_code, "InvalidJSON")
                    raise SourceFetchError("GitHub advisories response was invalid JSON.") from exc
                if not isinstance(page, list):
                    self._mark_failure(response.status_code, "InvalidJSONShape")
                    raise SourceFetchError("GitHub advisories response was not a JSON array.")
                for raw_advisory in page:
                    if not isinstance(raw_advisory, dict):
                        raise SourceFetchError("GitHub returned an invalid advisory entry.")
                    advisory_id = raw_advisory.get("ghsa_id")
                    aliases = self._cve_aliases(raw_advisory)
                    if normalized_id not in aliases:
                        continue
                    if not isinstance(advisory_id, str) or not advisory_id.startswith("GHSA-"):
                        raise SourceFetchError("GitHub advisory has no valid GHSA identifier.")
                    modified_at = parse_datetime(raw_advisory.get("updated_at"))
                    if modified_at is not None and (
                        latest_modified is None or modified_at > latest_modified
                    ):
                        latest_modified = modified_at
                    changed += int(self._ingest_advisory(raw_advisory))
                page_url = self._next_page(response.headers.get("Link"))
                params = None
            self.session.commit()
            self.mark_success(latest_modified)
            return changed
        except Exception:
            self.rollback_run()
            raise
        finally:
            self.close()

    @staticmethod
    def _next_page(link_header: str | None) -> str | None:
        """Return GitHub's declared next page after validating its API host."""

        if not link_header:
            return None
        for link in link_header.split(","):
            if 'rel="next"' not in link:
                continue
            start = link.find("<")
            end = link.find(">", start + 1)
            if start < 0 or end < 0:
                raise SourceFetchError("GitHub returned a malformed pagination link.")
            next_url = link[start + 1 : end]
            parsed = urlparse(next_url)
            if parsed.scheme != "https" or parsed.netloc != "api.github.com":
                raise SourceFetchError("GitHub returned an unexpected pagination host.")
            return next_url
        return None

    @staticmethod
    def _has_cve_alias(raw: dict[str, Any]) -> bool:
        aliases = raw.get("cve_id")
        if isinstance(aliases, str) and CVE_ALIAS.fullmatch(aliases):
            return True
        references = raw.get("identifiers", [])
        return isinstance(references, list) and any(
            isinstance(item, dict)
            and item.get("type") == "CVE"
            and isinstance(item.get("value"), str)
            and CVE_ALIAS.fullmatch(item["value"])
            for item in references
        )

    @classmethod
    def _cve_aliases(cls, raw: dict[str, Any]) -> list[str]:
        aliases: set[str] = set()
        direct = raw.get("cve_id")
        if isinstance(direct, str) and CVE_ALIAS.fullmatch(direct):
            aliases.add(direct.upper())
        for item in raw.get("identifiers", []):
            if (
                isinstance(item, dict)
                and item.get("type") == "CVE"
                and isinstance(item.get("value"), str)
                and CVE_ALIAS.fullmatch(item["value"])
            ):
                aliases.add(item["value"].upper())
        return sorted(aliases)

    def _normalize(self, raw: dict[str, Any]) -> dict[str, Any] | None:
        aliases = self._cve_aliases(raw)
        if not aliases:
            return None
        vulnerabilities = raw.get("vulnerabilities", [])
        if not isinstance(vulnerabilities, list):
            vulnerabilities = []
        affected: list[dict[str, Any]] = []
        fixed_versions: list[dict[str, Any]] = []
        for vulnerability in vulnerabilities:
            if not isinstance(vulnerability, dict):
                continue
            package = vulnerability.get("package", {})
            if not isinstance(package, dict):
                package = {}
            ecosystem = package.get("ecosystem")
            package_name = package.get("name")
            affected.append(
                {
                    "ecosystem": ecosystem,
                    "package": package_name,
                    "ranges": vulnerability.get("vulnerable_version_range"),
                }
            )
            patched = vulnerability.get("first_patched_version")
            if isinstance(patched, dict) and isinstance(patched.get("identifier"), str):
                fixed_versions.append({"package": package_name, "version": patched["identifier"]})

        return {
            "source": SOURCE,
            "external_id": raw.get("ghsa_id"),
            "cve_id": aliases[0],
            "aliases": aliases,
            "summary": raw.get("summary"),
            "url": raw.get("html_url"),
            "affected": affected,
            "fixed_versions": fixed_versions,
            "published_at": parse_datetime(raw.get("published_at")),
            "modified_at": parse_datetime(raw.get("updated_at")),
            "withdrawn_at": parse_datetime(raw.get("withdrawn_at")),
        }

    def _ingest_advisory(self, raw: dict[str, Any]) -> bool:
        normalized = self._normalize(raw)
        if normalized is None:
            return False
        external_id = normalized["external_id"]
        cve_id = normalized["cve_id"]
        if not isinstance(external_id, str) or not external_id.startswith("GHSA-"):
            raise SourceFetchError("GitHub advisory has no valid GHSA identifier.")

        self.count_record(external_id, cve_id, raw)
        if not self.source_record_changed(external_id, raw):
            return False

        self.session.execute(
            insert(Cve).values(id=cve_id).on_conflict_do_nothing(index_elements=[Cve.id])
        )
        self.store_source_record(
            family=FAMILY,
            external_id=external_id,
            cve_id=cve_id,
            payload=raw,
            source_modified_at=normalized["modified_at"],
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
