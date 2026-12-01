"""Daily EPSS score synchronization from FIRST's recommended CSV export."""

from __future__ import annotations

import csv
import gzip
import io
import re
from collections.abc import Iterator
from datetime import UTC, date, datetime, time
from decimal import Decimal, InvalidOperation
from typing import Any, cast
from urllib.parse import urljoin, urlparse

from sqlalchemy import case, update
from sqlalchemy.engine import CursorResult
from sqlalchemy.orm import Session

from app.core.config import get_settings
from app.ingestion.base import BaseIngester, SourceFetchError, parse_date
from app.models import Cve

CVE_ID = re.compile(r"^CVE-[0-9]{4}-[0-9]{4,}$", re.IGNORECASE)
SCORE_DATE = re.compile(r"(?:publish|score)[_-]?date\s*[:=]\s*(\d{4}-\d{2}-\d{2})", re.I)


class EpssIngester(BaseIngester):
    """Load daily EPSS scores for CVEs already present in the database."""

    def __init__(
        self,
        session: Session,
        *,
        url: str | None = None,
        batch_size: int = 500,
        **kwargs: Any,
    ) -> None:
        settings = get_settings()
        self.url = url or settings.epss_csv_url
        if batch_size < 1:
            raise ValueError("EPSS batch_size must be positive")
        self.batch_size = batch_size
        super().__init__(session, "epss", **kwargs)

    def run(self) -> int:
        """Fetch the daily compressed CSV, update bounded CVE batches, and report rows."""

        try:
            response = self.fetch_response(self.url)
            if response.status_code in {301, 302, 303, 307, 308}:
                location = response.headers.get("Location")
                target = urljoin(self.url, location or "")
                original, redirected = urlparse(self.url), urlparse(target)
                if (
                    not location
                    or original.scheme != "https"
                    or redirected.scheme != "https"
                    or redirected.hostname != original.hostname
                ):
                    self._mark_failure(response.status_code, "UnsafeRedirect")
                    raise SourceFetchError("EPSS CSV redirected outside its configured HTTPS host.")
                response = self.fetch_response(target)
            try:
                raw_content = response.content
                if raw_content.startswith(b"\x1f\x8b"):
                    raw_content = gzip.decompress(raw_content)
                content = raw_content.decode("utf-8-sig")
            except (OSError, UnicodeDecodeError) as exc:
                self._mark_failure(response.status_code, "InvalidCSV")
                raise SourceFetchError("EPSS CSV could not be decoded.") from exc

            score_date, rows = self._parse_csv(content)
            updated_count = 0
            batch: list[tuple[str, Decimal, Decimal]] = []
            fetched_count = 0
            for row in rows:
                batch.append(row)
                fetched_count += 1
                if len(batch) == self.batch_size:
                    updated_count += self._update_batch(batch, score_date)
                    batch.clear()
            if batch:
                updated_count += self._update_batch(batch, score_date)

            self.session.commit()
            self.stats.records_fetched += fetched_count
            self.stats.changed_records += updated_count
            self.mark_success(datetime.combine(score_date, time.min, tzinfo=UTC))
            return updated_count
        except Exception:
            self.rollback_run()
            raise
        finally:
            self.close()

    @staticmethod
    def _parse_csv(content: str) -> tuple[date, Iterator[tuple[str, Decimal, Decimal]]]:
        """Read publication metadata and validated cve/epss/percentile CSV rows."""

        score_date = None
        for line in io.StringIO(content):
            if line.startswith("#"):
                match = SCORE_DATE.search(line)
                if match:
                    score_date = parse_date(match.group(1))
        data_lines = (
            line for line in io.StringIO(content) if line.strip() and not line.startswith("#")
        )
        reader = csv.DictReader(data_lines)
        if not {"cve", "epss", "percentile"}.issubset(reader.fieldnames or []):
            raise SourceFetchError("EPSS CSV is missing required columns.")

        def valid_rows() -> Iterator[tuple[str, Decimal, Decimal]]:
            found_row = False
            for row in reader:
                cve_id = row.get("cve")
                if not isinstance(cve_id, str) or not CVE_ID.fullmatch(cve_id):
                    continue
                try:
                    score = Decimal(row["epss"])
                    percentile = Decimal(row["percentile"])
                except (InvalidOperation, TypeError) as exc:
                    raise SourceFetchError("EPSS CSV contains an invalid score.") from exc
                if not (Decimal(0) <= score <= Decimal(1)) or not (
                    Decimal(0) <= percentile <= Decimal(1)
                ):
                    raise SourceFetchError("EPSS CSV score values must be between zero and one.")
                found_row = True
                yield cve_id.upper(), score, percentile
            if not found_row:
                raise SourceFetchError("EPSS CSV contains no valid CVE score rows.")

        return score_date or datetime.now(UTC).date(), valid_rows()

    def _update_batch(self, batch: list[tuple[str, Decimal, Decimal]], score_date: date) -> int:
        scores = {cve_id: score for cve_id, score, _ in batch}
        percentiles = {cve_id: percentile for cve_id, _, percentile in batch}
        cve_ids = list(scores)
        statement = (
            update(Cve)
            .where(Cve.id.in_(cve_ids))
            .values(
                epss_score=case(scores, value=Cve.id, else_=Cve.epss_score),
                epss_percentile=case(percentiles, value=Cve.id, else_=Cve.epss_percentile),
                epss_date=score_date,
            )
        )
        result = cast(CursorResult[Any], self.session.execute(statement))
        return result.rowcount or 0
