"""CISA Known Exploited Vulnerabilities catalog ingestion."""

from __future__ import annotations

from datetime import UTC, datetime
from typing import Any

from sqlalchemy import case, func, select, update
from sqlalchemy.dialects.postgresql import insert
from sqlalchemy.orm import Session

from app.core.config import get_settings
from app.ingestion.base import BaseIngester, SourceFetchError, parse_date, parse_datetime
from app.models import Cve, SourceRecord

SOURCE = "cisa_kev"
FAMILY = "kev"


class KevIngester(BaseIngester):
    """Fetch and normalize the CISA KEV JSON catalog."""

    def __init__(self, session: Session, **kwargs: Any) -> None:
        settings = get_settings()
        self.url = kwargs.pop("url", settings.kev_feed_url)
        super().__init__(session, SOURCE, **kwargs)

    def run(self) -> int:
        """Ingest all KEV entries and return the number whose source data changed."""

        try:
            payload = self.fetch_json(self.url)
            entries = payload.get("vulnerabilities")
            if not isinstance(entries, list):
                raise SourceFetchError("CISA KEV response has no vulnerabilities array.")
            if payload.get("count") is not None and payload["count"] != len(entries):
                raise SourceFetchError("CISA KEV count does not match its vulnerabilities array.")

            present_ids: set[str] = set()
            changed_count = 0
            for raw_entry in entries:
                if not isinstance(raw_entry, dict):
                    raise SourceFetchError("CISA KEV contains an invalid vulnerability entry.")
                cve_id = raw_entry.get("cveID")
                if not isinstance(cve_id, str):
                    raise SourceFetchError("CISA KEV entry has no cveID.")
                cve_id = cve_id.upper()
                present_ids.add(cve_id)
                self.count_record(cve_id, cve_id, raw_entry)
                changed = self._ingest_entry(cve_id, raw_entry)
                changed_count += int(changed)

            self._mark_withdrawn(present_ids)
            self.session.commit()
            self.mark_success(parse_datetime(payload.get("dateReleased")))
            return changed_count
        except Exception:
            self.session.rollback()
            raise
        finally:
            self.close()

    def _ingest_entry(self, cve_id: str, raw_entry: dict[str, Any]) -> bool:
        if not self.source_record_changed(cve_id, raw_entry):
            return False

        vendor = raw_entry.get("vendorProject")
        product = raw_entry.get("product")
        affected = (
            [{"vendor": vendor, "product": product, "versions": []}]
            if isinstance(vendor, str) and isinstance(product, str)
            else []
        )
        title = raw_entry.get("vulnerabilityName") or raw_entry.get("shortDescription")
        description = raw_entry.get("shortDescription")
        values = {
            "id": cve_id,
            "title": title[:200] if isinstance(title, str) else None,
            "description": description if isinstance(description, str) else None,
            "in_kev": True,
            "kev_date_added": parse_date(raw_entry.get("dateAdded")),
            "kev_due_date": parse_date(raw_entry.get("dueDate")),
            "affected": affected,
        }
        statement = insert(Cve).values(**values)
        statement = statement.on_conflict_do_update(
            index_elements=[Cve.id],
            set_={
                "title": func.coalesce(Cve.title, statement.excluded.title),
                "description": func.coalesce(Cve.description, statement.excluded.description),
                "in_kev": True,
                "kev_date_added": statement.excluded.kev_date_added,
                "kev_due_date": statement.excluded.kev_due_date,
                "affected": case(
                    (Cve.affected == [], statement.excluded.affected), else_=Cve.affected
                ),
            },
        )
        self.session.execute(statement)
        self.store_source_record(
            family=FAMILY,
            external_id=cve_id,
            cve_id=cve_id,
            payload=raw_entry,
            source_modified_at=parse_datetime(raw_entry.get("dateAdded")),
        )
        return True

    def _mark_withdrawn(self, present_ids: set[str]) -> None:
        """Mark catalog removals withdrawn while retaining their raw history."""

        records = self.session.execute(
            select(SourceRecord).where(
                SourceRecord.source == SOURCE,
                SourceRecord.is_current.is_(True),
                SourceRecord.withdrawn_at.is_(None),
            )
        ).scalars()
        withdrawn_at = datetime.now(UTC)
        for record in records:
            if record.external_id in present_ids:
                continue
            record.withdrawn_at = withdrawn_at
            self.session.execute(update(Cve).where(Cve.id == record.cve_id).values(in_kev=False))
