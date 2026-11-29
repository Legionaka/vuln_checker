"""Celery wrappers that ingest a source and verify changed CVEs."""

from __future__ import annotations

from collections.abc import Callable
from datetime import UTC, datetime
from typing import Protocol

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.core.db import SessionLocal
from app.ingestion.kev import SOURCE as KEV_SOURCE
from app.ingestion.kev import KevIngester
from app.ingestion.nvd import SOURCE as NVD_SOURCE
from app.ingestion.nvd import NvdIngester
from app.models import SourceRecord
from app.tasks.celery_app import celery_app
from app.verification.engine import verify_cve


class _Ingester(Protocol):
    def run(self) -> int: ...


def _run_ingestion(
    source: str,
    ingester_factory: Callable[[Session], _Ingester],
) -> dict[str, int]:
    started_at = datetime.now(UTC)
    with SessionLocal() as session:
        changed = ingester_factory(session).run()
        changed_ids = (
            session.execute(
                select(SourceRecord.cve_id)
                .where(
                    SourceRecord.source == source,
                    SourceRecord.is_current.is_(True),
                    SourceRecord.fetched_at >= started_at,
                )
                .distinct()
                .order_by(SourceRecord.cve_id)
            )
            .scalars()
            .all()
        )
        for cve_id in changed_ids:
            verify_cve(session, cve_id)
        session.commit()
    return {"changed": changed, "verified": len(changed_ids)}


@celery_app.task(name="vulnwatch.ingest_kev")  # type: ignore[untyped-decorator]
def ingest_kev() -> dict[str, int]:
    """Fetch KEV and verify CVEs whose source records changed in this run."""

    return _run_ingestion(KEV_SOURCE, KevIngester)


@celery_app.task(name="vulnwatch.ingest_nvd")  # type: ignore[untyped-decorator]
def ingest_nvd() -> dict[str, int]:
    """Fetch NVD and verify CVEs whose source records changed in this run."""

    return _run_ingestion(NVD_SOURCE, NvdIngester)
