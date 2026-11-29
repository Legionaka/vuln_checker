"""Celery wrappers that ingest a source and verify changed CVEs."""

from __future__ import annotations

from collections.abc import Callable
from datetime import UTC, datetime
from typing import Protocol

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.core.db import SessionLocal
from app.ingestion.epss import EpssIngester
from app.ingestion.ghsa import SOURCE as GHSA_SOURCE
from app.ingestion.ghsa import GhsaIngester
from app.ingestion.kev import SOURCE as KEV_SOURCE
from app.ingestion.kev import KevIngester
from app.ingestion.nvd import SOURCE as NVD_SOURCE
from app.ingestion.nvd import NvdIngester
from app.ingestion.osv import SOURCE as OSV_SOURCE
from app.ingestion.osv import OsvIngester
from app.models import Cve, SourceHealth, SourceRecord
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


@celery_app.task(name="vulnwatch.ingest_ghsa")  # type: ignore[untyped-decorator]
def ingest_ghsa() -> dict[str, int]:
    """Fetch GHSA and verify CVEs whose source records changed in this run."""

    return _run_ingestion(GHSA_SOURCE, GhsaIngester)


@celery_app.task(name="vulnwatch.ingest_osv")  # type: ignore[untyped-decorator]
def ingest_osv() -> dict[str, int]:
    """Fetch OSV and verify CVEs whose source records changed in this run."""

    return _run_ingestion(OSV_SOURCE, OsvIngester)


@celery_app.task(name="vulnwatch.ingest_epss")  # type: ignore[untyped-decorator]
def ingest_epss() -> dict[str, int]:
    """Refresh EPSS scores and recalculate confidence for CVEs in its current dataset."""

    with SessionLocal() as session:
        changed = EpssIngester(session).run()
        health = session.get(SourceHealth, "epss")
        score_date = health.last_success_at.date() if health and health.last_success_at else None
        cve_ids = (
            session.execute(
                select(Cve.id)
                .where(Cve.epss_date == score_date, Cve.epss_score.is_not(None))
                .order_by(Cve.id)
            )
            .scalars()
            .all()
            if score_date is not None
            else []
        )
        for cve_id in cve_ids:
            verify_cve(session, cve_id)
        session.commit()
    return {"changed": changed, "verified": len(cve_ids)}
