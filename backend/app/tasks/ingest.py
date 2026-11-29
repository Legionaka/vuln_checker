"""Celery wrappers that ingest a source and verify changed CVEs."""

from __future__ import annotations

from collections.abc import Callable, Sequence
from datetime import UTC, datetime
from typing import Protocol

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.core.config import get_settings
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
from app.models import Advisory, Cve, SourceHealth, SourceRecord
from app.tasks.celery_app import celery_app
from app.tasks.enrichment_queue import enqueue_cve_enrichment, release_cve_enrichment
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
        family_counts = _source_family_counts(session, changed_ids)
    queued = sum(
        enqueue_cve_enrichment(cve_id) == "queued"
        for cve_id, family_count in family_counts.items()
        if family_count < 2
    )
    return {"changed": changed, "verified": len(changed_ids), "enqueued": queued}


def _source_family_counts(session: Session, cve_ids: Sequence[str]) -> dict[str, int]:
    """Count active evidence families, resolving stored advisory aliases as well."""

    if not cve_ids:
        return {}
    records = session.execute(
        select(SourceRecord.cve_id, SourceRecord.family)
        .where(
            SourceRecord.cve_id.in_(cve_ids),
            SourceRecord.is_current.is_(True),
            SourceRecord.withdrawn_at.is_(None),
            SourceRecord.family != "score",
        )
    ).all()
    families: dict[str, set[str]] = {cve_id: set() for cve_id in cve_ids}
    for cve_id, family in records:
        families[cve_id].add(family)
    aliases = session.execute(
        select(Advisory.aliases, SourceRecord.family)
        .join(SourceRecord, SourceRecord.id == Advisory.source_record_id)
        .where(
            Advisory.aliases.overlap(cve_ids),
            Advisory.withdrawn_at.is_(None),
            SourceRecord.is_current.is_(True),
            SourceRecord.withdrawn_at.is_(None),
        )
    ).all()
    for advisory_aliases, family in aliases:
        for cve_id in cve_ids:
            if cve_id in advisory_aliases:
                families[cve_id].add(family)
    return {cve_id: len(value) for cve_id, value in families.items()}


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


_enrichment_rate_limit = "1/s" if get_settings().github_token else "1/m"


@celery_app.task(
    name="vulnwatch.enrich_cve",
    acks_late=True,
    reject_on_worker_lost=True,
    rate_limit=_enrichment_rate_limit,
)  # type: ignore[untyped-decorator]
def enrich_cve(cve_id: str) -> dict[str, int | str]:
    """Target one CVE across NVD and GHSA, then verify using stored OSV aliases."""

    normalized_id = cve_id.upper()
    outcome: dict[str, int | str] = {"cve_id": normalized_id, "nvd_changed": 0, "ghsa_changed": 0}
    try:
        with SessionLocal() as session:
            if session.get(Cve, normalized_id) is None:
                outcome["result"] = "missing_cve"
                return outcome

            for source, ingester in (
                (NVD_SOURCE, NvdIngester),
                (GHSA_SOURCE, GhsaIngester),
            ):
                try:
                    changed = ingester(session).ingest_cve(normalized_id)
                    outcome[f"{source}_changed"] = changed
                except Exception as exc:
                    # Keep one source's outage from blocking enrichment through the other.
                    outcome[f"{source}_error"] = type(exc).__name__

            osv_advisory_count = len(
                session.execute(
                    select(Advisory.id).where(
                        Advisory.source == OSV_SOURCE,
                        Advisory.aliases.contains([normalized_id]),
                        Advisory.withdrawn_at.is_(None),
                    )
                ).all()
            )
            outcome["osv_advisories_matched"] = osv_advisory_count
            verify_cve(session, normalized_id)
            session.commit()
            outcome["result"] = "verified"
            return outcome
    finally:
        release_cve_enrichment(normalized_id)
