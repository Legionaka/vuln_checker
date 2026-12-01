"""Celery wrappers that ingest a source and verify changed CVEs."""

from __future__ import annotations

import logging
from collections.abc import Callable, Sequence
from datetime import UTC, datetime
from typing import Protocol

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.core.config import get_runtime_settings
from app.core.db import SessionLocal
from app.ingestion.epss import EpssIngester
from app.ingestion.ghsa import SOURCE as GHSA_SOURCE
from app.ingestion.ghsa import GhsaIngester, GithubRateLimitRetry
from app.ingestion.kev import SOURCE as KEV_SOURCE
from app.ingestion.kev import KevIngester
from app.ingestion.nvd import SOURCE as NVD_SOURCE
from app.ingestion.nvd import NvdIngester
from app.ingestion.osv import SOURCE as OSV_SOURCE
from app.ingestion.osv import OsvIngester
from app.models import Advisory, Cve, SourceHealth, SourceRecord
from app.tasks.celery_app import celery_app
from app.tasks.enrichment_queue import (
    complete_enrichment_step,
    enqueue_cve_enrichment,
    initialize_pending_steps,
)
from app.verification.engine import verify_cve

logger = logging.getLogger(__name__)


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


_ghsa_rate_limit = "1/s" if get_runtime_settings().github_token else "1/m"


@celery_app.task(
    name="vulnwatch.ingest_ghsa", rate_limit=_ghsa_rate_limit
)  # type: ignore[untyped-decorator]
def ingest_ghsa() -> dict[str, int]:
    """Fetch GHSA and verify CVEs whose source records changed in this run."""

    try:
        return _run_ingestion(GHSA_SOURCE, GhsaIngester)
    except GithubRateLimitRetry as exc:
        raise ingest_ghsa.retry(countdown=exc.retry_after, max_retries=12)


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


@celery_app.task(
    name="vulnwatch.enrich_cve",
    acks_late=True,
    reject_on_worker_lost=True,
)  # type: ignore[untyped-decorator]
def enrich_cve(cve_id: str) -> dict[str, int | str]:
    """Dispatch independent source-specific enrichment steps for one CVE."""

    normalized_id = cve_id.upper()
    initialize_pending_steps(normalized_id)
    dispatched = 0
    for step, task_name, queue in (
        ("nvd", "vulnwatch.enrich_nvd_cve", "enrichment"),
        ("ghsa", "vulnwatch.enrich_ghsa_cve", "enrichment"),
        ("osv", "vulnwatch.match_osv_alias", "enrichment"),
    ):
        try:
            celery_app.send_task(
                task_name,
                args=[normalized_id],
                queue=queue,
                priority=9,
            )
            dispatched += 1
        except Exception as exc:
            complete_enrichment_step(normalized_id, step)
            logger.warning(
                "Could not dispatch %s enrichment for %s (%s)",
                step,
                normalized_id,
                type(exc).__name__,
            )
    return {"cve_id": normalized_id, "dispatched": dispatched}


def _verify_after_enrichment(session: Session, cve_id: str) -> None:
    if session.get(Cve, cve_id) is not None:
        verify_cve(session, cve_id)
        session.commit()


@celery_app.task(
    name="vulnwatch.enrich_nvd_cve",
    acks_late=True,
    reject_on_worker_lost=True,
)  # type: ignore[untyped-decorator]
def enrich_nvd_cve(cve_id: str) -> dict[str, int | str]:
    """Fetch and verify NVD evidence without touching periodic source health."""

    normalized_id = cve_id.upper()
    try:
        with SessionLocal() as session:
            changed = NvdIngester(session).ingest_cve(normalized_id)
            _verify_after_enrichment(session, normalized_id)
        return {"cve_id": normalized_id, "changed": changed}
    except Exception as exc:
        logger.warning("NVD enrichment failed for %s (%s)", normalized_id, type(exc).__name__)
        return {"cve_id": normalized_id, "error": type(exc).__name__}
    finally:
        complete_enrichment_step(normalized_id, "nvd")


@celery_app.task(
    name="vulnwatch.enrich_ghsa_cve",
    acks_late=True,
    reject_on_worker_lost=True,
    rate_limit=_ghsa_rate_limit,
)  # type: ignore[untyped-decorator]
def enrich_ghsa_cve(cve_id: str) -> dict[str, int | str]:
    """Fetch and verify GHSA evidence without touching periodic source health."""

    normalized_id = cve_id.upper()
    try:
        with SessionLocal() as session:
            changed = GhsaIngester(session).ingest_cve(normalized_id)
            _verify_after_enrichment(session, normalized_id)
        return {"cve_id": normalized_id, "changed": changed}
    except GithubRateLimitRetry as exc:
        raise enrich_ghsa_cve.retry(countdown=exc.retry_after, max_retries=12)
    except Exception as exc:
        logger.warning("GHSA enrichment failed for %s (%s)", normalized_id, type(exc).__name__)
        return {"cve_id": normalized_id, "error": type(exc).__name__}
    finally:
        complete_enrichment_step(normalized_id, "ghsa")


@celery_app.task(
    name="vulnwatch.match_osv_alias",
    acks_late=True,
    reject_on_worker_lost=True,
)  # type: ignore[untyped-decorator]
def match_osv_alias(cve_id: str) -> dict[str, int | str]:
    """Match already-stored OSV aliases and verify without making a network request."""

    normalized_id = cve_id.upper()
    try:
        with SessionLocal() as session:
            matches = len(
                session.execute(
                    select(Advisory.id).where(
                        Advisory.source == OSV_SOURCE,
                        Advisory.aliases.contains([normalized_id]),
                        Advisory.withdrawn_at.is_(None),
                    )
                ).all()
            )
            _verify_after_enrichment(session, normalized_id)
        return {"cve_id": normalized_id, "advisories_matched": matches}
    except Exception as exc:
        logger.warning("OSV alias match failed for %s (%s)", normalized_id, type(exc).__name__)
        return {"cve_id": normalized_id, "error": type(exc).__name__}
    finally:
        complete_enrichment_step(normalized_id, "osv")
