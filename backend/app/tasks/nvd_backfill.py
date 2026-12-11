"""Priority dispatcher and isolated task for NVD text backfill."""

from __future__ import annotations

import logging
from datetime import timedelta
from typing import Any

from sqlalchemy import and_, case, func, or_, select

from app.core.config import get_runtime_settings
from app.core.db import SessionLocal
from app.ingestion.nvd import NvdIngester
from app.models import Advisory, Cve, EnrichmentAttempt, SourceRecord
from app.tasks.celery_app import celery_app
from app.tasks.ingest import record_enrichment_attempt
from app.tasks.nvd_backfill_queue import enqueue_nvd_backfill, release_nvd_backfill
from app.verification.engine import verify_cve

logger = logging.getLogger(__name__)
NVD_BACKFILL_INTERVAL_SECONDS = 60
NVD_BACKFILL_BATCH_WITH_KEY = 100
NVD_BACKFILL_BATCH_WITHOUT_KEY = 10
NOT_FOUND_FINAL_ATTEMPTS = 3
NOT_FOUND_FINAL_DAYS = 7


def _eligible_statement() -> Any:
    nvd_record_exists = (
        select(SourceRecord.id)
        .where(
            SourceRecord.cve_id == Cve.id,
            SourceRecord.source == "nvd",
            SourceRecord.is_current.is_(True),
            SourceRecord.withdrawn_at.is_(None),
        )
        .exists()
    )
    fixed_advisory_exists = (
        select(Advisory.id)
        .join(SourceRecord, SourceRecord.id == Advisory.source_record_id)
        .where(
            Advisory.cve_id == Cve.id,
            Advisory.fixed_versions != [],
            Advisory.withdrawn_at.is_(None),
            SourceRecord.is_current.is_(True),
            SourceRecord.withdrawn_at.is_(None),
        )
        .exists()
    )
    attempt_retry_delay = case(
        (EnrichmentAttempt.attempts == 1, timedelta(seconds=30)),
        (EnrichmentAttempt.attempts == 2, timedelta(seconds=60)),
        (EnrichmentAttempt.attempts == 3, timedelta(seconds=120)),
        (EnrichmentAttempt.attempts == 4, timedelta(seconds=240)),
        else_=timedelta(minutes=30),
    )
    not_found_delay = case(
        (EnrichmentAttempt.attempts == 1, timedelta(days=3)),
        (EnrichmentAttempt.attempts == 2, timedelta(days=4)),
        else_=timedelta(days=7),
    )
    due = or_(
        EnrichmentAttempt.cve_id.is_(None),
        and_(
            EnrichmentAttempt.outcome.in_(("error", "rate_limited")),
            EnrichmentAttempt.last_attempt_at <= func.now() - attempt_retry_delay,
        ),
        and_(
            EnrichmentAttempt.outcome == "not_found",
            EnrichmentAttempt.last_attempt_at <= func.now() - not_found_delay,
            or_(
                EnrichmentAttempt.attempts < NOT_FOUND_FINAL_ATTEMPTS,
                EnrichmentAttempt.first_attempt_at
                > func.now() - timedelta(days=NOT_FOUND_FINAL_DAYS),
            ),
        ),
    )
    return (
        select(Cve.id)
        .outerjoin(
            EnrichmentAttempt,
            and_(EnrichmentAttempt.cve_id == Cve.id, EnrichmentAttempt.source == "nvd"),
        )
        .where(~nvd_record_exists, due)
        .order_by(
            Cve.in_kev.desc(),
            fixed_advisory_exists.desc(),
            Cve.epss_score.desc().nullslast(),
            Cve.updated_at.desc(),
            Cve.id,
        )
    )


@celery_app.task(name="vulnwatch.dispatch_nvd_backfill")  # type: ignore[untyped-decorator]
def dispatch_nvd_backfill() -> dict[str, int | bool]:
    """Admit due CVEs in priority order without blocking ingestion queues."""
    settings = get_runtime_settings()
    batch_size = (
        NVD_BACKFILL_BATCH_WITH_KEY if settings.nvd_api_key else NVD_BACKFILL_BATCH_WITHOUT_KEY
    )
    with SessionLocal() as session:
        statement = _eligible_statement()
        eligible = (
            session.scalar(select(func.count()).select_from(statement.order_by(None).subquery()))
            or 0
        )
        cve_ids = session.scalars(statement.limit(batch_size)).all()

    queued = already_queued = unavailable = 0
    for cve_id in cve_ids:
        result = enqueue_nvd_backfill(cve_id)
        if result == "queued":
            queued += 1
        elif result == "already_queued":
            already_queued += 1
        else:
            unavailable += 1
    logger.info(
        "NVD backfill dispatch: eligible=%d queued=%d already_queued=%d "
        "unavailable=%d key_present=%s",
        eligible,
        queued,
        already_queued,
        unavailable,
        bool(settings.nvd_api_key),
    )
    return {
        "eligible": int(eligible),
        "queued": queued,
        "already_queued": already_queued,
        "unavailable": unavailable,
        "key_present": bool(settings.nvd_api_key),
    }


def _finish_attempt(cve_id: str) -> None:
    """Recompute current evidence status after any NVD attempt."""
    with SessionLocal() as session:
        if session.get(Cve, cve_id) is not None:
            verify_cve(session, cve_id)
            session.commit()


@celery_app.task(
    name="vulnwatch.enrich_nvd_backfill_cve",
    acks_late=True,
    reject_on_worker_lost=True,
)  # type: ignore[untyped-decorator]
def enrich_nvd_backfill_cve(cve_id: str) -> dict[str, int | str]:
    """Perform one NVD cveId lookup and persist its outcome and verification."""
    normalized_id = cve_id.upper()
    outcome = "error"
    changed = 0
    try:
        with SessionLocal() as session:
            changed = NvdIngester(session).ingest_cve(normalized_id)
            found = (
                session.scalar(
                    select(SourceRecord.id)
                    .where(
                        SourceRecord.source == "nvd",
                        SourceRecord.cve_id == normalized_id,
                        SourceRecord.is_current.is_(True),
                        SourceRecord.withdrawn_at.is_(None),
                    )
                    .limit(1)
                )
                is not None
            )
            outcome = "found" if found else "not_found"
            record_enrichment_attempt(session, normalized_id, "nvd", outcome)
            session.commit()
        _finish_attempt(normalized_id)
    except Exception as exc:
        message = str(exc)
        outcome = "rate_limited" if "429" in message or "403" in message else "error"
        with SessionLocal() as session:
            record_enrichment_attempt(session, normalized_id, "nvd", outcome, type(exc).__name__)
            session.commit()
        _finish_attempt(normalized_id)
        logger.warning(
            "NVD backfill attempt failed for %s (%s, %s)",
            normalized_id,
            outcome,
            type(exc).__name__,
        )
    finally:
        release_nvd_backfill(normalized_id)

    return {"cve_id": normalized_id, "changed": changed, "outcome": outcome}
