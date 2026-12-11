"""Celery wrappers that ingest a source and verify changed CVEs."""

from __future__ import annotations

import logging
from collections.abc import Callable, Sequence
from datetime import UTC, datetime
from typing import Any, Protocol

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.core.config import get_runtime_settings
from app.core.db import SessionLocal
from app.ingestion.abusech import SOURCE as ABUSECH_SOURCE
from app.ingestion.abusech import AbuseChIngester
from app.ingestion.abusech import stats_json as abusech_stats_json
from app.ingestion.base import IngestionStats
from app.ingestion.epss import EpssIngester
from app.ingestion.ghsa import SOURCE as GHSA_SOURCE
from app.ingestion.ghsa import GhsaIngester, GithubRateLimitRetry
from app.ingestion.kev import SOURCE as KEV_SOURCE
from app.ingestion.kev import KevIngester
from app.ingestion.nvd import SOURCE as NVD_SOURCE
from app.ingestion.nvd import NvdIngester
from app.ingestion.osv import SOURCE as OSV_SOURCE
from app.ingestion.osv import OsvIngester
from app.ingestion.radar import SOURCE as RADAR_SOURCE
from app.ingestion.radar import RadarIngester
from app.ingestion.radar import stats_json as radar_stats_json
from app.models import Advisory, Cve, EnrichmentAttempt, LiveSignal, SourceHealth, SourceRecord
from app.tasks.celery_app import celery_app
from app.tasks.enrichment_queue import (
    complete_enrichment_step,
    enqueue_cve_enrichment,
    initialize_pending_steps,
)
from app.verification.engine import verify_cve
from app.verification.rules import is_active_evidence

logger = logging.getLogger(__name__)


class _Ingester(Protocol):
    stats: IngestionStats

    def run(self) -> int: ...


def _run_ingestion(
    source: str,
    ingester_factory: Callable[[Session], _Ingester],
) -> dict[str, int]:
    started_at = datetime.now(UTC)
    with SessionLocal() as session:
        ingester = ingester_factory(session)
        changed = ingester.run()
        stats = ingester.stats
        changed_ids = _changed_cve_ids(session, source, started_at)
        for cve_id in changed_ids:
            verify_cve(session, cve_id)
        session.commit()
        family_counts = _source_family_counts(session, changed_ids)
    queued = sum(
        enqueue_cve_enrichment(cve_id) == "queued"
        for cve_id, family_count in family_counts.items()
        if family_count < 2
    )
    result = {
        "changed": changed,
        "verified": len(changed_ids),
        "enqueued": queued,
        "fetched": stats.records_fetched,
        "kept": stats.kept_records,
        "unchanged_hash": stats.unchanged_records,
        "minimal_cve_created": stats.cves_created,
        "withdrawn": stats.withdrawn_records,
    }
    result.update({f"skipped_{reason}": count for reason, count in stats.skipped_reasons.items()})
    return result


def _changed_cve_ids(session: Session, source: str, started_at: datetime) -> list[str]:
    """Include every CVE alias on changed advisory records, not just the primary alias."""

    changed_ids = {
        cve_id
        for cve_id in session.scalars(
            select(SourceRecord.cve_id)
            .where(
                SourceRecord.source == source,
                SourceRecord.is_current.is_(True),
                SourceRecord.fetched_at >= started_at,
            )
            .distinct()
        ).all()
        if cve_id is not None
    }
    if source in {"ghsa", "osv"}:
        changed_aliases = session.scalars(
            select(Advisory.aliases)
            .join(SourceRecord, SourceRecord.id == Advisory.source_record_id)
            .where(
                Advisory.source == source,
                SourceRecord.is_current.is_(True),
                SourceRecord.fetched_at >= started_at,
            )
        ).all()
        for aliases in changed_aliases:
            changed_ids.update(alias for alias in aliases if session.get(Cve, alias) is not None)
    return sorted(changed_ids)


def _source_family_counts(session: Session, cve_ids: Sequence[str]) -> dict[str, int]:
    """Count active evidence families, resolving stored advisory aliases as well."""

    if not cve_ids:
        return {}
    records = session.scalars(select(SourceRecord).where(SourceRecord.cve_id.in_(cve_ids))).all()
    families: dict[str, set[str]] = {cve_id: set() for cve_id in cve_ids}
    for record in records:
        if is_active_evidence(record) and record.cve_id in families:
            families[record.cve_id].add(record.family)
    aliases = session.execute(
        select(Advisory.aliases, SourceRecord)
        .join(SourceRecord, SourceRecord.id == Advisory.source_record_id)
        .where(
            Advisory.aliases.overlap(cve_ids),
            Advisory.withdrawn_at.is_(None),
            SourceRecord.is_current.is_(True),
            SourceRecord.withdrawn_at.is_(None),
        )
    ).all()
    for advisory_aliases, record in aliases:
        if not is_active_evidence(record):
            continue
        for cve_id in cve_ids:
            if cve_id in advisory_aliases:
                families[cve_id].add(record.family)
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


@celery_app.task(name="vulnwatch.ingest_ghsa", rate_limit=_ghsa_rate_limit)  # type: ignore[untyped-decorator]
def ingest_ghsa() -> dict[str, int]:
    """Fetch GHSA and verify CVEs whose source records changed in this run."""

    try:
        return _run_ingestion(GHSA_SOURCE, GhsaIngester)
    except GithubRateLimitRetry as exc:
        raise ingest_ghsa.retry(countdown=exc.retry_after, max_retries=12) from exc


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


def _run_live_ingestion(
    source: str, factory: Callable[[Session], Any], serialize: Callable[[Any], dict[str, Any]]
) -> dict[str, Any]:
    """Run one live source independently and publish only display-safe events."""
    if get_runtime_settings().live_demo:
        return {"skipped": "demo_mode"}
    started_at = datetime.now(UTC)
    with SessionLocal() as session:
        stats = factory(session).run()
        health = session.get(SourceHealth, source)
        signals = session.scalars(
            select(LiveSignal)
            .where(LiveSignal.source == source, LiveSignal.fetched_at >= started_at)
            .order_by(LiveSignal.id)
            .limit(100)
        ).all()
        if health is not None:
            from redis.exceptions import RedisError

            from app.api.v1.live import (
                _signal_item,
                invalidate_live_response_cache,
                publish_live_event,
            )
            from app.core.redis import get_redis

            try:
                redis_client = get_redis()
                invalidate_live_response_cache(redis_client)
                now = datetime.now(UTC)
                for signal in signals:
                    item = _signal_item(signal, health, now).model_dump(mode="json")
                    publish_live_event(redis_client, "signal", item, signal.id)
                publish_live_event(
                    redis_client,
                    "source_state",
                    {
                        "source": source,
                        "name": health.display_name,
                        "state": health.state,
                        "state_label": health.state,
                        "last_updated": (
                            health.last_success_at.isoformat()
                            if health.last_success_at is not None
                            else None
                        ),
                        "attribution": health.attribution_text,
                    },
                )
            except RedisError:
                logger.warning("Redis pub/sub unavailable after live ingestion for %s.", source)
        return serialize(stats)


@celery_app.task(name="vulnwatch.ingest_live_radar")  # type: ignore[untyped-decorator]
def ingest_live_radar() -> dict[str, Any]:
    """Ingest Cloudflare Radar on its isolated live-radar queue."""
    return _run_live_ingestion(RADAR_SOURCE, RadarIngester, radar_stats_json)


@celery_app.task(name="vulnwatch.ingest_live_abusech")  # type: ignore[untyped-decorator]
def ingest_live_abusech() -> dict[str, Any]:
    """Ingest URLhaus and ThreatFox on their isolated abuse.ch queue."""
    return _run_live_ingestion(ABUSECH_SOURCE, AbuseChIngester, abusech_stats_json)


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
        ("nvd", "vulnwatch.enrich_nvd_cve", "nvd"),
        ("ghsa", "vulnwatch.enrich_ghsa_cve", "ghsa"),
        ("osv", "vulnwatch.match_osv_alias", "aliases"),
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
            record_enrichment_attempt(
                session, normalized_id, "nvd", "found" if found else "not_found"
            )
            session.commit()
            _verify_after_enrichment(session, normalized_id)
        return {"cve_id": normalized_id, "changed": changed}
    except Exception as exc:
        outcome = "rate_limited" if "429" in str(exc) or "403" in str(exc) else "error"
        with SessionLocal() as session:
            record_enrichment_attempt(session, normalized_id, "nvd", outcome, type(exc).__name__)
            session.commit()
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
            found = (
                session.scalar(
                    select(SourceRecord.id)
                    .where(
                        SourceRecord.source == "ghsa",
                        SourceRecord.cve_id == normalized_id,
                        SourceRecord.is_current.is_(True),
                        SourceRecord.withdrawn_at.is_(None),
                    )
                    .limit(1)
                )
                is not None
            )
            record_enrichment_attempt(
                session, normalized_id, "ghsa", "found" if found else "not_found"
            )
            session.commit()
            _verify_after_enrichment(session, normalized_id)
        return {"cve_id": normalized_id, "changed": changed}
    except GithubRateLimitRetry as exc:
        with SessionLocal() as session:
            record_enrichment_attempt(session, normalized_id, "ghsa", "rate_limited", "rate limit")
            session.commit()
        raise enrich_ghsa_cve.retry(countdown=exc.retry_after, max_retries=12) from exc
    except Exception as exc:
        with SessionLocal() as session:
            record_enrichment_attempt(session, normalized_id, "ghsa", "error", type(exc).__name__)
            session.commit()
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
            record_enrichment_attempt(
                session, normalized_id, "osv", "found" if matches else "not_found"
            )
            _verify_after_enrichment(session, normalized_id)
        return {"cve_id": normalized_id, "advisories_matched": matches}
    except Exception as exc:
        with SessionLocal() as session:
            record_enrichment_attempt(session, normalized_id, "osv", "error", type(exc).__name__)
            session.commit()
        logger.warning("OSV alias match failed for %s (%s)", normalized_id, type(exc).__name__)
        return {"cve_id": normalized_id, "error": type(exc).__name__}
    finally:
        complete_enrichment_step(normalized_id, "osv")


def record_enrichment_attempt(
    session: Session,
    cve_id: str,
    source: str,
    outcome: str,
    last_error: str | None = None,
) -> None:
    """Persist every targeted enrichment result without storing secrets."""

    row = session.get(EnrichmentAttempt, (cve_id, source))
    if row is None:
        now = datetime.now(UTC)
        row = EnrichmentAttempt(
            cve_id=cve_id,
            source=source,
            attempts=1,
            first_attempt_at=now,
            last_attempt_at=now,
        )
        session.add(row)
    else:
        row.attempts += 1
        row.last_attempt_at = datetime.now(UTC)
    row.outcome = outcome
    row.last_error = last_error[:300] if last_error else None
