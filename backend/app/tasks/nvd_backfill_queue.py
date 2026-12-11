"""Redis-backed deduplication for the isolated NVD text backfill queue."""

from __future__ import annotations

import logging
from typing import Literal

from redis.exceptions import RedisError

from app.core.redis import get_redis
from app.tasks.celery_app import celery_app

logger = logging.getLogger(__name__)
LOCK_PREFIX = "vulnwatch:nvd-backfill:queued:"
LOCK_TTL_SECONDS = 24 * 60 * 60
BackfillEnqueueResult = Literal["queued", "already_queued", "unavailable"]


def enqueue_nvd_backfill(cve_id: str) -> BackfillEnqueueResult:
    """Admit one CVE lookup without placing work on periodic-ingestion queues."""
    normalized_id = cve_id.upper()
    redis = get_redis()
    key = f"{LOCK_PREFIX}{normalized_id}"
    try:
        reserved = redis.set(key, "1", nx=True, ex=LOCK_TTL_SECONDS)
    except RedisError as exc:
        logger.warning("Could not reserve NVD backfill slot (%s)", type(exc).__name__)
        return "unavailable"
    if not reserved:
        return "already_queued"
    try:
        celery_app.send_task(
            "vulnwatch.enrich_nvd_backfill_cve",
            args=[normalized_id],
            queue="nvd_backfill",
            priority=9,
        )
    except Exception as exc:
        try:
            redis.delete(key)
        except RedisError:
            pass
        logger.warning("Could not dispatch NVD backfill task (%s)", type(exc).__name__)
        return "unavailable"
    return "queued"


def release_nvd_backfill(cve_id: str) -> None:
    """Release a CVE reservation after its task has recorded an outcome."""
    try:
        get_redis().delete(f"{LOCK_PREFIX}{cve_id.upper()}")
    except RedisError as exc:
        logger.warning("Could not release NVD backfill reservation (%s)", type(exc).__name__)
