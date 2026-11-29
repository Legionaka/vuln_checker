"""Bounded, idempotent admission for low-priority CVE enrichment jobs."""

from __future__ import annotations

import logging
import time
from typing import Literal

from redis.exceptions import RedisError

from app.core.config import get_settings
from app.core.redis import get_redis
from app.tasks.celery_app import celery_app

logger = logging.getLogger(__name__)

RESERVATION_KEY = "vulnwatch:enrichment:reservations"
RESERVATION_TTL_SECONDS = 24 * 60 * 60
EnqueueResult = Literal["queued", "already_queued", "full", "unavailable"]

_RESERVE_SCRIPT = """
local now = tonumber(ARGV[1])
redis.call('ZREMRANGEBYSCORE', KEYS[1], '-inf', now)
if redis.call('ZSCORE', KEYS[1], ARGV[2]) then return 0 end
if redis.call('ZCARD', KEYS[1]) >= tonumber(ARGV[3]) then return -1 end
redis.call('ZADD', KEYS[1], now + tonumber(ARGV[4]), ARGV[2])
return 1
"""


def _release(cve_id: str) -> None:
    try:
        get_redis().zrem(RESERVATION_KEY, cve_id.upper())
    except RedisError:
        logger.exception("Could not release enrichment reservation for %s", cve_id.upper())


def enqueue_cve_enrichment(cve_id: str) -> EnqueueResult:
    """Reserve queue capacity and publish one low-priority task."""

    normalized_id = cve_id.upper()
    try:
        reserved = int(
            get_redis().eval(
                _RESERVE_SCRIPT,
                1,
                RESERVATION_KEY,
                time.time(),
                normalized_id,
                get_settings().enrichment_queue_max_depth,
                RESERVATION_TTL_SECONDS,
            )
        )
    except RedisError:
        logger.exception("Could not reserve enrichment for %s", normalized_id)
        return "unavailable"

    if reserved == 0:
        return "already_queued"
    if reserved < 0:
        return "full"

    try:
        celery_app.send_task(
            "vulnwatch.enrich_cve",
            args=[normalized_id],
            queue="nvd",
            priority=9,
        )
    except Exception:
        _release(normalized_id)
        logger.exception("Could not enqueue enrichment for %s", normalized_id)
        return "unavailable"
    return "queued"


def release_cve_enrichment(cve_id: str) -> None:
    """Release one reservation after the task finishes."""

    _release(cve_id)
