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
PENDING_KEY_PREFIX = "vulnwatch:enrichment:pending:"
ENRICHMENT_STEPS = ("nvd", "ghsa", "osv")
EnqueueResult = Literal["queued", "already_queued", "full", "unavailable"]

_RESERVE_SCRIPT = """
local now = tonumber(ARGV[1])
redis.call('ZREMRANGEBYSCORE', KEYS[1], '-inf', now)
if redis.call('ZSCORE', KEYS[1], ARGV[2]) then return 0 end
if redis.call('ZCARD', KEYS[1]) >= tonumber(ARGV[3]) then return -1 end
redis.call('ZADD', KEYS[1], now + tonumber(ARGV[4]), ARGV[2])
redis.call('SADD', KEYS[2], 'nvd', 'ghsa', 'osv')
redis.call('EXPIRE', KEYS[2], tonumber(ARGV[4]))
return 1
"""

_COMPLETE_SCRIPT = """
redis.call('SREM', KEYS[2], ARGV[2])
if redis.call('SCARD', KEYS[2]) == 0 then
    redis.call('DEL', KEYS[2])
    redis.call('ZREM', KEYS[1], ARGV[1])
    return 1
end
return 0
"""


def enqueue_cve_enrichment(cve_id: str) -> EnqueueResult:
    """Reserve queue capacity and publish one low-priority task."""

    normalized_id = cve_id.upper()
    try:
        reserved = int(
            get_redis().eval(
                _RESERVE_SCRIPT,
                2,
                RESERVATION_KEY,
                f"{PENDING_KEY_PREFIX}{normalized_id}",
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
            queue="celery",
            priority=9,
        )
    except Exception:
        release_cve_enrichment(normalized_id)
        logger.exception("Could not enqueue enrichment for %s", normalized_id)
        return "unavailable"
    return "queued"


def enqueue_nvd_cve_enrichment(cve_id: str) -> EnqueueResult:
    """Reserve shared queue capacity for only the NVD step of a KEV backfill."""

    normalized_id = cve_id.upper()
    pending_key = f"{PENDING_KEY_PREFIX}{normalized_id}"
    nvd_reserve_script = _RESERVE_SCRIPT.replace(
        "redis.call('SADD', KEYS[2], 'nvd', 'ghsa', 'osv')",
        "redis.call('SADD', KEYS[2], 'nvd')",
    )
    try:
        reserved = int(
            get_redis().eval(
                nvd_reserve_script,
                2,
                RESERVATION_KEY,
                pending_key,
                time.time(),
                normalized_id,
                get_settings().enrichment_queue_max_depth,
                RESERVATION_TTL_SECONDS,
            )
        )
    except RedisError:
        logger.exception("Could not reserve NVD enrichment for %s", normalized_id)
        return "unavailable"
    if reserved == 0:
        return "already_queued"
    if reserved < 0:
        return "full"
    try:
        celery_app.send_task(
            "vulnwatch.enrich_nvd_cve",
            args=[normalized_id],
            queue="nvd",
            priority=9,
        )
    except Exception:
        release_cve_enrichment(normalized_id)
        logger.exception("Could not enqueue NVD enrichment for %s", normalized_id)
        return "unavailable"
    return "queued"


def release_cve_enrichment(cve_id: str) -> None:
    """Compatibility helper that releases all steps after an unrecoverable dispatch error."""

    normalized_id = cve_id.upper()
    try:
        redis = get_redis()
        redis.delete(f"{PENDING_KEY_PREFIX}{normalized_id}")
        redis.zrem(RESERVATION_KEY, normalized_id)
    except RedisError:
        logger.exception("Could not release enrichment reservation for %s", normalized_id)


def initialize_pending_steps(cve_id: str) -> None:
    """Repair reservations created before per-source fan-out was introduced."""

    key = f"{PENDING_KEY_PREFIX}{cve_id.upper()}"
    redis = get_redis()
    if not redis.exists(key):
        redis.sadd(key, *ENRICHMENT_STEPS)
        redis.expire(key, RESERVATION_TTL_SECONDS)


def complete_enrichment_step(cve_id: str, step: str) -> None:
    """Mark one source step complete and release capacity after all three finish."""

    normalized_id = cve_id.upper()
    try:
        get_redis().eval(
            _COMPLETE_SCRIPT,
            2,
            RESERVATION_KEY,
            f"{PENDING_KEY_PREFIX}{normalized_id}",
            normalized_id,
            step,
        )
    except RedisError:
        logger.exception("Could not complete enrichment step for %s", normalized_id)
