"""Redis-shared GitHub API quota budgeting for periodic and enrichment work."""

from __future__ import annotations

import time

from redis.exceptions import RedisError

from app.core.redis import get_redis

_PERIODIC_KEY = "vulnwatch:github:periodic"
_ENRICHMENT_KEY = "vulnwatch:github:enrichment"
_COOLDOWN_KEY = "vulnwatch:github:cooldown"

_ACQUIRE_SCRIPT = """
local used = tonumber(redis.call('GET', KEYS[1]) or '0')
local limit = tonumber(ARGV[1])
if used >= limit then
  local ttl = redis.call('TTL', KEYS[1])
  return {0, ttl > 0 and ttl or tonumber(ARGV[2])}
end
redis.call('INCR', KEYS[1])
if redis.call('TTL', KEYS[1]) < 0 then redis.call('EXPIRE', KEYS[1], ARGV[2]) end
return {1, 0}
"""


def budget_for_token(has_token: bool) -> tuple[int, int]:
    """Reserve periodic quota and leave enrichment quota for targeted lookups."""

    if has_token:
        return 4000, 1000
    return 45, 15


def acquire_github_request(*, periodic: bool, has_token: bool) -> float:
    """Acquire one Redis-shared slot. Return zero or a retry countdown in seconds."""

    periodic_limit, enrichment_limit = budget_for_token(has_token)
    key = _PERIODIC_KEY if periodic else _ENRICHMENT_KEY
    limit = periodic_limit if periodic else enrichment_limit
    window = 3600
    try:
        redis = get_redis()
        cooldown = redis.get(_COOLDOWN_KEY)
        if cooldown:
            cooldown_at = float(cooldown)
            remaining = cooldown_at - time.time()
            if remaining > 0:
                return min(max(remaining, 1.0), 300.0)
        result = redis.eval(_ACQUIRE_SCRIPT, 1, key, limit, window)
        return 0.0 if int(result[0]) == 1 else min(max(float(result[1]), 1.0), 300.0)
    except (RedisError, ValueError):
        # Redis is required for cross-worker budgeting; fail closed for GitHub requests.
        return 300.0


def set_github_cooldown(seconds: float) -> None:
    """Set a shared cooldown from Retry-After or x-ratelimit-reset."""

    try:
        redis = get_redis()
        cooldown_at = time.time() + min(max(seconds, 1.0), 300.0)
        redis.set(_COOLDOWN_KEY, cooldown_at, ex=max(int(seconds), 1))
    except RedisError:
        return
