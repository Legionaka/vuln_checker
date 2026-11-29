"""Per-client fixed-window public API rate limiting."""

from __future__ import annotations

import threading
import time
from typing import Annotated

from fastapi import Depends, HTTPException, Request, Response
from redis import Redis
from redis.exceptions import RedisError

from app.core.redis import get_redis

RATE_LIMIT = 120
WINDOW_SECONDS = 60
_fallback_lock = threading.Lock()
_fallback_counts: dict[str, tuple[int, int]] = {}


def _local_increment(key: str, now: int) -> int:
    with _fallback_lock:
        expired = [item for item, (expires_at, _) in _fallback_counts.items() if expires_at <= now]
        for item in expired:
            del _fallback_counts[item]
        expires_at, count = _fallback_counts.get(key, (now + WINDOW_SECONDS, 0))
        count += 1
        _fallback_counts[key] = (expires_at, count)
        return count


def enforce_rate_limit(
    request: Request,
    response: Response,
    redis_client: Annotated[Redis, Depends(get_redis)],
) -> None:
    """Limit public CVE API traffic to 120 requests per client per minute."""

    now = int(time.time())
    bucket = now // WINDOW_SECONDS
    reset = (bucket + 1) * WINDOW_SECONDS
    client_ip = request.client.host if request.client is not None else "unknown"
    key = f"vulnwatch:public-api:{client_ip}:{bucket}"
    try:
        count = int(redis_client.incr(key))
        if count == 1:
            redis_client.expire(key, WINDOW_SECONDS + 1)
    except RedisError:
        count = _local_increment(key, now)

    remaining = max(0, RATE_LIMIT - count)
    headers = {
        "X-RateLimit-Limit": str(RATE_LIMIT),
        "X-RateLimit-Remaining": str(remaining),
        "X-RateLimit-Reset": str(reset),
    }
    response.headers.update(headers)
    if count > RATE_LIMIT:
        retry_after = max(1, reset - now)
        headers["Retry-After"] = str(retry_after)
        raise HTTPException(
            status_code=429,
            detail={
                "error": {
                    "code": "rate_limited",
                    "message": "Too many requests. Try again after the rate limit resets.",
                }
            },
            headers=headers,
        )
