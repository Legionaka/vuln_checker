"""Redis client dependency for caching, background jobs, and API rate limits."""

from functools import lru_cache

from redis import Redis

from app.core.config import get_settings


@lru_cache
def get_redis() -> Redis:
    """Return the process Redis client configured from REDIS_URL."""

    return Redis.from_url(get_settings().redis_url, decode_responses=True)
