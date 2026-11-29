"""Celery application configured with Redis and the Stage 1 schedule."""

from celery import Celery  # type: ignore[import-untyped]

from app.core.config import get_settings

settings = get_settings()
celery_app = Celery("vulnwatch", broker=settings.redis_url, backend=settings.redis_url)
celery_app.conf.update(
    imports=("app.tasks.ingest",),
    timezone="UTC",
    beat_schedule={
        "ingest-kev-every-six-hours": {
            "task": "vulnwatch.ingest_kev",
            "schedule": 6 * 60 * 60,
        },
        "ingest-nvd-every-thirty-minutes": {
            "task": "vulnwatch.ingest_nvd",
            "schedule": 30 * 60,
        },
    },
)
