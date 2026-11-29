"""Celery application configured with Redis and source polling schedules."""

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
        "ingest-ghsa-configured-interval": {
            "task": "vulnwatch.ingest_ghsa",
            "schedule": settings.ghsa_poll_interval_seconds,
        },
        "ingest-osv-configured-interval": {
            "task": "vulnwatch.ingest_osv",
            "schedule": settings.osv_poll_interval_seconds,
        },
        "ingest-epss-configured-interval": {
            "task": "vulnwatch.ingest_epss",
            "schedule": settings.epss_poll_interval_seconds,
        },
    },
)
