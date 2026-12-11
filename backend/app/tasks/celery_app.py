"""Celery application configured with Redis and source polling schedules."""

from celery import Celery  # type: ignore[import-untyped]

from app.core.config import get_settings

settings = get_settings()
celery_app = Celery("vulnwatch", broker=settings.redis_url, backend=settings.redis_url)
celery_app.conf.update(
    imports=(
        "app.tasks.ingest",
        "app.tasks.live_retention",
        "app.tasks.live_demo",
        "app.tasks.nvd_backfill",
    ),
    timezone="UTC",
    task_routes={
        "vulnwatch.ingest_nvd": {"queue": "nvd", "priority": 0},
        "vulnwatch.ingest_ghsa": {"queue": "ghsa", "priority": 0},
        "vulnwatch.enrich_nvd_cve": {"queue": "nvd", "priority": 9},
        "vulnwatch.enrich_nvd_backfill_cve": {"queue": "nvd_backfill", "priority": 9},
        "vulnwatch.enrich_ghsa_cve": {"queue": "ghsa", "priority": 9},
        "vulnwatch.match_osv_alias": {"queue": "aliases", "priority": 9},
        "vulnwatch.ingest_live_radar": {"queue": "live_radar", "priority": 0},
        "vulnwatch.ingest_live_abusech": {"queue": "live_abusech", "priority": 0},
    },
    broker_transport_options={
        "priority_steps": list(range(10)),
        "queue_order_strategy": "priority",
    },
    worker_prefetch_multiplier=1,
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
        "ingest-live-radar-configured-interval": {
            "task": "vulnwatch.ingest_live_radar",
            "schedule": settings.radar_poll_interval_seconds,
        },
        "ingest-live-abusech-configured-interval": {
            "task": "vulnwatch.ingest_live_abusech",
            "schedule": settings.abusech_poll_interval_seconds,
        },
        "prune-live-data-daily": {
            "task": "vulnwatch.prune_live_data",
            "schedule": 24 * 60 * 60,
        },
        "dispatch-nvd-text-backfill-every-minute": {
            "task": "vulnwatch.dispatch_nvd_backfill",
            "schedule": 60,
        },
        "write-live-demo-every-thirty-seconds": {
            "task": "vulnwatch.write_live_demo",
            "schedule": 30,
        },
    },
)
