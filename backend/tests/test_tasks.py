"""Celery task registration and periodic schedule tests."""

from app.tasks.celery_app import celery_app
from app.tasks.ingest import ingest_kev, ingest_nvd


def test_beat_schedule_runs_kev_every_six_hours_and_nvd_every_thirty_minutes() -> None:
    schedule = celery_app.conf.beat_schedule
    assert schedule["ingest-kev-every-six-hours"]["task"] == "vulnwatch.ingest_kev"
    assert schedule["ingest-kev-every-six-hours"]["schedule"] == 21_600
    assert schedule["ingest-nvd-every-thirty-minutes"]["task"] == "vulnwatch.ingest_nvd"
    assert schedule["ingest-nvd-every-thirty-minutes"]["schedule"] == 1_800


def test_ingestion_tasks_are_registered_with_celery() -> None:
    assert ingest_kev.name == "vulnwatch.ingest_kev"
    assert ingest_nvd.name == "vulnwatch.ingest_nvd"
