"""Celery task registration and periodic schedule tests."""

from app.tasks.celery_app import celery_app
from app.tasks.ingest import ingest_epss, ingest_ghsa, ingest_kev, ingest_nvd, ingest_osv


def test_beat_schedule_runs_kev_every_six_hours_and_nvd_every_thirty_minutes() -> None:
    schedule = celery_app.conf.beat_schedule
    assert schedule["ingest-kev-every-six-hours"]["task"] == "vulnwatch.ingest_kev"
    assert schedule["ingest-kev-every-six-hours"]["schedule"] == 21_600
    assert schedule["ingest-nvd-every-thirty-minutes"]["task"] == "vulnwatch.ingest_nvd"
    assert schedule["ingest-nvd-every-thirty-minutes"]["schedule"] == 1_800
    assert schedule["ingest-ghsa-configured-interval"]["task"] == "vulnwatch.ingest_ghsa"
    assert schedule["ingest-ghsa-configured-interval"]["schedule"] == 1_800
    assert schedule["ingest-osv-configured-interval"]["task"] == "vulnwatch.ingest_osv"
    assert schedule["ingest-osv-configured-interval"]["schedule"] == 3_600
    assert schedule["ingest-epss-configured-interval"]["task"] == "vulnwatch.ingest_epss"
    assert schedule["ingest-epss-configured-interval"]["schedule"] == 86_400


def test_ingestion_tasks_are_registered_with_celery() -> None:
    assert ingest_kev.name == "vulnwatch.ingest_kev"
    assert ingest_nvd.name == "vulnwatch.ingest_nvd"
    assert ingest_ghsa.name == "vulnwatch.ingest_ghsa"
    assert ingest_osv.name == "vulnwatch.ingest_osv"
    assert ingest_epss.name == "vulnwatch.ingest_epss"
