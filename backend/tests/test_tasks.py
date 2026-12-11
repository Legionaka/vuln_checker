"""Celery task registration and periodic schedule tests."""

from datetime import UTC, datetime, timedelta
from types import SimpleNamespace

from sqlalchemy.orm import Session

from app.core.config import Settings
from app.models import Advisory, Cve, EnrichmentAttempt, SourceHealth, SourceRecord
from app.tasks.celery_app import celery_app
from app.tasks.enrich_kev import MAX_ENRICH_ATTEMPTS, _is_due
from app.tasks.enrichment_queue import enqueue_nvd_cve_enrichment
from app.tasks.ingest import (
    _changed_cve_ids,
    _run_live_ingestion,
    enrich_cve,
    enrich_ghsa_cve,
    enrich_nvd_cve,
    ingest_epss,
    ingest_ghsa,
    ingest_kev,
    ingest_live_abusech,
    ingest_live_radar,
    ingest_nvd,
    ingest_osv,
    match_osv_alias,
    record_enrichment_attempt,
)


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
    assert (
        schedule["ingest-live-radar-configured-interval"]["task"] == "vulnwatch.ingest_live_radar"
    )
    assert schedule["ingest-live-radar-configured-interval"]["schedule"] == 900
    assert (
        schedule["ingest-live-abusech-configured-interval"]["task"]
        == "vulnwatch.ingest_live_abusech"
    )
    assert schedule["ingest-live-abusech-configured-interval"]["schedule"] == 300
    assert schedule["dispatch-nvd-text-backfill-every-minute"]["schedule"] == 60


def test_ingestion_tasks_are_registered_with_celery() -> None:
    assert ingest_kev.name == "vulnwatch.ingest_kev"
    assert ingest_nvd.name == "vulnwatch.ingest_nvd"
    assert ingest_ghsa.name == "vulnwatch.ingest_ghsa"
    assert ingest_osv.name == "vulnwatch.ingest_osv"
    assert ingest_epss.name == "vulnwatch.ingest_epss"
    assert enrich_cve.name == "vulnwatch.enrich_cve"
    assert enrich_nvd_cve.name == "vulnwatch.enrich_nvd_cve"
    assert enrich_ghsa_cve.name == "vulnwatch.enrich_ghsa_cve"
    assert match_osv_alias.name == "vulnwatch.match_osv_alias"
    assert ingest_live_radar.name == "vulnwatch.ingest_live_radar"
    assert ingest_live_abusech.name == "vulnwatch.ingest_live_abusech"
    from app.tasks.nvd_backfill import dispatch_nvd_backfill, enrich_nvd_backfill_cve

    assert dispatch_nvd_backfill.name == "vulnwatch.dispatch_nvd_backfill"
    assert enrich_nvd_backfill_cve.name == "vulnwatch.enrich_nvd_backfill_cve"
    assert celery_app.conf.task_routes[ingest_live_radar.name]["queue"] == "live_radar"
    assert celery_app.conf.task_routes[ingest_live_abusech.name]["queue"] == "live_abusech"
    assert celery_app.conf.task_routes[enrich_nvd_backfill_cve.name]["queue"] == "nvd_backfill"


def test_real_live_ingestion_tasks_skip_during_demo_mode(monkeypatch) -> None:  # type: ignore[no-untyped-def]
    monkeypatch.setattr(
        "app.tasks.ingest.get_runtime_settings",
        lambda: Settings(live_demo=True),
    )
    result = _run_live_ingestion("abusech", lambda _session: None, lambda _stats: {})
    assert result == {"skipped": "demo_mode"}


def test_live_ingestion_invalidates_cached_responses(monkeypatch) -> None:  # type: ignore[no-untyped-def]
    class SessionStub:
        def __enter__(self):
            return self

        def __exit__(self, *_args: object) -> None:
            return None

        def get(self, _model: object, _source: str) -> SourceHealth:
            return SourceHealth(
                source="cloudflare_radar",
                family="live",
                display_name="Cloudflare Radar",
                attribution_text="Source: Cloudflare Radar",
                state="live",
                poll_interval_seconds=900,
                last_success_at=datetime.now(UTC),
            )

        def scalars(self, _statement: object):
            return SimpleNamespace(all=lambda: [])

    class RedisStub:
        values = {"vulnwatch:live:response:hotspots:1h:demo=0": "stale"}
        published: list[tuple[str, str]] = []

        def scan_iter(self, match: str):
            prefix = match.removesuffix("*")
            return iter([key for key in self.values if key.startswith(prefix)])

        def delete(self, key: str) -> int:
            return int(self.values.pop(key, None) is not None)

        def publish(self, channel: str, message: str) -> int:
            self.published.append((channel, message))
            return 1

    redis_stub = RedisStub()
    monkeypatch.setattr("app.tasks.ingest.get_runtime_settings", lambda: Settings(live_demo=False))
    monkeypatch.setattr("app.tasks.ingest.SessionLocal", SessionStub)
    monkeypatch.setattr("app.core.redis.get_redis", lambda: redis_stub)

    result = _run_live_ingestion(
        "cloudflare_radar",
        lambda _session: SimpleNamespace(run=lambda: object()),
        lambda _stats: {"ok": True},
    )

    assert result == {"ok": True}
    assert redis_stub.values == {}
    assert redis_stub.published


def test_enrichment_dispatches_source_steps_to_independent_queues(monkeypatch) -> None:  # type: ignore[no-untyped-def]
    dispatched: list[tuple[str, str]] = []
    monkeypatch.setattr("app.tasks.ingest.initialize_pending_steps", lambda _cve_id: None)
    monkeypatch.setattr(
        "app.tasks.ingest.celery_app.send_task",
        lambda task_name, *, args, queue, priority: dispatched.append((task_name, queue)),
    )

    result = enrich_cve.run("CVE-2026-12345")

    assert result == {"cve_id": "CVE-2026-12345", "dispatched": 3}
    assert dispatched == [
        ("vulnwatch.enrich_nvd_cve", "nvd"),
        ("vulnwatch.enrich_ghsa_cve", "ghsa"),
        ("vulnwatch.match_osv_alias", "aliases"),
    ]
    enrich_priority = celery_app.conf.task_routes["vulnwatch.enrich_nvd_cve"]["priority"]
    ingest_priority = celery_app.conf.task_routes["vulnwatch.ingest_nvd"]["priority"]
    assert enrich_priority > ingest_priority


def test_enrichment_attempt_records_outcome_and_increments_count(db_session: Session) -> None:
    db_session.add(Cve(id="CVE-2026-12345"))
    db_session.flush()
    record_enrichment_attempt(db_session, "CVE-2026-12345", "nvd", "error", "HTTPStatusError")
    db_session.commit()
    record_enrichment_attempt(db_session, "CVE-2026-12345", "nvd", "found")
    db_session.commit()
    row = db_session.get(EnrichmentAttempt, ("CVE-2026-12345", "nvd"))
    assert row is not None
    assert (row.attempts, row.outcome, row.last_error) == (2, "found", None)
    assert row.first_attempt_at <= row.last_attempt_at


def test_nvd_backfill_prioritizes_kev_fixed_advisories_and_epss(
    db_session: Session,
) -> None:
    from app.tasks.nvd_backfill import _eligible_statement

    now = datetime.now(UTC)
    kev = Cve(id="CVE-2026-90001", in_kev=True)
    fixed = Cve(id="CVE-2026-90002", epss_score="0.2")
    epss = Cve(id="CVE-2026-90003", epss_score="0.8")
    delayed = Cve(id="CVE-2026-90004")
    retry_due = Cve(id="CVE-2026-90005")
    not_found_final = Cve(id="CVE-2026-90006")
    db_session.add_all([kev, fixed, epss, delayed, retry_due, not_found_final])
    db_session.flush()
    source_record = SourceRecord(
        source="ghsa",
        family="advisory",
        external_id="GHSA-backfill-priority",
        cve_id=fixed.id,
        payload={"id": "GHSA-backfill-priority"},
        content_hash="a" * 64,
        fetched_at=now,
        is_current=True,
    )
    db_session.add(source_record)
    db_session.flush()
    db_session.add(
        Advisory(
            source="ghsa",
            external_id="GHSA-backfill-priority",
            cve_id=fixed.id,
            aliases=[fixed.id],
            fixed_versions=[{"package": "sample", "version": "2.0"}],
            source_record_id=source_record.id,
        )
    )
    db_session.add(
        EnrichmentAttempt(
            cve_id=delayed.id,
            source="nvd",
            first_attempt_at=now - timedelta(days=1),
            last_attempt_at=now - timedelta(days=1),
            attempts=1,
            outcome="not_found",
        )
    )
    db_session.add_all(
        [
            EnrichmentAttempt(
                cve_id=retry_due.id,
                source="nvd",
                first_attempt_at=now - timedelta(days=4),
                last_attempt_at=now - timedelta(days=4),
                attempts=1,
                outcome="not_found",
            ),
            EnrichmentAttempt(
                cve_id=not_found_final.id,
                source="nvd",
                first_attempt_at=now - timedelta(days=8),
                last_attempt_at=now - timedelta(days=8),
                attempts=3,
                outcome="not_found",
            ),
        ]
    )
    db_session.flush()

    candidate_ids = db_session.scalars(_eligible_statement()).all()

    assert candidate_ids[:3] == [kev.id, fixed.id, epss.id]
    assert delayed.id not in candidate_ids
    assert retry_due.id in candidate_ids
    assert not_found_final.id not in candidate_ids


def test_kev_retry_policy_makes_not_found_final_and_backs_off() -> None:
    now = datetime.now(UTC)
    assert not _is_due(1, "not_found", now - timedelta(days=2))
    assert not _is_due(MAX_ENRICH_ATTEMPTS, "error", now - timedelta(days=2))
    assert not _is_due(1, "rate_limited", now)
    assert _is_due(1, "rate_limited", now - timedelta(seconds=31))


def test_kev_nvd_admission_uses_bounded_nvd_queue(monkeypatch) -> None:  # type: ignore[no-untyped-def]
    calls: list[tuple[str, str]] = []

    class FakeRedis:
        def eval(self, script: str, *_args: object) -> int:
            assert "redis.call('SADD', KEYS[2], 'nvd')" in script
            assert "'ghsa'" not in script
            return 1

    monkeypatch.setattr("app.tasks.enrichment_queue.get_redis", lambda: FakeRedis())
    monkeypatch.setattr(
        "app.tasks.enrichment_queue.celery_app.send_task",
        lambda name, *, args, queue, priority: calls.append((name, queue)),
    )

    assert enqueue_nvd_cve_enrichment("CVE-2026-12345") == "queued"
    assert calls == [("vulnwatch.enrich_nvd_cve", "nvd")]


def test_periodic_advisory_ingestion_includes_all_cve_aliases(db_session: Session) -> None:
    now = datetime.now(UTC)
    db_session.add_all([Cve(id="CVE-2026-12345"), Cve(id="CVE-2026-12346")])
    db_session.flush()
    record = SourceRecord(
        source="osv",
        family="advisory",
        external_id="OSV-ALIAS-TEST",
        cve_id="CVE-2026-12345",
        payload={"id": "OSV-ALIAS-TEST"},
        content_hash="a" * 64,
        fetched_at=now,
        is_current=True,
    )
    db_session.add(record)
    db_session.flush()
    db_session.add(
        Advisory(
            source="osv",
            external_id="OSV-ALIAS-TEST",
            cve_id="CVE-2026-12345",
            aliases=["CVE-2026-12345", "CVE-2026-12346"],
            source_record_id=record.id,
        )
    )
    db_session.flush()

    assert _changed_cve_ids(db_session, "osv", now - timedelta(seconds=1)) == [
        "CVE-2026-12345",
        "CVE-2026-12346",
    ]
