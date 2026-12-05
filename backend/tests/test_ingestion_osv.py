"""Recorded-response tests for OSV.dev ingestion."""

from __future__ import annotations

import json
from datetime import UTC, datetime
from pathlib import Path

import httpx
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app.ingestion.osv import OsvIngester
from app.models import Advisory, Cve, SourceRecord

FIXTURES = Path(__file__).parent / "fixtures"


def _client() -> tuple[httpx.Client, list[str]]:
    fetched_paths: list[str] = []
    index = (FIXTURES / "osv_modified_id.csv").read_bytes()
    sample = (FIXTURES / "osv_sample.json").read_bytes()
    no_cve = (FIXTURES / "osv_no_cve.json").read_bytes()

    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.path.endswith("modified_id.csv"):
            return httpx.Response(200, content=index)
        fetched_paths.append(request.url.path)
        if request.url.path.endswith("GO-2025-1000.json"):
            return httpx.Response(200, content=sample)
        if request.url.path.endswith("GO-2025-1001.json"):
            return httpx.Response(200, content=no_cve)
        raise AssertionError(f"Unexpected OSV record request: {request.url.path}")

    return httpx.Client(transport=httpx.MockTransport(handler)), fetched_paths


def test_osv_ingestion_is_incremental_filtered_and_idempotent(db_session: Session) -> None:
    """Recent CVE-linked records persist; restricted and unrelated records are skipped."""

    client, fetched_paths = _client()
    ingester = OsvIngester(
        db_session,
        client=client,
        modified_since=datetime(2025, 1, 1, tzinfo=UTC),
        sleeper=lambda _delay: None,
    )
    assert ingester.run() == 1
    assert ingester.stats.records_fetched == 2
    assert ingester.stats.new_records == 1
    assert ingester.stats.cves_created == 1
    assert ingester.stats.kept_records == 1
    assert ingester.stats.skipped_reasons == {"no_cve_alias": 1, "excluded_ecosystem": 1}
    assert len(fetched_paths) == 2
    assert all("Chainguard" not in path for path in fetched_paths)
    advisory = db_session.scalar(select(Advisory))
    assert advisory is not None
    assert advisory.external_id == "GO-2025-1000"
    assert advisory.cve_id == "CVE-2025-12345"
    assert advisory.aliases == ["CVE-2025-12345"]
    assert advisory.fixed_versions == [{"package": "example.org/project", "version": "1.4.2"}]
    assert db_session.get(Cve, "CVE-2025-12345") is not None
    assert db_session.scalar(select(func.count()).select_from(SourceRecord)) == 1


def test_osv_creates_a_minimal_cve_row_for_each_alias(db_session: Session) -> None:
    """An advisory alias is immediately addressable before NVD adds its details."""

    payload = json.loads((FIXTURES / "osv_sample.json").read_text(encoding="utf-8"))
    payload["aliases"].append("CVE-2025-12346")

    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.path.endswith("modified_id.csv"):
            return httpx.Response(200, text="2025-01-05T00:00:00Z,Go/GO-2025-1000\n")
        return httpx.Response(200, json=payload)

    ingester = OsvIngester(
        db_session,
        client=httpx.Client(transport=httpx.MockTransport(handler)),
        modified_since=datetime(2025, 1, 1, tzinfo=UTC),
        sleeper=lambda _delay: None,
    )
    assert ingester.run() == 1
    assert db_session.get(Cve, "CVE-2025-12345") is not None
    alias = db_session.get(Cve, "CVE-2025-12346")
    assert alias is not None and alias.title is None and alias.description is None
    assert ingester.stats.cves_created == 2

    def replay_handler(request: httpx.Request) -> httpx.Response:
        if request.url.path.endswith("modified_id.csv"):
            return httpx.Response(200, text="2025-01-05T00:00:00Z,Go/GO-2025-1000\n")
        return httpx.Response(200, json=payload)

    second = OsvIngester(
        db_session,
        client=httpx.Client(transport=httpx.MockTransport(replay_handler)),
        modified_since=datetime(2025, 1, 1, tzinfo=UTC),
        sleeper=lambda _delay: None,
    )
    assert second.run() == 0
    assert second.stats.unchanged_records == 1
    assert second.stats.kept_records == 1
    assert db_session.scalar(select(func.count()).select_from(Advisory)) == 1
    assert db_session.scalar(select(func.count()).select_from(SourceRecord)) == 1


def test_osv_changed_withdrawn_payload_updates_history(db_session: Session) -> None:
    """A changed OSV payload is versioned and a withdrawn timestamp is persisted."""

    client, _ = _client()
    assert (
        OsvIngester(
            db_session,
            client=client,
            modified_since=datetime(2025, 1, 1, tzinfo=UTC),
            sleeper=lambda _delay: None,
        ).run()
        == 1
    )

    original = (FIXTURES / "osv_sample.json").read_text(encoding="utf-8")
    changed = original.replace("2025-01-04T12:00:00Z", "2025-01-05T12:00:00Z").replace(
        '"summary": "An example Go vulnerability",',
        '"summary": "An example Go vulnerability",\n  "withdrawn": "2025-01-05T12:00:00Z",',
    )

    def changed_handler(request: httpx.Request) -> httpx.Response:
        if request.url.path.endswith("modified_id.csv"):
            return httpx.Response(200, text="2025-01-05T12:00:00Z,Go/GO-2025-1000\n")
        return httpx.Response(200, text=changed)

    changed_ingester = OsvIngester(
        db_session,
        client=httpx.Client(transport=httpx.MockTransport(changed_handler)),
        modified_since=datetime(2025, 1, 1, tzinfo=UTC),
        sleeper=lambda _delay: None,
    )
    assert changed_ingester.run() == 1
    advisory = db_session.scalar(select(Advisory))
    assert advisory is not None and advisory.withdrawn_at is not None
    records = db_session.scalars(select(SourceRecord).order_by(SourceRecord.id)).all()
    assert len(records) == 2
    assert [item.is_current for item in records] == [False, True]
    assert records[-1].withdrawn_at is not None

    replay = OsvIngester(
        db_session,
        client=httpx.Client(transport=httpx.MockTransport(changed_handler)),
        modified_since=datetime(2025, 1, 1, tzinfo=UTC),
        sleeper=lambda _delay: None,
    )
    assert replay.run() == 0
    assert replay.stats.unchanged_records == 1
    assert db_session.scalar(select(func.count()).select_from(SourceRecord)) == 2


def test_osv_bounded_cursor_advances_across_excluded_records(
    db_session: Session, monkeypatch
) -> None:
    """Excluded records still advance the index cursor and cannot starve later rows."""

    cursor_values: list[str] = []

    class RedisStub:
        def set(self, key: str, value: str) -> None:
            assert key == "vulnwatch:osv:modified_cursor"
            cursor_values.append(value)

    monkeypatch.setattr("app.ingestion.osv.get_redis", lambda: RedisStub())

    def handler(request: httpx.Request) -> httpx.Response:
        assert request.url.path.endswith("modified_id.csv")
        return httpx.Response(
            200,
            text=(
                "2025-01-05T00:00:00Z,Chainguard/CG-1\n"
                "2025-01-04T00:00:00Z,Wolfi/WF-1\n"
                "2025-01-03T00:00:00Z,Go/GO-2025-1000\n"
            ),
        )

    def fetch_handler(request: httpx.Request) -> httpx.Response:
        if request.url.path.endswith("modified_id.csv"):
            return handler(request)
        return httpx.Response(
            200,
            content=(FIXTURES / "osv_sample.json").read_bytes(),
        )

    ingester = OsvIngester(
        db_session,
        client=httpx.Client(transport=httpx.MockTransport(fetch_handler)),
        modified_since=datetime(2025, 1, 1, tzinfo=UTC),
        max_records_per_run=1,
        sleeper=lambda _delay: None,
    )
    assert ingester.run() == 1
    assert cursor_values == ["2025-01-03T00:00:00+00:00"]
    assert ingester.stats.skipped_reasons == {"excluded_ecosystem": 2}
