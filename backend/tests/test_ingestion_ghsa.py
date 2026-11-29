"""Recorded-response tests for GitHub Security Advisory ingestion."""

from __future__ import annotations

import json
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import httpx
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app.ingestion.ghsa import GhsaIngester
from app.models import Advisory, Cve, SourceRecord

FIXTURE = Path(__file__).parent / "fixtures" / "ghsa_sample.json"


def _fixture() -> list[dict[str, Any]]:
    return json.loads(FIXTURE.read_text(encoding="utf-8"))


def _client(payload: list[dict[str, Any]]) -> httpx.Client:
    def handler(request: httpx.Request) -> httpx.Response:
        assert request.url.host == "api.github.com"
        assert request.url.params.get("per_page") == "100"
        return httpx.Response(200, json=payload)

    return httpx.Client(transport=httpx.MockTransport(handler))


def test_ghsa_ingestion_skips_unlinked_and_is_idempotent(db_session: Session) -> None:
    """Valid CVE-linked advisories persist once with normalized patch information."""

    ingester = GhsaIngester(
        db_session,
        client=_client(_fixture()),
        modified_since=datetime(2025, 1, 1, tzinfo=UTC),
        sleeper=lambda _delay: None,
    )
    assert ingester.run() == 1
    assert ingester.stats.records_fetched == 1
    assert ingester.stats.new_records == 1
    advisory = db_session.scalar(select(Advisory))
    assert advisory is not None
    assert advisory.cve_id == "CVE-2025-12345"
    assert advisory.aliases == ["CVE-2025-12345"]
    assert advisory.affected == [
        {
            "ecosystem": "npm",
            "package": "sample-package",
            "ranges": ">= 1.0.0, < 1.2.3",
        }
    ]
    assert advisory.fixed_versions == [{"package": "sample-package", "version": "1.2.3"}]
    assert db_session.scalar(select(func.count()).select_from(SourceRecord)) == 1
    assert db_session.get(Cve, "CVE-2025-12345") is not None

    second = GhsaIngester(
        db_session,
        client=_client(_fixture()),
        modified_since=datetime(2025, 1, 1, tzinfo=UTC),
        sleeper=lambda _delay: None,
    )
    assert second.run() == 0
    assert second.stats.unchanged_records == 1
    assert db_session.scalar(select(func.count()).select_from(Advisory)) == 1
    assert db_session.scalar(select(func.count()).select_from(SourceRecord)) == 1


def test_ghsa_changed_payload_keeps_history_and_withdrawal(db_session: Session) -> None:
    """Changed and withdrawn GHSA payloads update current normalized evidence."""

    payload = _fixture()[0]
    client = _client([payload])
    assert (
        GhsaIngester(
            db_session,
            client=client,
            modified_since=datetime(2025, 1, 1, tzinfo=UTC),
            sleeper=lambda _delay: None,
        ).run()
        == 1
    )

    changed = json.loads(json.dumps(payload))
    changed["updated_at"] = "2025-01-04T12:00:00Z"
    changed["withdrawn_at"] = "2025-01-04T12:00:00Z"
    assert (
        GhsaIngester(
            db_session,
            client=_client([changed]),
            modified_since=datetime(2025, 1, 1, tzinfo=UTC),
            sleeper=lambda _delay: None,
        ).run()
        == 1
    )
    advisory = db_session.scalar(select(Advisory))
    assert advisory is not None and advisory.withdrawn_at is not None
    history = db_session.scalars(select(SourceRecord).order_by(SourceRecord.id)).all()
    assert len(history) == 2
    assert [record.is_current for record in history] == [False, True]
    assert history[-1].withdrawn_at is not None


def test_ghsa_follows_pagination_and_uses_rate_limit_retry_header(db_session: Session) -> None:
    """The next link is followed and Retry-After is honored on throttling."""

    entries = [_fixture()[0]]
    attempts = 0
    delays: list[float] = []

    def handler(request: httpx.Request) -> httpx.Response:
        nonlocal attempts
        attempts += 1
        if request.url.params.get("page") == "2":
            return httpx.Response(200, json=[])
        if attempts == 1:
            return httpx.Response(429, headers={"Retry-After": "3"}, json={"message": "slow"})
        return httpx.Response(
            200,
            json=entries,
            headers={"Link": '<https://api.github.com/advisories?per_page=100&page=2>; rel="next"'},
        )

    client = httpx.Client(transport=httpx.MockTransport(handler))
    assert (
        GhsaIngester(
            db_session,
            client=client,
            modified_since=datetime(2025, 1, 1, tzinfo=UTC),
            sleeper=delays.append,
        ).run()
        == 1
    )
    assert attempts == 3
    assert delays == [3]
