"""Recorded-response tests for GitHub Security Advisory ingestion."""

from __future__ import annotations

import json
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import httpx
import pytest
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app.core.config import get_settings
from app.ingestion.base import SourceFetchError
from app.ingestion.ghsa import GhsaIngester, GithubRateLimitRetry
from app.ingestion.nvd import NvdIngester
from app.models import Advisory, Cve, SourceHealth, SourceRecord, VerificationEvent

FIXTURES = Path(__file__).parent / "fixtures"
FIXTURE = FIXTURES / "ghsa_sample.json"


def _fixture() -> list[dict[str, Any]]:
    return json.loads(FIXTURE.read_text(encoding="utf-8"))


def _client(payload: list[dict[str, Any]]) -> httpx.Client:
    def handler(request: httpx.Request) -> httpx.Response:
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
    assert ingester.stats.records_fetched >= 1
    assert ingester.stats.new_records == 1
    assert ingester.stats.kept_records == 1
    assert ingester.stats.skipped_reasons.get("no_cve_alias", 0) >= 1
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
    assert second.stats.unchanged_records >= 1
    assert db_session.scalar(select(func.count()).select_from(Advisory)) == 1
    assert db_session.scalar(select(func.count()).select_from(SourceRecord)) == 1
    health = db_session.get(SourceHealth, "ghsa")
    assert health is not None
    assert health.last_success_at is not None
    assert health.source_last_updated_at == datetime(2025, 1, 3, 12, 0, tzinfo=UTC)


def test_ghsa_targeted_enrichment_filters_by_cve_id(db_session: Session) -> None:
    payload = _fixture()
    requests: list[httpx.Request] = []

    def handler(request: httpx.Request) -> httpx.Response:
        requests.append(request)
        assert request.url.params["cve_id"] == "CVE-2025-12345"
        return httpx.Response(200, json=payload)

    ingester = GhsaIngester(
        db_session,
        client=httpx.Client(transport=httpx.MockTransport(handler)),
        sleeper=lambda _delay: None,
    )
    assert ingester.ingest_cve("CVE-2025-12345") == 1
    assert len(requests) == 1
    assert requests[0].headers["User-Agent"]
    assert db_session.scalar(select(func.count()).select_from(Advisory)) == 1
    health = db_session.get(SourceHealth, "ghsa")
    assert health is not None
    assert health.last_attempt_at is None
    assert health.last_success_at is None
    assert health.source_last_updated_at is None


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
    with pytest.raises(GithubRateLimitRetry) as exc:
        GhsaIngester(
            db_session,
            client=client,
            modified_since=datetime(2025, 1, 1, tzinfo=UTC),
            sleeper=delays.append,
            request_interval_seconds=0,
        ).run()
    assert exc.value.retry_after == 3.0
    assert attempts == 1
    assert delays == []


@pytest.mark.parametrize("missing_mode", ["empty", "other-record"])
def test_missing_or_empty_ghsa_response_does_not_retract_existing_evidence(
    db_session: Session,
    missing_mode: str,
) -> None:
    """A missing advisory or empty successful page never infers a withdrawal."""

    cve_id = "CVE-2026-88888"
    db_session.add(
        Cve(id=cve_id, status="patched", confidence=90, in_kev=False, nvd_vuln_status=None)
    )
    record = SourceRecord(
        source="ghsa",
        family="advisory",
        external_id="GHSA-abcd-1234-efgh",
        cve_id=cve_id,
        payload={"ghsa_id": "GHSA-abcd-1234-efgh"},
        content_hash="e" * 64,
        is_current=True,
    )
    db_session.add(record)
    db_session.flush()
    db_session.add(
        Advisory(
            source="ghsa",
            external_id=record.external_id,
            cve_id=cve_id,
            aliases=[cve_id],
            affected=[],
            fixed_versions=[{"package": "sample-package", "version": "1.2.3"}],
            source_record_id=record.id,
        )
    )
    db_session.flush()

    payload = json.loads((FIXTURES / "ghsa_empty.json").read_text(encoding="utf-8"))
    if missing_mode == "other-record":
        unrelated = _fixture()[0]
        unrelated["ghsa_id"] = "GHSA-other-1234-abcd"
        unrelated["cve_id"] = "CVE-2026-88887"
        unrelated["identifiers"] = [{"type": "CVE", "value": "CVE-2026-88887"}]
        payload = [unrelated]
    expected_changed = 0 if missing_mode == "empty" else 1
    assert (
        GhsaIngester(
            db_session,
            client=_client(payload),
            sleeper=lambda _delay: None,
        ).run()
        == expected_changed
    )
    assert db_session.get(Cve, cve_id).status == "patched"
    assert record.is_current is True and record.withdrawn_at is None
    assert db_session.scalar(select(func.count()).select_from(VerificationEvent)) == 0


def test_ghsa_partial_page_failure_rolls_back_retraction_before_verification(
    db_session: Session,
) -> None:
    """A failed later page cannot commit a partial withdrawal that might be verified."""

    cve_id = "CVE-2026-88886"
    db_session.add(
        Cve(id=cve_id, status="patched", confidence=90, in_kev=False, nvd_vuln_status=None)
    )
    raw = _fixture()[0]
    raw["cve_id"] = cve_id
    raw["identifiers"] = [{"type": "CVE", "value": cve_id}]
    raw["withdrawn_at"] = None
    record = SourceRecord(
        source="ghsa",
        family="advisory",
        external_id=raw["ghsa_id"],
        cve_id=cve_id,
        payload=raw,
        content_hash="9" * 64,
        is_current=True,
    )
    db_session.add(record)
    db_session.flush()
    advisory = Advisory(
        source="ghsa",
        external_id=record.external_id,
        cve_id=cve_id,
        aliases=[cve_id],
        affected=[],
        fixed_versions=[{"package": "sample-package", "version": "1.2.3"}],
        source_record_id=record.id,
    )
    db_session.add(advisory)
    db_session.flush()

    withdrawn = json.loads(json.dumps(raw))
    withdrawn["updated_at"] = "2025-01-05T12:00:00Z"
    withdrawn["withdrawn_at"] = "2025-01-05T12:00:00Z"
    attempts = 0

    def handler(_request: httpx.Request) -> httpx.Response:
        nonlocal attempts
        attempts += 1
        if attempts == 1:
            return httpx.Response(
                200,
                json=[withdrawn],
                headers={
                    "Link": '<https://api.github.com/advisories?per_page=100&page=2>; rel="next"'
                },
            )
        outage = json.loads((FIXTURES / "ghsa_outage.json").read_text(encoding="utf-8"))
        return httpx.Response(503, json=outage)

    with pytest.raises(Exception, match="returned HTTP 503"):
        GhsaIngester(
            db_session,
            client=httpx.Client(transport=httpx.MockTransport(handler)),
            sleeper=lambda _delay: None,
        ).run()
    db_session.expire_all()
    assert db_session.get(Cve, cve_id).status == "patched"
    assert db_session.get(Advisory, advisory.id).withdrawn_at is None
    assert (
        db_session.scalar(
            select(func.count()).select_from(SourceRecord).where(SourceRecord.cve_id == cve_id)
        )
        == 1
    )


def test_ghsa_source_outage_does_not_retract_existing_evidence(db_session: Session) -> None:
    """A repeated source outage leaves current advisory evidence and CVE status untouched."""

    cve_id = "CVE-2026-88889"
    db_session.add(
        Cve(id=cve_id, status="patched", confidence=90, in_kev=False, nvd_vuln_status=None)
    )
    record = SourceRecord(
        source="ghsa",
        family="advisory",
        external_id="GHSA-abcd-1234-efgh",
        cve_id=cve_id,
        payload={"ghsa_id": "GHSA-abcd-1234-efgh"},
        content_hash="f" * 64,
        is_current=True,
    )
    db_session.add(record)
    db_session.flush()
    db_session.add(
        Advisory(
            source="ghsa",
            external_id=record.external_id,
            cve_id=cve_id,
            aliases=[cve_id],
            affected=[],
            fixed_versions=[{"package": "sample-package", "version": "1.2.3"}],
            source_record_id=record.id,
        )
    )
    db_session.flush()

    def unavailable(_request: httpx.Request) -> httpx.Response:
        outage = json.loads((FIXTURES / "ghsa_outage.json").read_text(encoding="utf-8"))
        return httpx.Response(503, json=outage)

    with pytest.raises(Exception, match="returned HTTP 503"):
        GhsaIngester(
            db_session,
            client=httpx.Client(transport=httpx.MockTransport(unavailable)),
            sleeper=lambda _delay: None,
        ).run()
    assert db_session.get(Cve, cve_id).status == "patched"
    assert record.is_current is True and record.withdrawn_at is None
    assert db_session.scalar(select(func.count()).select_from(VerificationEvent)) == 0


@pytest.mark.parametrize(
    "source,secret",
    [("nvd", "nvd-secret-marker"), ("ghsa", "ghsa-secret-marker")],
)
def test_failed_enrichment_never_logs_or_stores_source_keys(
    db_session: Session,
    monkeypatch: pytest.MonkeyPatch,
    caplog: pytest.LogCaptureFixture,
    source: str,
    secret: str,
) -> None:
    cve_id = "CVE-2026-33331"
    db_session.add(Cve(id=cve_id, status="unverified", confidence=0, in_kev=False))
    db_session.commit()
    monkeypatch.setenv("NVD_API_KEY" if source == "nvd" else "GITHUB_TOKEN", secret)
    get_settings.cache_clear()

    def unavailable(_request: httpx.Request) -> httpx.Response:
        return httpx.Response(503, json={"message": secret})

    try:
        if source == "nvd":
            ingester = NvdIngester(
                db_session,
                client=httpx.Client(transport=httpx.MockTransport(unavailable)),
                sleeper=lambda _delay: None,
                request_interval_seconds=0,
            )
            health_key = "nvd"
            with pytest.raises(SourceFetchError):
                ingester.ingest_cve(cve_id)
        else:
            ingester = GhsaIngester(
                db_session,
                client=httpx.Client(transport=httpx.MockTransport(unavailable)),
                sleeper=lambda _delay: None,
                request_interval_seconds=0,
            )
            health_key = "ghsa"
            with pytest.raises(SourceFetchError):
                ingester.ingest_cve(cve_id)
        health = db_session.get(SourceHealth, health_key)
        assert health is not None
        assert health.last_error is None
        assert secret not in caplog.text
        assert secret not in str(health.last_error)
    finally:
        get_settings.cache_clear()


def test_ghsa_runtime_key_changes_request_interval(
    db_session: Session, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.delenv("GITHUB_TOKEN", raising=False)
    get_settings.cache_clear()
    without_key = GhsaIngester(db_session, sleeper=lambda _delay: None)
    assert without_key.request_interval_seconds == 60.0

    monkeypatch.setenv("GITHUB_TOKEN", "test-github-token")
    get_settings.cache_clear()
    with_key = GhsaIngester(db_session, sleeper=lambda _delay: None)
    assert with_key.request_interval_seconds == 0.72
