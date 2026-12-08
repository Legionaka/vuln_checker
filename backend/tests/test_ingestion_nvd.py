"""Recorded-fixture tests for the NVD CVE API ingestion."""

import json
from datetime import UTC, datetime
from decimal import Decimal
from pathlib import Path
from typing import Any

import httpx
import pytest
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app.core.config import get_settings
from app.ingestion.nvd import NvdIngester, _title
from app.models import Cve, SourceHealth, SourceRecord

FIXTURE = Path(__file__).parent / "fixtures" / "nvd_sample.json"
TITLE_FIXTURE = Path(__file__).parent / "fixtures" / "title_cases.json"


def _load_fixture() -> dict[str, Any]:
    return json.loads(FIXTURE.read_text(encoding="utf-8"))


@pytest.mark.parametrize(
    ("description", "expected"),
    [
        (case["description"], case["expected"])
        for case in json.loads(TITLE_FIXTURE.read_text(encoding="utf-8"))
    ],
)
def test_short_title_uses_fixture_examples(description: str, expected: str | None) -> None:
    assert _title(description) == expected


def test_short_title_truncates_at_word_boundary_without_open_parenthesis() -> None:
    description = (
        "A significant vulnerability affects the Example service (including all supported "
        "installations and configurations) and permits remote access."
    )
    title = _title(description)
    assert title is not None and len(title) <= 120
    assert title.endswith("…")
    assert title.count("(") == title.count(")")


def test_nvd_ingestion_paginates_and_maps_records_from_fixture(db_session: Session) -> None:
    fixture = _load_fixture()
    starts: list[int] = []
    requests: list[httpx.Request] = []

    def handler(request: httpx.Request) -> httpx.Response:
        requests.append(request)
        start = int(request.url.params["startIndex"])
        starts.append(start)
        result = fixture["vulnerabilities"][start : start + 1]
        page = {**fixture, "startIndex": start, "resultsPerPage": 1, "vulnerabilities": result}
        return httpx.Response(200, json=page)

    client = httpx.Client(transport=httpx.MockTransport(handler))
    ingester = NvdIngester(
        db_session,
        client=client,
        request_interval_seconds=0,
        sleeper=lambda _delay: None,
        modified_since=datetime(2026, 11, 28, 8, 0, tzinfo=UTC),
    )

    assert ingester.run() == 2
    assert ingester.stats.records_fetched == 2
    assert ingester.stats.new_records == 2
    assert ingester.stats.cves_created == 2
    assert starts == [0, 1]
    assert all("lastModStartDate" in request.url.params for request in requests)
    assert all("lastModEndDate" in request.url.params for request in requests)
    assert all(
        request.url.params["lastModStartDate"] == "2026-11-28T08:00:00.000Z" for request in requests
    )
    assert all(request.headers["User-Agent"] for request in requests)

    cve = db_session.get(Cve, "CVE-2025-12345")
    assert cve is not None
    assert cve.title == "Example software allows remote code execution."
    assert cve.cvss_score == Decimal("9.3")
    assert cve.cvss_version == "4.0"
    assert cve.severity == "critical"
    assert cve.affected == [
        {"vendor": "example_vendor", "product": "example_product", "versions": ["1.0"]}
    ]
    assert cve.reference_links[0]["label"] == "Vendor Advisory"
    assert cve.status == "unverified"
    assert cve.nvd_vuln_status == "Analyzed"
    health = db_session.get(SourceHealth, "nvd")
    assert health is not None
    assert health.source_last_updated_at == datetime(2025, 1, 4, 12, 0, tzinfo=UTC)
    assert db_session.scalar(select(func.count()).select_from(SourceRecord)) == 2
    assert ingester.run() == 0
    assert ingester.stats.records_fetched == 4
    assert ingester.stats.unchanged_records == 2
    assert db_session.scalar(select(func.count()).select_from(SourceRecord)) == 2
    client.close()


def test_nvd_api_key_is_sent_in_header_and_uses_keyed_rate_limit(
    db_session: Session, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("NVD_API_KEY", "test-key-placeholder")
    get_settings.cache_clear()
    requests: list[httpx.Request] = []

    def handler(request: httpx.Request) -> httpx.Response:
        requests.append(request)
        return httpx.Response(
            200,
            json={
                "totalResults": 0,
                "vulnerabilities": [],
                "timestamp": "2026-11-29T08:00:00.000Z",
            },
        )

    client = httpx.Client(transport=httpx.MockTransport(handler))
    ingester = NvdIngester(db_session, client=client, sleeper=lambda _delay: None)
    try:
        assert ingester.request_interval_seconds == 0.6
        assert ingester.run() == 0
        assert requests[0].headers["apiKey"] == "test-key-placeholder"
    finally:
        get_settings.cache_clear()
        client.close()


def test_nvd_targeted_enrichment_uses_cve_id_filter(db_session: Session) -> None:
    fixture = _load_fixture()
    expected_id = "CVE-2025-12345"
    requests: list[httpx.Request] = []

    def handler(request: httpx.Request) -> httpx.Response:
        requests.append(request)
        assert request.url.params["cveId"] == expected_id
        item = next(
            item
            for item in fixture["vulnerabilities"]
            if item["cve"]["id"] == expected_id
        )
        return httpx.Response(200, json={**fixture, "vulnerabilities": [item]})

    client = httpx.Client(transport=httpx.MockTransport(handler))
    ingester = NvdIngester(
        db_session,
        client=client,
        request_interval_seconds=0,
        sleeper=lambda _delay: None,
    )
    assert ingester.ingest_cve(expected_id) == 1
    assert len(requests) == 1
    assert db_session.get(Cve, expected_id) is not None
    assert db_session.scalar(select(func.count()).select_from(SourceRecord)) == 1
    health = db_session.get(SourceHealth, "nvd")
    assert health is not None
    assert health.last_attempt_at is None
    assert health.last_success_at is None
    assert health.source_last_updated_at is None
    client.close()
