"""Recorded-fixture tests for FIRST EPSS score synchronization."""

from __future__ import annotations

import gzip
from datetime import date
from decimal import Decimal
from pathlib import Path

import httpx
import pytest
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app.ingestion.epss import EpssIngester
from app.models import Cve, SourceRecord

FIXTURE = Path(__file__).parent / "fixtures" / "epss_sample.csv"


def _client() -> httpx.Client:
    compressed_fixture = gzip.compress(FIXTURE.read_bytes())

    def handler(request: httpx.Request) -> httpx.Response:
        assert request.url.host == "epss.example.invalid"
        return httpx.Response(200, content=compressed_fixture)

    return httpx.Client(transport=httpx.MockTransport(handler))


def test_epss_updates_existing_cves_in_bounded_batches_without_source_records(
    db_session: Session,
) -> None:
    """CSV rows update known CVEs in small batches and do not create raw records."""

    db_session.add_all([Cve(id="CVE-2025-12345"), Cve(id="CVE-2025-12346")])
    db_session.flush()
    ingester = EpssIngester(
        db_session,
        url="https://epss.example.invalid/scores.csv.gz",
        batch_size=1,
        client=_client(),
        sleeper=lambda _delay: None,
    )
    assert ingester.run() == 2
    assert ingester.stats.records_fetched == 3
    assert ingester.stats.changed_records == 2
    first = db_session.get(Cve, "CVE-2025-12345")
    second = db_session.get(Cve, "CVE-2025-12346")
    assert first is not None
    assert (first.epss_score, first.epss_percentile, first.epss_date) == (
        Decimal("0.75000"),
        Decimal("0.91000"),
        date(2025, 1, 4),
    )
    assert second is not None and second.epss_score == Decimal("0.02000")
    assert db_session.scalar(select(func.count()).select_from(SourceRecord)) == 0

    rerun = EpssIngester(
        db_session,
        url="https://epss.example.invalid/scores.csv.gz",
        batch_size=1,
        client=_client(),
        sleeper=lambda _delay: None,
    )
    assert rerun.run() == 2
    assert db_session.scalar(select(func.count()).select_from(SourceRecord)) == 0


def test_epss_rejects_invalid_probability_values() -> None:
    """Malformed score data fails closed instead of persisting invalid probabilities."""

    from app.ingestion.base import SourceFetchError

    content = "cve,epss,percentile\nCVE-2025-12345,1.5,0.5\n"
    score_date, rows = EpssIngester._parse_csv(content)
    assert score_date is not None
    with pytest.raises(SourceFetchError):
        next(rows)


def test_epss_follows_same_host_https_redirect(db_session: Session) -> None:
    """Follow the daily file redirect without accepting a host change."""

    compressed_fixture = gzip.compress(FIXTURE.read_bytes())
    seen: list[str] = []

    def handler(request: httpx.Request) -> httpx.Response:
        seen.append(str(request.url))
        if request.url.path.endswith("current.csv.gz"):
            return httpx.Response(302, headers={"Location": "epss_scores-2025-01-04.csv.gz"})
        return httpx.Response(200, content=compressed_fixture)

    db_session.add(Cve(id="CVE-2025-12345"))
    db_session.flush()
    ingester = EpssIngester(
        db_session,
        url="https://epss.example.invalid/epss_scores-current.csv.gz",
        client=httpx.Client(transport=httpx.MockTransport(handler)),
        sleeper=lambda _delay: None,
    )
    assert ingester.run() == 1
    assert seen == [
        "https://epss.example.invalid/epss_scores-current.csv.gz",
        "https://epss.example.invalid/epss_scores-2025-01-04.csv.gz",
    ]
