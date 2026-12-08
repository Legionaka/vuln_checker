"""Recorded-fixture tests for CISA KEV ingestion."""

import json
from pathlib import Path
from typing import Any

import httpx
import pytest
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app.ingestion.kev import KevIngester
from app.models import Cve, SourceHealth, SourceRecord

FIXTURE = Path(__file__).parent / "fixtures" / "kev_sample.json"


def _load_fixture() -> dict[str, Any]:
    return json.loads(FIXTURE.read_text(encoding="utf-8"))


def _client_for(payloads: list[dict[str, Any]]) -> tuple[httpx.Client, list[float]]:
    delays: list[float] = []

    def handler(_request: httpx.Request) -> httpx.Response:
        payload = payloads.pop(0) if len(payloads) > 1 else payloads[0]
        return httpx.Response(200, json=payload)

    return (
        httpx.Client(transport=httpx.MockTransport(handler)),
        delays,
    )


def test_kev_ingestion_is_idempotent_and_keeps_changed_payload_history(
    db_session: Session,
) -> None:
    payload = _load_fixture()
    client, _ = _client_for([payload])

    ingester = KevIngester(db_session, client=client)
    assert ingester.run() == 2
    assert ingester.stats.records_fetched == 2
    assert ingester.stats.new_records == 2
    assert ingester.stats.cves_created == 2
    first_updated_at = db_session.get(Cve, "CVE-2025-12345").updated_at
    assert db_session.get(Cve, "CVE-2025-12345").in_kev is True
    assert db_session.get(Cve, "CVE-2025-12345").kev_date_added.isoformat() == "2025-01-02"

    assert ingester.run() == 0
    assert ingester.stats.records_fetched == 4
    assert ingester.stats.unchanged_records == 2
    assert db_session.scalar(select(func.count()).select_from(SourceRecord)) == 2
    assert db_session.get(Cve, "CVE-2025-12345").updated_at == first_updated_at

    payload["vulnerabilities"][0]["notes"] = "The source record changed."
    assert ingester.run() == 1
    assert ingester.stats.changed_records == 1
    versions = (
        db_session.execute(select(SourceRecord).where(SourceRecord.external_id == "CVE-2025-12345"))
        .scalars()
        .all()
    )
    assert len(versions) == 2
    assert sum(record.is_current for record in versions) == 1
    assert sum(record.withdrawn_at is None for record in versions) == 2
    client.close()


def test_kev_record_missing_from_later_full_feed_is_not_withdrawn(
    db_session: Session,
) -> None:
    """Catalog absence alone does not retract a KEV record or its verification evidence."""

    initial = _load_fixture()
    later = {
        **initial,
        "count": 1,
        "vulnerabilities": [initial["vulnerabilities"][0]],
    }
    client, _ = _client_for([initial, later])
    ingester = KevIngester(db_session, client=client)
    assert ingester.run() == 2
    assert ingester.run() == 0

    missing_id = initial["vulnerabilities"][1]["cveID"]
    missing_record = db_session.scalar(
        select(SourceRecord).where(
            SourceRecord.source == "cisa_kev",
            SourceRecord.external_id == missing_id,
            SourceRecord.is_current.is_(True),
        )
    )
    assert missing_record is not None and missing_record.withdrawn_at is None
    missing_cve = db_session.get(Cve, missing_id)
    assert missing_cve is not None and missing_cve.in_kev is True
    client.close()


@pytest.mark.parametrize("status_code", [403, 429, 503])
def test_kev_ingestion_retries_transient_response(db_session: Session, status_code: int) -> None:
    payload = _load_fixture()
    attempts = 0
    delays: list[float] = []

    def handler(_request: httpx.Request) -> httpx.Response:
        nonlocal attempts
        attempts += 1
        if attempts == 1:
            return httpx.Response(status_code, json={"error": "transient error"})
        return httpx.Response(200, json=payload)

    client = httpx.Client(transport=httpx.MockTransport(handler))
    assert KevIngester(db_session, client=client, sleeper=delays.append).run() == 2
    assert attempts == 2
    assert delays == [1]
    health = db_session.get(SourceHealth, "cisa_kev")
    assert health is not None
    assert health.last_failure_at is not None
    assert health.last_failure_reason == f"HTTP {status_code}"
    assert health.last_error is None
    client.close()
