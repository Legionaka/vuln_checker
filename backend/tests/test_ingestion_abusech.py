"""Recorded-fixture tests for URLhaus and ThreatFox ingestion."""

import json
from copy import deepcopy
from pathlib import Path
from typing import Any

import httpx
from sqlalchemy import select
from sqlalchemy.orm import Session

import app.ingestion.abusech as abusech_module
from app.core.config import Settings
from app.ingestion.abusech import AbuseChIngester
from app.models import Cve, LiveSignal, SourceHealth, SourceRecord

FIXTURES = Path(__file__).parent / "fixtures"


def _read(name: str) -> dict[str, Any]:
    return json.loads((FIXTURES / name).read_text(encoding="utf-8"))


def test_abusech_ingestion_keeps_indicators_internal_and_is_idempotent(
    db_session: Session, monkeypatch: Any
) -> None:
    urlhaus = _read("urlhaus_recent.json")
    threatfox = _read("threatfox_recent.json")
    requests: list[httpx.Request] = []

    def handler(request: httpx.Request) -> httpx.Response:
        requests.append(request)
        assert request.headers["Auth-Key"] == "fixture-key"
        if request.url.host == "urlhaus-api.abuse.ch":
            assert request.url.path == "/v1/urls/recent/limit/1000/"
            return httpx.Response(200, json=urlhaus)
        assert request.url.host == "threatfox-api.abuse.ch"
        assert request.method == "POST"
        assert json.loads(request.content) == {"query": "get_iocs", "days": 1}
        return httpx.Response(200, json=threatfox)

    monkeypatch.setattr(
        abusech_module,
        "get_runtime_settings",
        lambda: Settings(abusech_auth_key="fixture-key"),
    )
    db_session.add(Cve(id="CVE-2025-12345"))
    db_session.flush()
    client = httpx.Client(transport=httpx.MockTransport(handler))

    stats = AbuseChIngester(db_session, client=client, sleeper=lambda _: None).run()
    assert stats.urlhaus_fetched == stats.urlhaus_new == 1
    assert stats.threatfox_fetched == stats.threatfox_new == 1
    assert stats.signals_created == 3
    records = db_session.scalars(select(SourceRecord).where(SourceRecord.source == "abusech")).all()
    assert len(records) == 2
    threatfox_record = next(
        record for record in records if record.external_id.startswith("threatfox:")
    )
    assert "country" not in threatfox_record.payload
    assert "ioc" in threatfox_record.payload
    urlhaus_signal = db_session.scalar(
        select(LiveSignal).where(LiveSignal.external_id.like("urlhaus:malware_indicator:%"))
    )
    assert urlhaus_signal is not None
    assert urlhaus_signal.cve_id is None
    assert urlhaus_signal.target_country is None
    assert "1 new malware distribution URLs" in urlhaus_signal.title
    assert urlhaus_signal.reference_url == "https://urlhaus.abuse.ch/"
    threatfox_signal = db_session.scalar(
        select(LiveSignal).where(LiveSignal.external_id.like("threatfox:c2_indicator:%"))
    )
    assert threatfox_signal is not None
    assert threatfox_signal.signal_type == "c2_indicator"
    assert threatfox_signal.target_country is None
    assert threatfox_signal.reference_url == "https://threatfox.abuse.ch/"
    assert "TestFamily (1)" in threatfox_signal.title
    assert "198.51.100.25" not in threatfox_signal.title
    assert "malware.example.test" not in threatfox_signal.title
    cve_signal = db_session.scalar(
        select(LiveSignal).where(LiveSignal.external_id.like("abusech:cve:CVE-2025-12345:%"))
    )
    assert cve_signal is not None
    assert cve_signal.title == "CVE-2025-12345 was tagged in an abuse.ch report."

    second = AbuseChIngester(db_session, client=client, sleeper=lambda _: None).run()
    assert second.urlhaus_unchanged == second.threatfox_unchanged == 1
    assert second.signals_created == 0
    assert (
        len(db_session.scalars(select(LiveSignal).where(LiveSignal.source == "abusech")).all()) == 3
    )
    assert len(requests) == 4
    assert db_session.get(SourceHealth, "abusech").last_success_at is not None
    client.close()


def test_one_abusech_feed_failure_does_not_block_the_other(
    db_session: Session, monkeypatch: Any
) -> None:
    monkeypatch.setattr(
        abusech_module,
        "get_runtime_settings",
        lambda: Settings(abusech_auth_key="fixture-key"),
    )
    client = httpx.Client(
        transport=httpx.MockTransport(
            lambda request: (
                httpx.Response(503)
                if request.url.host == "urlhaus-api.abuse.ch"
                else httpx.Response(200, json=_read("threatfox_recent.json"))
            )
        )
    )
    ingester = AbuseChIngester(db_session, client=client, sleeper=lambda _: None)
    stats = ingester.run()
    assert stats.urlhaus_error == "SourceFetchError"
    assert stats.threatfox_new == 1
    assert db_session.get(SourceHealth, "abusech").last_success_at is not None
    client.close()


def test_abusech_reactivates_a_previous_hash_without_duplicate_history(
    db_session: Session,
) -> None:
    """A source reverting to an earlier payload restores that history row."""
    original = _read("urlhaus_recent.json")["urls"][0]
    changed = deepcopy(original)
    changed["url_status"] = "offline"
    ingester = AbuseChIngester(db_session)
    ingester._store_indicator("urlhaus", original)
    ingester._store_indicator("urlhaus", changed)
    ingester._store_indicator("urlhaus", original)
    db_session.flush()

    versions = db_session.scalars(
        select(SourceRecord).where(
            SourceRecord.source == "abusech",
            SourceRecord.external_id == "urlhaus:1234567",
        )
    ).all()
    assert len(versions) == 2
    assert sum(record.is_current for record in versions) == 1
    current = next(record for record in versions if record.is_current)
    assert current.payload["url_status"] == "online"
    assert ingester.abusech_stats.urlhaus_changed == 2
    ingester.close()
