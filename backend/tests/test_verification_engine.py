"""Database tests for status transitions and their audit evidence."""

from datetime import UTC, datetime, timedelta

from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app.models import Cve, SourceRecord, VerificationEvent
from app.verification.engine import verify_cve


def _add_cve(session: Session, cve_id: str) -> Cve:
    cve = Cve(
        id=cve_id,
        status="unverified",
        confidence=0,
        in_kev=False,
        nvd_vuln_status="Analyzed",
    )
    session.add(cve)
    session.flush()
    return cve


def _add_record(
    session: Session,
    cve_id: str,
    source: str,
    family: str,
    content_hash: str,
) -> None:
    session.add(
        SourceRecord(
            source=source,
            family=family,
            external_id=cve_id,
            cve_id=cve_id,
            payload={"source": source},
            content_hash=content_hash,
            is_current=True,
        )
    )


def test_engine_writes_initial_event_then_status_change_with_evidence(
    db_session: Session,
) -> None:
    cve_id = "CVE-2026-32101"
    cve = _add_cve(db_session, cve_id)
    cve.in_kev = True
    _add_record(db_session, cve_id, "nvd", "cve-record", "a" * 64)
    _add_record(db_session, cve_id, "cisa_kev", "kev", "b" * 64)
    db_session.flush()

    first_time = datetime(2026, 11, 29, 10, 0, tzinfo=UTC)
    first = verify_cve(db_session, cve_id, now=first_time)
    assert first.status_changed is True
    assert first.event_written is True
    assert first.old_status == "unverified"
    assert first.new_status == "corroborated"
    assert first.rule_id == "r2_two_sources"
    assert cve.source_count == 2

    initial_event = db_session.scalar(
        select(VerificationEvent).where(VerificationEvent.cve_id == cve_id)
    )
    assert initial_event is not None
    assert initial_event.old_status is None
    assert initial_event.new_status == "corroborated"
    assert {item["family"] for item in initial_event.evidence} == {"cve-record", "kev"}
    assert all("content_hash" in item for item in initial_event.evidence)

    cve.nvd_vuln_status = "Rejected"
    db_session.flush()
    second = verify_cve(db_session, cve_id, now=first_time + timedelta(seconds=1))
    assert second.old_status == "corroborated"
    assert second.new_status == "disputed"
    assert second.rule_id == "r5_disputed"
    assert second.event_written is True

    unchanged = verify_cve(db_session, cve_id, now=first_time + timedelta(seconds=2))
    assert unchanged.status_changed is False
    assert unchanged.event_written is False
    assert (
        db_session.scalar(
            select(func.count())
            .select_from(VerificationEvent)
            .where(VerificationEvent.cve_id == cve_id)
        )
        == 2
    )


def test_engine_records_first_no_match_as_unverified_event(
    db_session: Session,
) -> None:
    cve_id = "CVE-2026-32102"
    _add_cve(db_session, cve_id)
    _add_record(db_session, cve_id, "nvd", "cve-record", "c" * 64)
    db_session.flush()

    result = verify_cve(db_session, cve_id)
    assert result.rule_id == "no_match"
    assert result.new_status == "unverified"
    assert result.status_changed is False
    assert result.event_written is True
    cve = db_session.get(Cve, cve_id)
    assert cve is not None
    assert cve.source_count == 1
    event = db_session.scalar(select(VerificationEvent).where(VerificationEvent.cve_id == cve_id))
    assert event is not None
    assert event.rule_id == "no_match"
    assert event.old_status is None
    assert event.new_status == "unverified"
    assert event.evidence[0]["family"] == "cve-record"
