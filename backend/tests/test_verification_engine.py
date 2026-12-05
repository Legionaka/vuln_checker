"""Database tests for status transitions and their audit evidence."""

import json
from datetime import UTC, datetime, timedelta
from decimal import Decimal
from pathlib import Path

from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app.models import Advisory, Cve, SourceRecord, VerificationEvent
from app.verification.engine import verify_cve
from app.verification.scoring import calculate_confidence

FIXTURES = Path(__file__).parent / "fixtures"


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
    *,
    payload: dict[str, object] | None = None,
) -> SourceRecord:
    record = SourceRecord(
        source=source,
        family=family,
        external_id=cve_id,
        cve_id=cve_id,
        payload=payload or {"source": source},
        content_hash=content_hash,
        is_current=True,
    )
    session.add(record)
    return record


def _add_advisory(
    session: Session,
    cve_id: str,
    *,
    fixed: bool,
    withdrawn: bool = False,
    source: str = "ghsa",
    external_id: str = "GHSA-abcd-1234-efgh",
) -> tuple[SourceRecord, Advisory]:
    if source == "ghsa":
        raw = json.loads((FIXTURES / "ghsa_sample.json").read_text(encoding="utf-8"))[0]
        raw["ghsa_id"] = external_id
        raw["cve_id"] = cve_id
        raw["identifiers"] = [{"type": "CVE", "value": cve_id}]
        if not fixed:
            raw["vulnerabilities"] = []
    else:
        raw = json.loads((FIXTURES / "osv_sample.json").read_text(encoding="utf-8"))
        raw["id"] = external_id
        raw["aliases"] = [cve_id]
        if not fixed:
            raw["affected"] = []
    source_record = SourceRecord(
        source=source,
        family="advisory",
        external_id=external_id,
        cve_id=cve_id,
        payload=raw,
        content_hash="d" * 64,
        is_current=True,
    )
    session.add(source_record)
    session.flush()
    advisory = Advisory(
        source=source,
        external_id=external_id,
        cve_id=cve_id,
        aliases=[cve_id],
        summary="Fixture security advisory",
        affected=[{"ecosystem": "npm", "package": "example", "ranges": "< 2.0.0"}],
        fixed_versions=[{"package": "example", "version": "2.0.0"}] if fixed else [],
        source_record_id=source_record.id,
        withdrawn_at=datetime.now(UTC) if withdrawn else None,
    )
    session.add(advisory)
    return source_record, advisory


def test_engine_writes_initial_event_then_status_change_with_evidence(
    db_session: Session,
) -> None:
    cve_id = "CVE-2026-32101"
    cve = _add_cve(db_session, cve_id)
    cve.in_kev = True
    nvd_record = _add_record(db_session, cve_id, "nvd", "cve-record", "a" * 64)
    _add_record(db_session, cve_id, "cisa_kev", "kev", "b" * 64)
    db_session.flush()

    first_time = datetime(2026, 11, 29, 10, 0, tzinfo=UTC)
    first = verify_cve(db_session, cve_id, now=first_time)
    assert first.status_changed is True
    assert first.event_written is True
    assert first.old_status == "unverified"
    assert first.new_status == "corroborated"
    assert first.rule_id == "r2_two_sources"
    first_event = db_session.scalar(
        select(VerificationEvent).where(VerificationEvent.cve_id == cve_id)
    )
    assert first_event is not None and first_event.reason == "initial"
    assert cve.source_count == 2

    initial_event = db_session.scalar(
        select(VerificationEvent).where(VerificationEvent.cve_id == cve_id)
    )
    assert initial_event is not None
    assert initial_event.old_status is None
    assert initial_event.new_status == "corroborated"
    assert {item["family"] for item in initial_event.evidence} == {"cve-record", "kev"}
    assert all("content_hash" in item for item in initial_event.evidence)

    nvd_record.is_current = False
    cve.nvd_vuln_status = "Rejected"
    db_session.add(
        SourceRecord(
            source="nvd",
            family="cve-record",
            external_id=cve_id,
            cve_id=cve_id,
            payload={"cve": {"vulnStatus": "Rejected"}},
            content_hash="c" * 64,
            is_current=True,
        )
    )
    db_session.flush()
    second = verify_cve(db_session, cve_id, now=first_time + timedelta(seconds=1))
    assert second.old_status == "corroborated"
    assert second.new_status == "disputed"
    assert second.rule_id == "r5_disputed"
    assert second.event_written is True
    second_event = db_session.scalar(
        select(VerificationEvent)
        .where(VerificationEvent.cve_id == cve_id)
        .order_by(VerificationEvent.id.desc())
    )
    assert second_event is not None and second_event.reason == "evidence_changed"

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
    assert event.reason == "initial"
    assert event.old_status is None
    assert event.new_status == "unverified"
    assert event.evidence[0]["family"] == "cve-record"


def test_engine_uses_normalized_advisory_and_excludes_score_family(
    db_session: Session,
) -> None:
    """Normalized fixed versions trigger r4 and EPSS-family rows never count as sources."""

    cve_id = "CVE-2026-32103"
    cve = _add_cve(db_session, cve_id)
    _add_record(db_session, cve_id, "nvd", "cve-record", "e" * 64)
    _add_advisory(db_session, cve_id, fixed=True)
    _add_record(db_session, cve_id, "epss", "score", "f" * 64)
    db_session.flush()

    result = verify_cve(db_session, cve_id)
    assert result.new_status == "patched"
    assert result.rule_id == "r4_fixed_version"
    assert cve.source_count == 2
    assert cve.fixed_versions == [{"package": "example", "version": "2.0.0", "source": "ghsa"}]
    assert cve.affected == [
        {
            "ecosystem": "npm",
            "package": "example",
            "ranges": "< 2.0.0",
            "source": "ghsa",
        }
    ]
    event = db_session.scalar(select(VerificationEvent).where(VerificationEvent.cve_id == cve_id))
    assert event is not None
    assert event.rule_id == "r4_fixed_version"
    assert {item["family"] for item in event.evidence} == {"advisory"}


def test_engine_matches_stored_advisory_through_secondary_cve_alias(
    db_session: Session,
) -> None:
    primary_id = "CVE-2026-32111"
    alias_id = "CVE-2026-32112"
    _add_cve(db_session, primary_id)
    alias_cve = _add_cve(db_session, alias_id)
    _add_record(db_session, alias_id, "nvd", "cve-record", "8" * 64)
    source_record = SourceRecord(
        source="osv",
        family="advisory",
        external_id="OSV-ALIAS-32111",
        cve_id=primary_id,
        payload={"id": "OSV-ALIAS-32111", "aliases": [primary_id, alias_id]},
        content_hash="9" * 64,
        is_current=True,
    )
    db_session.add(source_record)
    db_session.flush()
    db_session.add(
        Advisory(
            source="osv",
            external_id="OSV-ALIAS-32111",
            cve_id=primary_id,
            aliases=[primary_id, alias_id],
            summary="Stored OSV alias fixture",
            affected=[],
            fixed_versions=[{"package": "sample", "version": "2.0.0"}],
            source_record_id=source_record.id,
        )
    )
    db_session.flush()

    result = verify_cve(db_session, alias_id)

    assert result.new_status == "patched"
    assert result.rule_id == "r4_fixed_version"
    assert alias_cve.source_count == 2
    event = db_session.scalar(
        select(VerificationEvent).where(VerificationEvent.cve_id == alias_id)
    )
    assert event is not None
    assert {item["source_record_id"] for item in event.evidence} == {source_record.id}


def test_withdrawn_advisory_is_ignored_and_status_is_recalculated(
    db_session: Session,
) -> None:
    """Removing withdrawn advisory evidence re-evaluates to the remaining evidence."""

    cve_id = "CVE-2026-32104"
    cve = _add_cve(db_session, cve_id)
    _add_record(db_session, cve_id, "nvd", "cve-record", "1" * 64)
    source_record, advisory = _add_advisory(db_session, cve_id, fixed=True)
    db_session.flush()
    assert verify_cve(db_session, cve_id).new_status == "patched"

    withdrawn_at = datetime.now(UTC)
    advisory.withdrawn_at = withdrawn_at
    source_record.withdrawn_at = withdrawn_at
    db_session.flush()
    result = verify_cve(db_session, cve_id)

    assert result.old_status == "patched"
    assert result.new_status == "unverified"
    assert result.rule_id == "no_match"
    assert cve.fixed_versions == []
    events = db_session.scalars(
        select(VerificationEvent).where(VerificationEvent.cve_id == cve_id)
    ).all()
    assert [event.rule_id for event in events] == ["r4_fixed_version", "no_match"]


def test_patched_falls_to_vendor_confirmed_when_one_fix_is_withdrawn(
    db_session: Session,
) -> None:
    """A remaining unfixed advisory supports vendor-confirmed after the fix is withdrawn."""

    cve_id = "CVE-2026-32105"
    cve = _add_cve(db_session, cve_id)
    fixed_record, fixed_advisory = _add_advisory(
        db_session, cve_id, fixed=True, external_id="GHSA-fixed-32105"
    )
    _add_advisory(db_session, cve_id, fixed=False, external_id="GHSA-open-32105")
    db_session.flush()
    assert verify_cve(db_session, cve_id).new_status == "patched"

    fixed_record.withdrawn_at = datetime.now(UTC)
    fixed_advisory.withdrawn_at = datetime.now(UTC)
    db_session.flush()
    result = verify_cve(db_session, cve_id)

    assert result.new_status == "vendor_confirmed"
    event = db_session.scalar(
        select(VerificationEvent)
        .where(VerificationEvent.cve_id == cve_id)
        .order_by(VerificationEvent.id.desc())
    )
    assert event is not None
    assert (event.old_status, event.new_status, event.rule_id, event.reason) == (
        "patched",
        "vendor_confirmed",
        "r3_vendor_advisory",
        "evidence_withdrawn",
    )
    assert [item["source_record_id"] for item in event.evidence] == [
        db_session.scalar(
            select(SourceRecord.id).where(SourceRecord.external_id == "GHSA-open-32105")
        )
    ]
    assert event.confidence == cve.confidence


def test_changed_advisory_without_fix_downgrades_with_evidence_changed_reason(
    db_session: Session,
) -> None:
    """An advisory edited to remove its fix is an explicit evidence change."""

    cve_id = "CVE-2026-32111"
    cve = _add_cve(db_session, cve_id)
    old_record, advisory = _add_advisory(
        db_session, cve_id, fixed=True, external_id="GHSA-changed-32111"
    )
    db_session.flush()
    assert verify_cve(db_session, cve_id).new_status == "patched"

    new_payload = json.loads(json.dumps(old_record.payload))
    new_payload["updated_at"] = "2025-01-05T12:00:00Z"
    new_payload["vulnerabilities"] = []
    old_record.is_current = False
    new_record = SourceRecord(
        source="ghsa",
        family="advisory",
        external_id=old_record.external_id,
        cve_id=cve_id,
        payload=new_payload,
        content_hash="8" * 64,
        is_current=True,
    )
    db_session.add(new_record)
    db_session.flush()
    advisory.source_record_id = new_record.id
    advisory.fixed_versions = []
    db_session.flush()

    result = verify_cve(db_session, cve_id)
    assert result.new_status == "vendor_confirmed"
    assert result.rule_id == "r3_vendor_advisory"
    event = db_session.scalar(
        select(VerificationEvent)
        .where(VerificationEvent.cve_id == cve_id)
        .order_by(VerificationEvent.id.desc())
    )
    assert event is not None
    assert event.reason == "evidence_changed"
    assert event.rule_id == "r3_vendor_advisory"
    assert [item["source_record_id"] for item in event.evidence] == [new_record.id]
    assert event.confidence == cve.confidence


def test_vendor_confirmed_falls_to_corroborated_or_unverified_on_withdrawal(
    db_session: Session,
) -> None:
    """Withdrawal re-evaluates to corroborated with two families or unverified with one."""

    corroborated_id = "CVE-2026-32106"
    _add_cve(db_session, corroborated_id)
    nvd = _add_record(db_session, corroborated_id, "nvd", "cve-record", "2" * 64)
    kev = _add_record(db_session, corroborated_id, "cisa_kev", "kev", "3" * 64)
    advisory_record, advisory = _add_advisory(
        db_session, corroborated_id, fixed=False, external_id="GHSA-open-32106"
    )

    unverified_id = "CVE-2026-32107"
    _add_cve(db_session, unverified_id)
    only_nvd = _add_record(db_session, unverified_id, "nvd", "cve-record", "4" * 64)
    only_advisory_record, only_advisory = _add_advisory(
        db_session, unverified_id, fixed=False, external_id="GHSA-open-32107"
    )
    db_session.flush()
    assert verify_cve(db_session, corroborated_id).new_status == "vendor_confirmed"
    assert verify_cve(db_session, unverified_id).new_status == "vendor_confirmed"

    withdrawn_at = datetime.now(UTC)
    advisory_record.withdrawn_at = withdrawn_at
    advisory.withdrawn_at = withdrawn_at
    only_advisory_record.withdrawn_at = withdrawn_at
    only_advisory.withdrawn_at = withdrawn_at
    db_session.flush()
    corroborated = verify_cve(db_session, corroborated_id)
    unverified = verify_cve(db_session, unverified_id)

    assert corroborated.new_status == "corroborated"
    assert unverified.new_status == "unverified"
    for cve_id, expected_status, expected_rule, expected_evidence in (
        (corroborated_id, "corroborated", "r2_two_sources", {nvd.id, kev.id}),
        (unverified_id, "unverified", "no_match", {only_nvd.id}),
    ):
        event = db_session.scalar(
            select(VerificationEvent)
            .where(VerificationEvent.cve_id == cve_id)
            .order_by(VerificationEvent.id.desc())
        )
        assert event is not None
        assert event.new_status == expected_status
        assert event.rule_id == expected_rule
        assert event.reason == "evidence_withdrawn"
        assert {item["source_record_id"] for item in event.evidence} == expected_evidence
        assert event.confidence == db_session.get(Cve, cve_id).confidence


def test_ghsa_withdrawal_with_osv_remaining_keeps_advisory_status(
    db_session: Session,
) -> None:
    """OSV and GHSA are one family, so withdrawing GHSA leaves vendor-confirmed unchanged."""

    cve_id = "CVE-2026-32108"
    _add_cve(db_session, cve_id)
    ghsa_record, ghsa = _add_advisory(
        db_session, cve_id, fixed=False, external_id="GHSA-open-32108"
    )
    _add_advisory(
        db_session,
        cve_id,
        fixed=False,
        source="osv",
        external_id="GO-2026-32108",
    )
    db_session.flush()
    assert verify_cve(db_session, cve_id).new_status == "vendor_confirmed"
    previous_event_count = db_session.scalar(
        select(func.count())
        .select_from(VerificationEvent)
        .where(VerificationEvent.cve_id == cve_id)
    )

    ghsa_record.withdrawn_at = datetime.now(UTC)
    ghsa.withdrawn_at = datetime.now(UTC)
    db_session.flush()
    result = verify_cve(db_session, cve_id)

    assert result.new_status == "vendor_confirmed"
    assert result.event_written is False
    assert (
        db_session.scalar(
            select(func.count())
            .select_from(VerificationEvent)
            .where(VerificationEvent.cve_id == cve_id)
        )
        == previous_event_count
    )


def test_restoring_advisory_raises_status_with_new_evidence_event(db_session: Session) -> None:
    """A restored withdrawn fix becomes current evidence and raises status again."""

    cve_id = "CVE-2026-32109"
    _add_cve(db_session, cve_id)
    advisory_record, advisory = _add_advisory(
        db_session, cve_id, fixed=True, external_id="GHSA-restored-32109"
    )
    db_session.flush()
    assert verify_cve(db_session, cve_id).new_status == "patched"
    advisory_record.withdrawn_at = datetime.now(UTC)
    advisory.withdrawn_at = datetime.now(UTC)
    db_session.flush()
    assert verify_cve(db_session, cve_id).new_status == "unverified"

    advisory_record.withdrawn_at = None
    advisory.withdrawn_at = None
    db_session.flush()
    result = verify_cve(db_session, cve_id)
    assert result.new_status == "patched"
    event = db_session.scalar(
        select(VerificationEvent)
        .where(VerificationEvent.cve_id == cve_id)
        .order_by(VerificationEvent.id.desc())
    )
    assert event is not None and event.reason == "evidence_added"


def test_disputed_falls_only_after_dispute_record_withdrawal(db_session: Session) -> None:
    """A dispute remains highest priority until its explicit record withdrawal."""

    cve_id = "CVE-2026-32110"
    cve = _add_cve(db_session, cve_id)
    _add_record(db_session, cve_id, "nvd", "cve-record", "5" * 64)
    _add_record(db_session, cve_id, "cisa_kev", "kev", "6" * 64)
    rule_fixture = json.loads((FIXTURES / "rule_evidence.json").read_text(encoding="utf-8"))
    dispute = _add_record(
        db_session,
        cve_id,
        "ghsa",
        "vendor",
        "7" * 64,
        payload={**rule_fixture["vendor_dispute"], "type": "reviewed"},
    )
    db_session.flush()
    assert verify_cve(db_session, cve_id).new_status == "disputed"
    assert verify_cve(db_session, cve_id).new_status == "disputed"

    dispute.withdrawn_at = datetime.now(UTC)
    db_session.flush()
    result = verify_cve(db_session, cve_id)
    assert result.new_status == "corroborated"
    event = db_session.scalar(
        select(VerificationEvent)
        .where(VerificationEvent.cve_id == cve_id)
        .order_by(VerificationEvent.id.desc())
    )
    assert event is not None
    assert event.reason == "dispute_withdrawn"
    assert event.rule_id == "r2_two_sources"
    assert {item["family"] for item in event.evidence} == {"cve-record", "kev"}
    assert event.confidence == cve.confidence


def test_verification_status_and_confidence_regression_fixtures(
    db_session: Session,
) -> None:
    """Replay recorded source fixtures across all five statuses and confidence components."""

    cases = json.loads((FIXTURES / "verification_regression.json").read_text(encoding="utf-8"))
    nvd_entry = json.loads((FIXTURES / "nvd_sample.json").read_text(encoding="utf-8"))[
        "vulnerabilities"
    ][0]
    kev_entry = json.loads((FIXTURES / "kev_sample.json").read_text(encoding="utf-8"))[
        "vulnerabilities"
    ][0]
    ghsa_payload = json.loads((FIXTURES / "ghsa_sample.json").read_text(encoding="utf-8"))[0]
    now = datetime(2026, 11, 29, 12, 0, tzinfo=UTC)
    expected_rules = {
        "unverified": "no_match",
        "corroborated": "r2_two_sources",
        "vendor_confirmed": "r3_vendor_advisory",
        "patched": "r4_fixed_version",
        "disputed": "r5_disputed",
    }

    for case in cases:
        cve_id = case["id"]
        cve = Cve(
            id=cve_id,
            status="unverified",
            confidence=0,
            in_kev=case["in_kev"],
            epss_score=Decimal(case["epss_score"]),
            nvd_vuln_status=case["nvd_status"],
            updated_at=now - timedelta(days=case["age_days"]),
        )
        db_session.add(cve)
        db_session.flush()
        advisory_sources: list[Advisory] = []
        for index, source_key in enumerate(case["records"], start=1):
            if source_key in {"nvd", "score"}:
                source = "nvd" if source_key == "nvd" else "epss"
                family = "cve-record" if source_key == "nvd" else "score"
                payload = (
                    json.loads(json.dumps(nvd_entry))
                    if source_key == "nvd"
                    else {
                        "cve": cve_id,
                        "epss": case["epss_score"],
                    }
                )
                if source_key == "nvd":
                    payload["cve"]["id"] = cve_id
                _add_record(
                    db_session,
                    cve_id,
                    source,
                    family,
                    f"{index:064x}",
                    payload=payload,
                )
                continue
            if source_key == "kev":
                payload = json.loads(json.dumps(kev_entry))
                payload["cveID"] = cve_id
                _add_record(
                    db_session,
                    cve_id,
                    "cisa_kev",
                    "kev",
                    f"{index:064x}",
                    payload=payload,
                )
                continue

            raw = json.loads(json.dumps(ghsa_payload))
            raw["ghsa_id"] = f"GHSA-{cve_id[-4:]}-{index:04d}-test"
            raw["cve_id"] = cve_id
            raw["identifiers"] = [{"type": "CVE", "value": cve_id}]
            if source_key == "ghsa_unfixed":
                raw["vulnerabilities"] = []
                fixed_versions: list[dict[str, str]] = []
            else:
                fixed_versions = [{"package": "sample-package", "version": "1.2.3"}]
            source_record = SourceRecord(
                source="ghsa",
                family="advisory",
                external_id=raw["ghsa_id"],
                cve_id=cve_id,
                payload=raw,
                content_hash=f"{index:064x}",
                is_current=True,
            )
            db_session.add(source_record)
            db_session.flush()
            advisory = Advisory(
                source="ghsa",
                external_id=raw["ghsa_id"],
                cve_id=cve_id,
                aliases=[cve_id],
                summary=raw["summary"],
                affected=[],
                fixed_versions=fixed_versions,
                source_record_id=source_record.id,
            )
            db_session.add(advisory)
            advisory_sources.append(advisory)
        db_session.flush()

        result = verify_cve(db_session, cve_id, now=now)
        assert result.new_status == case["expected_status"]
        assert result.rule_id == expected_rules[case["expected_status"]]
        assert result.confidence == case["expected_confidence"]
        assert cve.source_count == sum(source != "score" for source in case["records"])
        assert cve.confidence == case["expected_confidence"]


def test_unreviewed_ghsa_does_not_change_status_count_or_confidence(
    db_session: Session,
) -> None:
    cve_id = "CVE-2026-32199"
    cve = _add_cve(db_session, cve_id)
    nvd = _add_record(db_session, cve_id, "nvd", "cve-record", "e" * 64)
    kev = _add_record(db_session, cve_id, "cisa_kev", "kev", "f" * 64)
    ghsa, _advisory = _add_advisory(db_session, cve_id, fixed=False)
    ghsa.payload = {"type": "unreviewed"}
    db_session.flush()

    now = datetime(2026, 12, 5, 12, 0, tzinfo=UTC)
    result = verify_cve(db_session, cve_id, now=now)

    assert result.new_status == "corroborated"
    assert cve.source_count == 2
    assert result.confidence == calculate_confidence(cve, [nvd, kev], now=now)
    event = db_session.scalar(select(VerificationEvent).where(VerificationEvent.cve_id == cve_id))
    assert event is not None
    assert {item["source"] for item in event.evidence} == {"nvd", "cisa_kev"}
