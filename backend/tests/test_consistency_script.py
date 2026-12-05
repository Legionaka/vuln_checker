"""Fixture tests for the advisory/CVE invariant consistency check."""

from sqlalchemy.orm import Session

from app.models import Advisory, Cve, SourceRecord


def test_consistency_accepts_only_authoritative_advisory_statuses(db_session: Session) -> None:
    cve = Cve(id="CVE-2026-90001", status="vendor_confirmed", confidence=40)
    db_session.add(cve)
    db_session.flush()
    record = SourceRecord(
        source="ghsa",
        family="advisory",
        external_id="GHSA-valid-90001",
        cve_id=cve.id,
        payload={"ghsa_id": "GHSA-valid-90001"},
        content_hash="a" * 64,
        is_current=True,
    )
    db_session.add(record)
    db_session.flush()
    db_session.add(
        Advisory(
            source="ghsa",
            external_id=record.external_id,
            cve_id=cve.id,
            aliases=[cve.id],
            fixed_versions=[],
            source_record_id=record.id,
        )
    )
    db_session.commit()

    from app.tasks.verify_consistency import check_consistency

    assert check_consistency([("vendor_confirmed", 1)], [])["violations"] == []


def test_consistency_rejects_unverified_advisory_cve(db_session: Session) -> None:
    cve = Cve(id="CVE-2026-90002", status="unverified", confidence=0)
    db_session.add(cve)
    db_session.flush()
    record = SourceRecord(
        source="ghsa",
        family="advisory",
        external_id="GHSA-invalid-90002",
        cve_id=cve.id,
        payload={"ghsa_id": "GHSA-invalid-90002"},
        content_hash="b" * 64,
        is_current=True,
    )
    db_session.add(record)
    db_session.flush()
    db_session.add(
        Advisory(
            source="ghsa",
            external_id=record.external_id,
            cve_id=cve.id,
            aliases=[cve.id],
            fixed_versions=[],
            source_record_id=record.id,
        )
    )
    db_session.commit()

    from app.tasks.verify_consistency import check_consistency

    violations = check_consistency([("unverified", 1)], [])["violations"]
    assert any("status=unverified" in item for item in violations)
