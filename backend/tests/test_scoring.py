"""Tests for configured confidence scoring, separate from status rules."""

from datetime import UTC, datetime, timedelta
from decimal import Decimal

from app.models import Cve, SourceRecord
from app.verification.scoring import calculate_confidence


def _record(record_id: int, family: str) -> SourceRecord:
    return SourceRecord(
        id=record_id,
        source=f"source-{record_id}",
        family=family,
        external_id="CVE-2025-12345",
        cve_id="CVE-2025-12345",
        payload={},
        content_hash=f"{record_id:064x}",
        is_current=True,
        withdrawn_at=None,
    )


def test_confidence_score_uses_weights_and_does_not_set_status() -> None:
    now = datetime(2026, 11, 29, tzinfo=UTC)
    cve = Cve(
        id="CVE-2025-12345",
        status="unverified",
        confidence=0,
        in_kev=True,
        epss_score=Decimal("0.71"),
        updated_at=now,
    )
    records = [_record(1, "cve-record"), _record(2, "kev")]

    assert calculate_confidence(cve, records, now=now) == 71
    assert cve.status == "unverified"


def test_confidence_corroboration_caps_at_three_families_and_freshness_fades() -> None:
    now = datetime(2026, 11, 29, tzinfo=UTC)
    cve = Cve(
        id="CVE-2025-12345",
        status="unverified",
        confidence=0,
        in_kev=True,
        epss_score=Decimal("0.71"),
        updated_at=now - timedelta(days=90),
    )
    records = [
        _record(1, "cve-record"),
        _record(2, "kev"),
        _record(3, "vendor"),
    ]

    assert calculate_confidence(cve, records, now=now) == 87
