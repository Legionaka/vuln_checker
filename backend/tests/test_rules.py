"""Fixture-driven tests for all five verification rules and their precedence."""

import json
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from app.models import Advisory, Cve, SourceRecord
from app.verification.rules import (
    evaluate_rules,
    r1_community_only,
    r2_two_sources,
    r3_vendor_advisory,
    r4_fixed_version,
    r5_disputed,
)

FIXTURES = Path(__file__).parent / "fixtures"


def _fixture(name: str) -> dict[str, Any]:
    return json.loads((FIXTURES / name).read_text(encoding="utf-8"))


def _cve(**overrides: Any) -> Cve:
    values: dict[str, Any] = {
        "id": "CVE-2025-12345",
        "status": "unverified",
        "confidence": 0,
        "in_kev": False,
        "fixed_versions": [],
        "nvd_vuln_status": None,
    }
    values.update(overrides)
    return Cve(**values)


def _record(
    record_id: int,
    source: str,
    family: str,
    payload: dict[str, Any],
    *,
    current: bool = True,
) -> SourceRecord:
    return SourceRecord(
        id=record_id,
        source=source,
        family=family,
        external_id="CVE-2025-12345",
        cve_id="CVE-2025-12345",
        payload=payload,
        content_hash=f"{record_id:064x}",
        is_current=current,
        withdrawn_at=None,
    )


def _nvd_record(record_id: int = 1, *, status: str = "Analyzed") -> SourceRecord:
    entry = _fixture("nvd_sample.json")["vulnerabilities"][0]
    entry["cve"]["vulnStatus"] = status
    return _record(record_id, "nvd", "cve-record", entry)


def _kev_record(record_id: int = 2) -> SourceRecord:
    entry = _fixture("kev_sample.json")["vulnerabilities"][0]
    return _record(record_id, "cisa_kev", "kev", entry)


def _advisory(record_id: int = 3, *, fixed: bool = False) -> SourceRecord:
    source_fixtures = _fixture("rule_evidence.json")
    payload = source_fixtures["advisory_fixed" if fixed else "advisory_unfixed"]
    return _record(record_id, f"advisory-{record_id}", "advisory", payload)


def _advisory_row(record: SourceRecord, *, fixed: bool = False) -> Advisory:
    return Advisory(
        id=record.id,
        source=record.source,
        external_id=record.external_id,
        cve_id=record.cve_id,
        aliases=[record.cve_id],
        affected=[],
        fixed_versions=[{"package": "example", "version": "2.4.1"}] if fixed else [],
        source_record_id=record.id,
    )


def test_r5_disputed_match_nonmatch_and_precedence() -> None:
    rejected = _nvd_record(status="Rejected")
    cve = _cve(nvd_vuln_status="Rejected")
    assert r5_disputed(cve, [rejected]).rule_id == "r5_disputed"
    assert r5_disputed(_cve(nvd_vuln_status="Analyzed"), [_nvd_record()]) is None

    vendor_dispute = _record(
        4,
        "vendor-feed",
        "vendor",
        _fixture("rule_evidence.json")["vendor_dispute"],
    )
    assert r5_disputed(_cve(), [vendor_dispute]).status == "disputed"
    advisory_record = _advisory(fixed=True)
    assert (
        evaluate_rules(
            cve, [rejected, advisory_record], [_advisory_row(advisory_record, fixed=True)]
        ).rule_id
        == "r5_disputed"
    )


def test_r4_fixed_version_match_nonmatch_and_precedence() -> None:
    fixed = _advisory(fixed=True)
    fixed_row = _advisory_row(fixed, fixed=True)
    assert r4_fixed_version(_cve(), [fixed], [fixed_row]).status == "patched"
    assert r4_fixed_version(_cve(), [_advisory(fixed=False)], []) is None
    assert evaluate_rules(_cve(), [fixed], [fixed_row]).rule_id == "r4_fixed_version"
    withdrawn = _advisory_row(fixed, fixed=True)
    withdrawn_at = datetime.now(UTC)
    withdrawn.withdrawn_at = withdrawn_at
    fixed.withdrawn_at = withdrawn_at
    assert r4_fixed_version(_cve(), [fixed], [withdrawn]) is None
    vendor_fixed = _record(
        11,
        "vendor-feed",
        "vendor",
        _fixture("rule_evidence.json")["vendor_fixed"],
    )
    assert r4_fixed_version(_cve(), [vendor_fixed]) is not None
    assert r3_vendor_advisory(_cve(), [fixed], [withdrawn]) is None
    result = evaluate_rules(_cve(), [_nvd_record(), _kev_record(), fixed], [withdrawn])
    assert result is not None and result.rule_id == "r2_two_sources"


def test_r3_vendor_advisory_match_nonmatch_and_precedence() -> None:
    advisory = _advisory(fixed=False)
    advisory_row = _advisory_row(advisory)
    assert r3_vendor_advisory(_cve(), [advisory], [advisory_row]).status == "vendor_confirmed"
    assert r3_vendor_advisory(_cve(), [_nvd_record()], []) is None
    vendor_record = _record(
        12,
        "vendor-feed",
        "vendor",
        _fixture("rule_evidence.json")["vendor_confirmed"],
    )
    assert r3_vendor_advisory(_cve(), [vendor_record], []).status == "vendor_confirmed"
    result = evaluate_rules(_cve(), [_nvd_record(), _kev_record(), advisory], [advisory_row])
    assert result is not None and result.rule_id == "r3_vendor_advisory"


def test_r2_two_sources_match_nonmatch_and_precedence() -> None:
    evidence = [_nvd_record(), _kev_record()]
    assert r2_two_sources(_cve(), evidence).status == "corroborated"
    assert r2_two_sources(_cve(), [_nvd_record()]) is None
    same_family = [
        _record(8, "osv", "advisory", {}),
        _record(9, "ghsa", "advisory", {}),
        _record(10, "epss", "score", {}),
    ]
    assert r2_two_sources(_cve(), same_family) is None
    assert r2_two_sources(_cve(), [*same_family, _kev_record()]) is not None
    community = _record(
        5,
        "community-posts",
        "community",
        _fixture("rule_evidence.json")["community_mention"],
    )
    assert evaluate_rules(_cve(), [*evidence, community]).rule_id == "r2_two_sources"


def test_r1_community_only_match_nonmatch_and_precedence() -> None:
    community = _record(
        5,
        "community-posts",
        "community",
        _fixture("rule_evidence.json")["community_mention"],
    )
    assert r1_community_only(_cve(), [community]).status == "unverified"
    assert r1_community_only(_cve(), [community, _nvd_record()]) is None
    assert evaluate_rules(_cve(), [community]).rule_id == "r1_community_only"


def test_rules_ignore_withdrawn_and_superseded_source_records() -> None:
    withdrawn = _record(6, "cisa_kev", "kev", _kev_record().payload, current=False)
    stale_vendor = _record(
        7,
        "vendor-feed",
        "vendor",
        _fixture("rule_evidence.json")["vendor_dispute"],
        current=False,
    )
    assert evaluate_rules(_cve(), [withdrawn, stale_vendor]) is None
