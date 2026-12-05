"""Deterministic CVE status rules in documented precedence order."""

from __future__ import annotations

from collections.abc import Callable, Sequence
from dataclasses import dataclass
from typing import Any, Literal

from app.models import Advisory, Cve, SourceRecord

Status = Literal["unverified", "corroborated", "vendor_confirmed", "patched", "disputed"]


@dataclass(frozen=True)
class RuleMatch:
    """Result of the first matching verification rule."""

    rule_id: str
    status: Status
    evidence: list[SourceRecord]
    explanation: str


VerificationRule = Callable[[Cve, Sequence[SourceRecord]], RuleMatch | None]


DISTRO_TRACKER_PREFIXES = (
    "DEBIAN-CVE-",
    "UBUNTU-CVE-",
    "USN-",
    "DSA-",
    "RHSA-",
    "RLSA-",
    "RHBA-",
    "RHEA-",
    "SUSE-",
    "ALAS-",
    "ALPINE-",
    "GLSA-",
    "FEDORA-",
    "FREEBSD-SA-",
)


def _osv_has_affected_range(payload: dict[str, Any]) -> bool:
    """Return whether raw OSV affected data contains an actual non-empty range."""

    affected = payload.get("affected")
    if not isinstance(affected, list):
        return False
    for item in affected:
        if not isinstance(item, dict):
            continue
        ranges = item.get("ranges")
        if not isinstance(ranges, list):
            continue
        for version_range in ranges:
            if not isinstance(version_range, dict):
                continue
            events = version_range.get("events")
            if isinstance(events, list) and any(isinstance(event, dict) for event in events):
                return True
    return False


def _osv_explicitly_not_affected(value: Any) -> bool:
    """Reject tracker entries whose raw status explicitly says unaffected."""

    if isinstance(value, dict):
        status = value.get("status")
        if isinstance(status, str) and status.strip().casefold().replace("-", "_") in {
            "not_affected",
            "unaffected",
        }:
            return True
        return any(_osv_explicitly_not_affected(item) for item in value.values())
    if isinstance(value, list):
        return any(_osv_explicitly_not_affected(item) for item in value)
    return False


def is_active_evidence(record: SourceRecord) -> bool:
    """Apply source-specific eligibility consistently to all verification inputs."""

    if not record.is_current or record.withdrawn_at is not None or record.family == "score":
        return False
    if record.source == "ghsa":
        return str(record.payload.get("type", "")).casefold() == "reviewed"
    if record.source == "osv" and record.external_id.upper().startswith(
        DISTRO_TRACKER_PREFIXES
    ):
        return not _osv_explicitly_not_affected(record.payload) and _osv_has_affected_range(
            record.payload
        )
    return True


def _active(records: Sequence[SourceRecord]) -> list[SourceRecord]:
    return [record for record in records if is_active_evidence(record)]


def _active_advisory_records(
    records: Sequence[SourceRecord], advisories: Sequence[Advisory]
) -> list[tuple[Advisory, SourceRecord]]:
    active_records = {record.id: record for record in _active(records)}
    return [
        (advisory, active_records[advisory.source_record_id])
        for advisory in advisories
        if advisory.withdrawn_at is None and advisory.source_record_id in active_records
    ]


def _matches_vendor_dispute(payload: dict[str, Any]) -> bool:
    if payload.get("disputed") is True:
        return True
    return str(payload.get("status", "")).casefold() in {"disputed", "rejected"}


def _has_fixed_version(payload: dict[str, Any]) -> bool:
    for key in ("fixed_versions", "fixedVersions"):
        versions = payload.get(key)
        if not isinstance(versions, list):
            continue
        for item in versions:
            if isinstance(item, str) and item.strip():
                return True
            if not isinstance(item, dict):
                continue
            for version_key in ("version", "fixed_version", "fixedVersion"):
                version = item.get(version_key)
                if isinstance(version, str) and version.strip():
                    return True
    return False


def r5_disputed(cve: Cve, records: Sequence[SourceRecord]) -> RuleMatch | None:
    """Win for NVD rejection/dispute or a vendor dispute."""

    current = _active(records)
    nvd_status = (cve.nvd_vuln_status or "").casefold()
    nvd_records = [record for record in current if record.family == "cve-record"]
    nvd_disputed = nvd_status in {"rejected", "disputed"} and bool(nvd_records)
    vendor_records = [
        record
        for record in current
        if record.family == "vendor" and _matches_vendor_dispute(record.payload)
    ]
    evidence = [*nvd_records, *vendor_records] if nvd_disputed else vendor_records
    if not evidence:
        return None
    return RuleMatch(
        "r5_disputed",
        "disputed",
        evidence,
        "NVD or a vendor source marks this CVE disputed or rejected.",
    )


def r4_fixed_version(
    cve: Cve,
    records: Sequence[SourceRecord],
    advisories: Sequence[Advisory] = (),
) -> RuleMatch | None:
    """Mark a CVE patched when an advisory or vendor record gives a fix."""

    del cve
    evidence = [
        record
        for record in _active(records)
        if record.family == "vendor" and _has_fixed_version(record.payload)
    ]
    for advisory, source_record in _active_advisory_records(records, advisories):
        if any(
            isinstance(item, dict)
            and isinstance(item.get("version"), str)
            and item["version"].strip()
            for item in advisory.fixed_versions
        ):
            evidence.append(source_record)
    if not evidence:
        return None
    return RuleMatch(
        "r4_fixed_version",
        "patched",
        evidence,
        "An advisory or vendor source lists a fixed version.",
    )


def r3_vendor_advisory(
    cve: Cve,
    records: Sequence[SourceRecord],
    advisories: Sequence[Advisory] = (),
) -> RuleMatch | None:
    """Confirm a CVE when a vendor or advisory record exists."""

    del cve
    evidence = [record for record in _active(records) if record.family == "vendor"]
    evidence.extend(record for _, record in _active_advisory_records(records, advisories))
    evidence = list({record.id: record for record in evidence}.values())
    if not evidence:
        return None
    return RuleMatch(
        "r3_vendor_advisory",
        "vendor_confirmed",
        evidence,
        "A vendor or security advisory source reports this CVE.",
    )


def r2_two_sources(cve: Cve, records: Sequence[SourceRecord]) -> RuleMatch | None:
    """Corroborate a CVE when at least two non-community families report it."""

    del cve
    evidence = [
        record for record in _active(records) if record.family not in {"community", "score"}
    ]
    families = {record.family for record in evidence}
    if len(families) < 2:
        return None
    return RuleMatch(
        "r2_two_sources",
        "corroborated",
        evidence,
        "At least two independent non-community source families report this CVE.",
    )


def r1_community_only(cve: Cve, records: Sequence[SourceRecord]) -> RuleMatch | None:
    """Keep community-only reports unverified."""

    del cve
    evidence = [record for record in _active(records) if record.family == "community"]
    if not evidence or any(record.family != "community" for record in _active(records)):
        return None
    return RuleMatch(
        "r1_community_only",
        "unverified",
        evidence,
        "Only community mentions are available; no authoritative record is present.",
    )


RULES: tuple[VerificationRule, ...] = (
    r5_disputed,
    r4_fixed_version,
    r3_vendor_advisory,
    r2_two_sources,
    r1_community_only,
)


def evaluate_rules(
    cve: Cve,
    records: Sequence[SourceRecord],
    advisories: Sequence[Advisory] = (),
) -> RuleMatch | None:
    """Return the first match in the documented rule order."""

    for rule in RULES:
        if rule is r3_vendor_advisory or rule is r4_fixed_version:
            result = rule(cve, records, advisories)
        else:
            result = rule(cve, records)
        if result is not None:
            return result
    return None
