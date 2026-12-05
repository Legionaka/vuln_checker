"""Evaluate rules and append status-change audit events."""

import json
from collections.abc import Sequence
from dataclasses import dataclass
from datetime import UTC, datetime
from typing import Any, Literal

from sqlalchemy import or_, select
from sqlalchemy.orm import Session

from app.models import Advisory, Cve, SourceRecord, VerificationEvent
from app.verification.rules import RuleMatch, evaluate_rules, is_active_evidence
from app.verification.scoring import calculate_confidence

VerificationReason = Literal[
    "initial",
    "evidence_added",
    "evidence_changed",
    "evidence_withdrawn",
    "dispute_withdrawn",
    "rule_change",
]


@dataclass(frozen=True)
class VerificationResult:
    """Outcome of evaluating one CVE."""

    cve_id: str
    old_status: str
    new_status: str
    confidence: int
    rule_id: str | None
    status_changed: bool
    event_written: bool


def _event_evidence(records: Sequence[SourceRecord]) -> list[dict[str, str | int]]:
    return [
        {
            "source_record_id": record.id,
            "source": record.source,
            "family": record.family,
            "content_hash": record.content_hash.strip(),
        }
        for record in sorted(records, key=lambda item: item.id or 0)
    ]


def _deduplicate_json(values: Sequence[dict[str, Any]]) -> list[dict[str, Any]]:
    unique: dict[str, dict[str, Any]] = {}
    for value in values:
        unique[json.dumps(value, sort_keys=True, separators=(",", ":"))] = value
    return list(unique.values())


def _merge_advisory_details(cve: Cve, advisories: Sequence[Advisory]) -> None:
    """Replace prior advisory-derived details and preserve non-advisory values."""

    advisory_sources = {"osv", "ghsa"}
    affected = [item for item in cve.affected if item.get("source") not in advisory_sources]
    fixed_versions = [
        item for item in cve.fixed_versions if item.get("source") not in advisory_sources
    ]
    for advisory in advisories:
        for item in advisory.affected:
            affected.append({**item, "source": advisory.source})
        for item in advisory.fixed_versions:
            fixed_versions.append({**item, "source": advisory.source})
    cve.affected = _deduplicate_json(affected)
    cve.fixed_versions = _deduplicate_json(fixed_versions)


def _infer_reason(
    previous_event: VerificationEvent | None,
    records: Sequence[SourceRecord],
) -> VerificationReason:
    """Classify the evidence change from retained record history."""

    if previous_event is None:
        return "initial"
    previous_ids = {
        item.get("source_record_id")
        for item in previous_event.evidence
        if isinstance(item.get("source_record_id"), int)
    }
    previous_records = [record for record in records if record.id in previous_ids]
    if not previous_records:
        return (
            "evidence_added"
            if any(record.is_current and record.withdrawn_at is None for record in records)
            else "evidence_changed"
        )
    previous_identities = {(record.source, record.external_id) for record in previous_records}
    withdrawn = [
        record
        for record in records
        if record.withdrawn_at is not None
        and (record.source, record.external_id) in previous_identities
    ]
    if withdrawn:
        if previous_event.new_status == "disputed" and previous_event.rule_id == "r5_disputed":
            return "dispute_withdrawn"
        return "evidence_withdrawn"

    current_by_identity = {
        (record.source, record.external_id): record for record in records if record.is_current
    }

    def has_new_version(previous: SourceRecord) -> bool:
        current = current_by_identity.get((previous.source, previous.external_id))
        return not previous.is_current and current is not None and current.id != previous.id

    changed = any(has_new_version(previous) for previous in previous_records)
    if changed:
        return "evidence_changed"
    if any(record.is_current and record.id not in previous_ids for record in records):
        return "evidence_added"
    return "evidence_changed"


def verify_cve(
    session: Session,
    cve_id: str,
    *,
    now: datetime | None = None,
    reason: VerificationReason | None = None,
) -> VerificationResult:
    """Apply the first matching rule and append an event on first evaluation or status change."""

    cve = session.get(Cve, cve_id.upper())
    if cve is None:
        raise LookupError(f"No CVE with ID {cve_id.upper()}.")

    records = (
        session.execute(
            select(SourceRecord).where(
                or_(
                    SourceRecord.cve_id == cve.id,
                    SourceRecord.id.in_(
                        select(Advisory.source_record_id).where(
                            Advisory.aliases.contains([cve.id])
                        )
                    ),
                )
            )
        )
        .scalars()
        .all()
    )
    advisories = (
        session.execute(
            select(Advisory)
            .join(SourceRecord, Advisory.source_record_id == SourceRecord.id)
            .where(
                Advisory.aliases.contains([cve.id]),
                Advisory.withdrawn_at.is_(None),
                SourceRecord.is_current.is_(True),
                SourceRecord.withdrawn_at.is_(None),
            )
        )
        .scalars()
        .all()
    )
    eligible_record_ids = {record.id for record in records if is_active_evidence(record)}
    advisories = [
        advisory for advisory in advisories if advisory.source_record_id in eligible_record_ids
    ]
    match: RuleMatch | None = evaluate_rules(cve, records, advisories)
    confidence = calculate_confidence(cve, records, now=now)
    cve.source_count = len(
        {
            record.source
            for record in records
            if is_active_evidence(record)
        }
    )
    _merge_advisory_details(cve, advisories)
    prior_status = cve.status
    next_status = match.status if match is not None else "unverified"
    status_changed = next_status != prior_status
    prior_event = session.execute(
        select(VerificationEvent)
        .where(VerificationEvent.cve_id == cve.id)
        .order_by(VerificationEvent.created_at.desc(), VerificationEvent.id.desc())
        .limit(1)
    ).scalar_one_or_none()
    first_evaluation = prior_event is None
    event_written = False

    cve.confidence = confidence
    if status_changed:
        cve.status = next_status
        cve.status_changed_at = now or datetime.now(UTC)

    if status_changed or first_evaluation:
        event_evidence = (
            match.evidence
            if match is not None
            else [
                record
                for record in records
                if is_active_evidence(record)
            ]
        )
        event = VerificationEvent(
            cve_id=cve.id,
            old_status=None if first_evaluation else prior_status,
            new_status=next_status,
            rule_id=match.rule_id if match is not None else "no_match",
            rule_version="1",
            reason=reason or _infer_reason(prior_event, records),
            evidence=_event_evidence(event_evidence),
            confidence=confidence,
            created_at=now or datetime.now(UTC),
        )
        session.add(event)
        event_written = True

    session.flush()
    return VerificationResult(
        cve_id=cve.id,
        old_status=prior_status,
        new_status=next_status,
        confidence=confidence,
        rule_id=match.rule_id if match is not None else "no_match",
        status_changed=status_changed,
        event_written=event_written,
    )
