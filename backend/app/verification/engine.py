"""Evaluate rules and append status-change audit events."""

from collections.abc import Sequence
from dataclasses import dataclass
from datetime import UTC, datetime

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.models import Cve, SourceRecord, VerificationEvent
from app.verification.rules import RuleMatch, evaluate_rules
from app.verification.scoring import calculate_confidence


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


def verify_cve(
    session: Session,
    cve_id: str,
    *,
    now: datetime | None = None,
) -> VerificationResult:
    """Apply the first matching rule and append an event on first evaluation or status change."""

    cve = session.get(Cve, cve_id.upper())
    if cve is None:
        raise LookupError(f"No CVE with ID {cve_id.upper()}.")

    records = (
        session.execute(
            select(SourceRecord).where(
                SourceRecord.cve_id == cve.id,
                SourceRecord.is_current.is_(True),
                SourceRecord.withdrawn_at.is_(None),
            )
        )
        .scalars()
        .all()
    )
    match: RuleMatch | None = evaluate_rules(cve, records)
    confidence = calculate_confidence(cve, records, now=now)
    cve.source_count = len({record.source for record in records})
    prior_status = cve.status
    next_status = match.status if match is not None else prior_status
    status_changed = next_status != prior_status
    prior_event = session.execute(
        select(VerificationEvent.id).where(VerificationEvent.cve_id == cve.id).limit(1)
    ).scalar_one_or_none()
    first_evaluation = prior_event is None
    event_written = False

    cve.confidence = confidence
    if status_changed:
        cve.status = next_status
        cve.status_changed_at = now or datetime.now(UTC)

    if status_changed or first_evaluation:
        event_evidence = match.evidence if match is not None else records
        event = VerificationEvent(
            cve_id=cve.id,
            old_status=None if first_evaluation else prior_status,
            new_status=next_status,
            rule_id=match.rule_id if match is not None else "no_match",
            rule_version="1",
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
        rule_id=(match.rule_id if match is not None else "no_match")
        if first_evaluation
        else (match.rule_id if match is not None else None),
        status_changed=status_changed,
        event_written=event_written,
    )
