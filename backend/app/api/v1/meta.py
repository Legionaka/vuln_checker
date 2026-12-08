"""Public source, rule and status-change metadata endpoints."""

import base64
import json
from datetime import UTC, datetime
from typing import Annotated

from fastapi import APIRouter, Depends, Query
from sqlalchemy import Date, cast, func, literal_column, or_, select
from sqlalchemy.orm import Session

from app.core.config import Settings, get_settings
from app.core.db import get_db
from app.models import SourceHealth, VerificationEvent

router = APIRouter(tags=["metadata"])

RULES = (
    (
        "r5_disputed",
        "Disputed / Rejected",
        "NVD or a vendor source marks the CVE disputed or rejected.",
    ),
    ("r4_fixed_version", "Patched", "An advisory or vendor source lists a fixed version."),
    (
        "r3_vendor_advisory",
        "Vendor-confirmed",
        "A vendor or security advisory source reports this CVE.",
    ),
    (
        "r2_two_sources",
        "Corroborated",
        "At least two independent non-community source families report this CVE.",
    ),
    (
        "r1_community_only",
        "Unverified",
        "Only community mentions are available; no authoritative record is present.",
    ),
)


@router.get("/meta/sources")
def list_sources(
    session: Annotated[Session, Depends(get_db)],
) -> dict[str, list[dict[str, object]]]:
    """List source health and terms; never check source state as a side effect."""

    rows = session.scalars(select(SourceHealth).order_by(SourceHealth.source)).all()
    now = datetime.now(UTC)
    return {
        "items": [
            {
                "source": row.source,
                "name": row.display_name,
                "family": row.family,
                "state": row.state,
                "state_label": "Not checked yet" if row.last_attempt_at is None else row.state,
                "last_attempt_at": row.last_attempt_at,
                "last_success_at": row.last_success_at,
                "last_failure_at": row.last_failure_at,
                "last_failure_reason": row.last_failure_reason,
                "data_published_at": row.source_last_updated_at,
                "poll_interval_seconds": row.poll_interval_seconds,
                "attribution": row.attribution_text,
                "licence": row.licence,
                "last_error": row.last_error,
                "age_seconds": (
                    max(0, int((now - row.last_success_at).total_seconds()))
                    if row.last_success_at is not None
                    else None
                ),
            }
            for row in rows
        ]
    }


@router.get("/meta/rules")
def list_rules(settings: Annotated[Settings, Depends(get_settings)]) -> dict[str, object]:
    """Return ordered deterministic rules and current confidence weights."""

    return {
        "items": [
            {"order": order, "rule_id": rule_id, "status": status, "explanation": explanation}
            for order, (rule_id, status, explanation) in enumerate(RULES, start=1)
        ],
        "no_match": {
            "rule_id": "no_match",
            "status": "unverified",
            "explanation": "Reported by one source so far.",
        },
        "confidence_weights": {
            "source_authority": settings.confidence_weight_source_authority,
            "corroboration": settings.confidence_weight_corroboration,
            "kev": settings.confidence_weight_kev,
            "epss": settings.confidence_weight_epss,
            "freshness": settings.confidence_weight_freshness,
        },
    }


@router.get("/changelog")
def get_changelog(
    session: Annotated[Session, Depends(get_db)],
    limit: int = Query(default=50, ge=1, le=100),
    cursor: str | None = Query(default=None, max_length=256),
) -> dict[str, object]:
    """Return newest status changes, with a descending ID cursor."""

    statement = select(VerificationEvent).where(
        or_(VerificationEvent.reason.is_(None), VerificationEvent.reason != "rule_change")
    )
    if cursor:
        try:
            decoded = json.loads(base64.urlsafe_b64decode(cursor + "=" * (-len(cursor) % 4)))
            cursor_time = datetime.fromisoformat(decoded["created_at"])
            cursor_id = int(decoded["id"])
            if cursor_time.tzinfo is None or cursor_id < 1:
                raise ValueError
        except (ValueError, TypeError, KeyError, json.JSONDecodeError) as exc:
            from fastapi import HTTPException

            raise HTTPException(status_code=400, detail="Invalid changelog cursor.") from exc
        statement = statement.where(
            (VerificationEvent.created_at < cursor_time)
            | (
                (VerificationEvent.created_at == cursor_time)
                & (VerificationEvent.id < cursor_id)
            )
        )
    statement = statement.order_by(VerificationEvent.created_at.desc(), VerificationEvent.id.desc())
    rows = list(session.scalars(statement.limit(limit + 1)))
    has_more = len(rows) > limit
    rows = rows[:limit]
    next_cursor = None
    if has_more and rows:
        last = rows[-1]
        raw_cursor = json.dumps(
            {"created_at": last.created_at.isoformat(), "id": last.id},
            separators=(",", ":"),
        ).encode()
        next_cursor = base64.urlsafe_b64encode(raw_cursor).decode().rstrip("=")
    return {
        "items": [
            {
                "id": event.id,
                "cve_id": event.cve_id,
                "old_status": event.old_status,
                "new_status": event.new_status,
                "rule_id": event.rule_id,
                "rule_version": event.rule_version,
                "reason": event.reason,
                "evidence": event.evidence,
                "confidence": event.confidence,
                "created_at": event.created_at,
            }
            for event in rows
        ],
        "next_cursor": next_cursor,
    }


@router.get("/changelog/rule-re-evaluations")
def get_rule_re_evaluations(
    session: Annotated[Session, Depends(get_db)],
    limit: int = Query(default=100, ge=1, le=500),
) -> dict[str, object]:
    """Return complete daily groups for bulk rule-set re-evaluations."""

    utc_day = cast(func.timezone(literal_column("'UTC'"), VerificationEvent.created_at), Date)
    rows = session.execute(
        select(
            VerificationEvent.rule_version,
            utc_day.label("day"),
            func.count(VerificationEvent.id).label("event_count"),
            func.max(VerificationEvent.created_at).label("created_at"),
            func.max(VerificationEvent.id).label("id"),
            func.array_agg(func.distinct(VerificationEvent.rule_id)).label("rule_ids"),
        )
        .where(VerificationEvent.reason == "rule_change")
        .group_by(
            VerificationEvent.rule_version,
            utc_day,
        )
        .order_by(
            func.max(VerificationEvent.created_at).desc(),
            func.max(VerificationEvent.id).desc(),
        )
        .limit(limit)
    ).all()
    return {
        "items": [
            {
                "kind": "rule_re_evaluation",
                "id": row.id,
                "rule_version": row.rule_version,
                "day": row.day.isoformat(),
                "count": row.event_count,
                "created_at": row.created_at,
                "rule_ids": sorted(row.rule_ids),
            }
            for row in rows
        ],
        "next_cursor": None,
    }
