"""Public CVE feed, detail, and verification event endpoints."""

from __future__ import annotations

import base64
import binascii
import json
import re
from datetime import datetime
from decimal import Decimal
from typing import Annotated, Any, Literal

from fastapi import APIRouter, Depends, HTTPException, Query
from sqlalchemy import and_, exists, func, or_, select
from sqlalchemy.orm import Session

from app.api.rate_limit import enforce_rate_limit
from app.core.db import get_db
from app.models import Advisory, Cve, SourceHealth, SourceRecord, VerificationEvent
from app.schemas.cve import (
    AdvisorySummary,
    CveDetailResponse,
    CveFeedItem,
    CveListResponse,
    CveSourceItem,
    CveSourceList,
    CvssSummary,
    RuleSummary,
    SourceSummary,
    VerificationEventItem,
    VerificationEventList,
)
from app.verification.rules import is_active_evidence

Status = Literal["unverified", "corroborated", "vendor_confirmed", "patched", "disputed"]
Severity = Literal["critical", "high", "medium", "low"]
Sort = Literal["updated", "severity", "epss", "confidence"]
CVE_ID_PATTERN = re.compile(r"^CVE-[0-9]{4}-[0-9]{4,}$", re.IGNORECASE)

router = APIRouter(
    prefix="/cves",
    tags=["cves"],
    dependencies=[Depends(enforce_rate_limit)],
)
search_router = APIRouter(tags=["cves"], dependencies=[Depends(enforce_rate_limit)])

RULE_EXPLANATIONS = {
    "r5_disputed": "NVD or a vendor source marks this CVE disputed or rejected.",
    "r4_fixed_version": "An advisory or vendor source lists a fixed version.",
    "r3_vendor_advisory": "A vendor or security advisory source reports this CVE.",
    "r2_two_sources": "At least two independent non-community source families report this CVE.",
    "r1_community_only": (
        "Only community mentions are available; no authoritative record is present."
    ),
    "no_match": "No verification rule matched the current evidence; the CVE remains unverified.",
}


class _CursorData:
    def __init__(self, sort: str, key: str, cve_id: str) -> None:
        self.sort = sort
        self.key = key
        self.cve_id = cve_id


def _invalid_parameter(message: str = "Invalid parameter.") -> HTTPException:
    return HTTPException(
        status_code=400,
        detail={"error": {"code": "invalid_parameter", "message": message}},
    )


def _sort_expression(sort: Sort) -> Any:
    if sort == "severity":
        return func.coalesce(Cve.cvss_score, Decimal("-1"))
    if sort == "epss":
        return func.coalesce(Cve.epss_score, Decimal("-1"))
    if sort == "confidence":
        return Cve.confidence
    return Cve.updated_at


def _sort_value(cve: Cve, sort: Sort) -> str:
    if sort == "severity":
        return str(cve.cvss_score if cve.cvss_score is not None else Decimal("-1"))
    if sort == "epss":
        return str(cve.epss_score if cve.epss_score is not None else Decimal("-1"))
    if sort == "confidence":
        return str(cve.confidence)
    return cve.updated_at.isoformat()


def _encode_cursor(cve: Cve, sort: Sort) -> str:
    data = {"sort": sort, "key": _sort_value(cve, sort), "id": cve.id}
    encoded = base64.urlsafe_b64encode(json.dumps(data, separators=(",", ":")).encode("utf-8"))
    return encoded.decode("ascii").rstrip("=")


def _decode_cursor(value: str, requested_sort: Sort) -> _CursorData:
    try:
        padded = value + "=" * (-len(value) % 4)
        data = json.loads(base64.b64decode(padded, altchars=b"-_", validate=True))
        cursor = _CursorData(str(data["sort"]), str(data["key"]), str(data["id"]))
    except (binascii.Error, UnicodeDecodeError, json.JSONDecodeError, KeyError, TypeError) as exc:
        raise _invalid_parameter("Cursor is invalid.") from exc
    if cursor.sort != requested_sort or not CVE_ID_PATTERN.fullmatch(cursor.cve_id):
        raise _invalid_parameter("Cursor does not match the requested sort order.")
    return cursor


def _apply_cursor(statement: Any, cursor: _CursorData, sort: Sort) -> Any:
    expression = _sort_expression(sort)
    try:
        key: Any
        if sort == "updated":
            key = datetime.fromisoformat(cursor.key.replace("Z", "+00:00"))
            if key.tzinfo is None:
                raise ValueError("Cursor timestamp must include a UTC offset.")
        elif sort in {"severity", "epss"}:
            key = Decimal(cursor.key)
        else:
            key = int(cursor.key)
    except (ValueError, ArithmeticError) as exc:
        raise _invalid_parameter("Cursor value is invalid.") from exc

    if sort == "updated":
        return statement.where(
            or_(expression < key, and_(expression == key, Cve.id < cursor.cve_id))
        )
    return statement.where(or_(expression < key, and_(expression == key, Cve.id > cursor.cve_id)))


def _source_family_counts(db: Session, cve_ids: list[str]) -> dict[str, int]:
    """Return distinct active evidence families, including CVE alias matches."""

    families: dict[str, set[str]] = {cve_id: set() for cve_id in cve_ids}
    if not cve_ids:
        return {}
    records = db.scalars(
        select(SourceRecord).where(
            SourceRecord.cve_id.in_(cve_ids),
            SourceRecord.is_current,
            SourceRecord.withdrawn_at.is_(None),
            SourceRecord.family != "score",
        )
    ).all()
    for record in records:
        if is_active_evidence(record) and record.cve_id in families:
            families[record.cve_id].add(record.family)
    aliases = db.execute(
        select(Advisory.aliases, SourceRecord)
        .join(SourceRecord, SourceRecord.id == Advisory.source_record_id)
        .where(
            Advisory.aliases.overlap(cve_ids),
            Advisory.withdrawn_at.is_(None),
            SourceRecord.is_current.is_(True),
            SourceRecord.withdrawn_at.is_(None),
        )
    ).all()
    for cve_aliases, record in aliases:
        if not is_active_evidence(record):
            continue
        for cve_id in cve_ids:
            if cve_id in cve_aliases:
                families[cve_id].add(record.family)
    return {cve_id: len(value) for cve_id, value in families.items()}


def _feed_item(cve: Cve, source_family_count: int = 0) -> CveFeedItem:
    return CveFeedItem(
        id=cve.id,
        title=cve.title,
        summary=cve.description,
        details_source=None,
        status=cve.status,
        confidence=cve.confidence,
        cvss=CvssSummary(
            score=float(cve.cvss_score) if cve.cvss_score is not None else None,
            severity=cve.severity,
        ),
        epss=float(cve.epss_score) if cve.epss_score is not None else None,
        kev=cve.in_kev,
        source_count=cve.source_count,
        source_family_count=source_family_count,
        updated_at=cve.updated_at,
    )


def _advisory_details(
    db: Session, cve_ids: list[str]
) -> dict[str, tuple[str, str, str]]:
    """Select deterministic display text from current, eligible advisories."""
    if not cve_ids:
        return {}
    rows = db.execute(
        select(Advisory, SourceRecord, SourceHealth)
        .join(SourceRecord, SourceRecord.id == Advisory.source_record_id)
        .join(SourceHealth, SourceHealth.source == Advisory.source)
        .where(
            Advisory.cve_id.in_(cve_ids),
            Advisory.source == "ghsa",
            Advisory.withdrawn_at.is_(None),
            func.nullif(func.trim(Advisory.summary), "").is_not(None),
            SourceRecord.is_current.is_(True),
            SourceRecord.withdrawn_at.is_(None),
            SourceRecord.payload["type"].as_string() == "reviewed",
        )
        .order_by(
            Advisory.modified_at.desc().nullslast(),
            Advisory.published_at.desc().nullslast(),
            Advisory.id,
        )
    ).all()
    details: dict[str, tuple[str, str, str]] = {}
    for advisory, record, health in rows:
        if advisory.cve_id in details or not is_active_evidence(record):
            continue
        summary = advisory.summary.strip() if advisory.summary else ""
        if not summary:
            continue
        first_sentence = re.split(r"(?<=[.!?])\s+", summary, maxsplit=1)[0]
        title = first_sentence[:180].rstrip()
        details[advisory.cve_id] = (title, summary, health.display_name)
    return details


def _feed_item_with_advisory(
    cve: Cve,
    source_family_count: int,
    fallback: tuple[str, str, str] | None,
) -> CveFeedItem:
    """Fill missing NVD display text from the best eligible current advisory."""
    item = _feed_item(cve, source_family_count)
    if fallback is None:
        return item
    title, summary, source_name = fallback
    return item.model_copy(
        update={
            "title": item.title or title,
            "summary": item.summary or summary,
            "details_source": source_name if item.title is None or item.summary is None else None,
        }
    )


@router.get("", response_model=CveListResponse)
def list_cves(
    db: Annotated[Session, Depends(get_db)],
    q: Annotated[str | None, Query(max_length=200)] = None,
    statuses: Annotated[list[Status] | None, Query(alias="status")] = None,
    severity: Annotated[Severity | None, Query()] = None,
    kev: Annotated[bool | None, Query()] = None,
    min_epss: Annotated[float | None, Query(ge=0, le=1)] = None,
    include_pending: Annotated[bool, Query()] = False,
    product: Annotated[str | None, Query(max_length=200)] = None,
    vendor: Annotated[str | None, Query(max_length=200)] = None,
    updated_since: Annotated[datetime | None, Query()] = None,
    sort: Annotated[Sort, Query()] = "updated",
    limit: Annotated[int, Query(ge=1, le=100)] = 25,
    cursor: Annotated[str | None, Query(max_length=512)] = None,
) -> CveListResponse:
    """Return a filtered, cursor-paginated vulnerability feed."""

    statement = select(Cve)
    if not include_pending:
        has_reviewed_ghsa_summary = exists(
            select(1)
            .select_from(Advisory)
            .join(SourceRecord, SourceRecord.id == Advisory.source_record_id)
            .where(
                Advisory.cve_id == Cve.id,
                Advisory.source == "ghsa",
                Advisory.withdrawn_at.is_(None),
                func.nullif(func.trim(Advisory.summary), "").is_not(None),
                SourceRecord.is_current.is_(True),
                SourceRecord.withdrawn_at.is_(None),
                SourceRecord.payload["type"].as_string() == "reviewed",
            )
        )
        statement = statement.where(
            or_(Cve.title.is_not(None), Cve.description.is_not(None), has_reviewed_ghsa_summary)
        )
    if q:
        query = q.strip()
        if query:
            statement = statement.where(
                Cve.search_vector.op("@@")(func.websearch_to_tsquery("english", query))
            )
    if statuses:
        statement = statement.where(Cve.status.in_(statuses))
    if severity is not None:
        statement = statement.where(Cve.severity == severity)
    if kev is not None:
        statement = statement.where(Cve.in_kev.is_(kev))
    if min_epss is not None:
        statement = statement.where(Cve.epss_score >= Decimal(str(min_epss)))
    if product:
        statement = statement.where(
            or_(
                Cve.affected.contains([{"product": product}]),
                Cve.affected.contains([{"package": product}]),
            )
        )
    if vendor:
        statement = statement.where(Cve.affected.contains([{"vendor": vendor}]))
    if updated_since is not None:
        if updated_since.tzinfo is None or updated_since.utcoffset() is None:
            raise _invalid_parameter("updated_since must include a UTC offset.")
        statement = statement.where(Cve.updated_at >= updated_since)

    if cursor:
        statement = _apply_cursor(statement, _decode_cursor(cursor, sort), sort)

    expression = _sort_expression(sort)
    if sort == "updated":
        statement = statement.order_by(Cve.updated_at.desc(), Cve.id.desc())
    else:
        statement = statement.order_by(expression.desc(), Cve.id.asc())
    rows = db.execute(statement.limit(limit + 1)).scalars().all()
    has_more = len(rows) > limit
    items = rows[:limit]
    next_cursor = _encode_cursor(items[-1], sort) if has_more and items else None
    family_counts = _source_family_counts(db, [item.id for item in items])
    advisory_details = _advisory_details(db, [item.id for item in items])
    return CveListResponse(
        items=[
            _feed_item_with_advisory(
                item, family_counts.get(item.id, 0), advisory_details.get(item.id)
            )
            for item in items
        ],
        next_cursor=next_cursor,
    )


@router.get("/{cve_id}/events", response_model=VerificationEventList)
def list_cve_events(
    cve_id: str,
    db: Annotated[Session, Depends(get_db)],
) -> VerificationEventList:
    """Return the newest-first verification history for a CVE."""

    normalized_id = cve_id.upper()
    if not CVE_ID_PATTERN.fullmatch(normalized_id):
        raise _invalid_parameter("CVE ID is invalid.")
    if db.get(Cve, normalized_id) is None:
        raise HTTPException(
            status_code=404,
            detail={"error": {"code": "not_found", "message": "No CVE with that ID."}},
        )
    events = (
        db.execute(
            select(VerificationEvent)
            .where(VerificationEvent.cve_id == normalized_id)
            .order_by(VerificationEvent.created_at.desc(), VerificationEvent.id.desc())
        )
        .scalars()
        .all()
    )
    items = [
        VerificationEventItem(
            old_status=event.old_status,
            new_status=event.new_status,
            rule_id=event.rule_id,
            rule_version=event.rule_version,
            evidence=[
                f"source_record:{record['source_record_id']}"
                for record in event.evidence
                if isinstance(record, dict) and "source_record_id" in record
            ],
            confidence=event.confidence,
            reason=event.reason,
            created_at=event.created_at,
        )
        for event in events
    ]
    return VerificationEventList(items=items)


@search_router.get("/search", response_model=CveListResponse)
def search_cves(
    db: Annotated[Session, Depends(get_db)],
    q: Annotated[str, Query(min_length=1, max_length=200)],
) -> CveListResponse:
    """Search CVE IDs, titles, descriptions, products, and vendors."""

    return list_cves(db=db, q=q)


def _source_link(record: SourceRecord) -> str | None:
    payload: Any = record.payload
    cve_data = payload.get("cve") if isinstance(payload, dict) else None
    references = cve_data.get("references") if isinstance(cve_data, dict) else None
    if not isinstance(references, list):
        return None
    for reference in references:
        if isinstance(reference, dict) and isinstance(reference.get("url"), str):
            url = reference.get("url")
            if isinstance(url, str):
                return url
    return None


@router.get("/{cve_id}", response_model=CveDetailResponse)
def get_cve(
    cve_id: str,
    db: Annotated[Session, Depends(get_db)],
) -> CveDetailResponse:
    """Return CVE summary, source attribution, rule, and references."""

    normalized_id = cve_id.upper()
    if not CVE_ID_PATTERN.fullmatch(normalized_id):
        raise _invalid_parameter("CVE ID is invalid.")
    cve = db.get(Cve, normalized_id)
    if cve is None:
        raise HTTPException(
            status_code=404,
            detail={"error": {"code": "not_found", "message": "No CVE with that ID."}},
        )

    source_rows = db.execute(
        select(SourceRecord, SourceHealth)
        .join(SourceHealth, SourceHealth.source == SourceRecord.source)
        .where(
            or_(
                SourceRecord.cve_id == cve.id,
                SourceRecord.id.in_(
                    select(Advisory.source_record_id).where(
                        Advisory.aliases.contains([cve.id])
                    )
                ),
            ),
            SourceRecord.is_current.is_(True),
            SourceRecord.withdrawn_at.is_(None),
        )
        .order_by(SourceHealth.display_name.asc())
    ).all()
    sources = [
        SourceSummary(
            name=health.display_name,
            source_record_id=record.id,
            family=record.family,
            fetched_at=record.fetched_at,
            link=_source_link(record),
            attribution=health.attribution_text,
        )
        for record, health in source_rows
    ]
    advisory_rows = db.execute(
        select(Advisory, SourceHealth)
        .join(SourceHealth, SourceHealth.source == Advisory.source)
        .join(SourceRecord, SourceRecord.id == Advisory.source_record_id)
        .where(
            Advisory.aliases.contains([cve.id]),
            Advisory.withdrawn_at.is_(None),
            SourceRecord.is_current.is_(True),
            SourceRecord.withdrawn_at.is_(None),
        )
        .order_by(Advisory.source.asc(), Advisory.external_id.asc())
    ).all()
    advisories = [
        AdvisorySummary(
            source=health.display_name,
            family=health.family,
            external_id=advisory.external_id,
            aliases=advisory.aliases,
            summary=advisory.summary,
            url=advisory.url,
            affected=advisory.affected,
            fixed_versions=advisory.fixed_versions,
            published_at=advisory.published_at,
            modified_at=advisory.modified_at,
            attribution=health.attribution_text,
            licence=health.licence,
        )
        for advisory, health in advisory_rows
    ]
    latest_event = db.execute(
        select(VerificationEvent)
        .where(VerificationEvent.cve_id == cve.id)
        .order_by(VerificationEvent.created_at.desc(), VerificationEvent.id.desc())
        .limit(1)
    ).scalar_one_or_none()
    rule = None
    if latest_event is not None:
        rule = RuleSummary(
            rule_id=latest_event.rule_id,
            explanation=RULE_EXPLANATIONS.get(
                latest_event.rule_id,
                "The status was set by the recorded deterministic verification rule.",
            ),
        )

    return CveDetailResponse(
        **_feed_item_with_advisory(
            cve,
            _source_family_counts(db, [cve.id]).get(cve.id, 0),
            _advisory_details(db, [cve.id]).get(cve.id),
        ).model_dump(),
        affected=cve.affected,
        fixed_versions=cve.fixed_versions,
        advisories=advisories,
        sources=sources,
        rule=rule,
        links=cve.reference_links,
    )


@router.get("/{cve_id}/sources", response_model=CveSourceList)
def list_cve_sources(
    cve_id: str,
    db: Annotated[Session, Depends(get_db)],
    raw: Annotated[bool, Query()] = False,
) -> CveSourceList:
    """List current attributed source records; include payloads only when requested."""

    normalized_id = cve_id.upper()
    if not CVE_ID_PATTERN.fullmatch(normalized_id):
        raise _invalid_parameter("CVE ID is invalid.")
    if db.get(Cve, normalized_id) is None:
        raise HTTPException(
            status_code=404,
            detail={"error": {"code": "not_found", "message": "No CVE with that ID."}},
        )
    source_rows = db.execute(
        select(SourceRecord, SourceHealth)
        .join(SourceHealth, SourceHealth.source == SourceRecord.source)
        .where(
            or_(
                SourceRecord.cve_id == normalized_id,
                SourceRecord.id.in_(
                    select(Advisory.source_record_id).where(
                        Advisory.aliases.contains([normalized_id])
                    )
                ),
            ),
            SourceRecord.is_current.is_(True),
            SourceRecord.withdrawn_at.is_(None),
        )
        .order_by(SourceHealth.display_name.asc())
    ).all()
    return CveSourceList(
        items=[
            CveSourceItem(
                name=health.display_name,
                source_record_id=record.id,
                family=record.family,
                fetched_at=record.fetched_at,
                link=_source_link(record),
                attribution=health.attribution_text,
                raw=record.payload if raw else None,
            )
            for record, health in source_rows
        ]
    )
