"""Bounded re-evaluation of every CVE with the current verification engine."""

from __future__ import annotations

import argparse

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.core.db import SessionLocal
from app.ingestion.ghsa import GhsaIngester
from app.models import Advisory, Cve, SourceRecord
from app.verification.engine import verify_cve

BATCH_SIZE = 500


def reverify_all(batch_size: int = BATCH_SIZE) -> dict[str, int]:
    """Re-evaluate every CVE in bounded batches and return change counts."""

    if batch_size < 1:
        raise ValueError("batch_size must be positive")
    total = changed = events = 0
    last_id: str | None = None
    repaired = 0
    with SessionLocal() as session:
        repaired = reprocess_ghsa_advisories(session)
        session.commit()
    while True:
        with SessionLocal() as session:
            statement = select(Cve.id).order_by(Cve.id).limit(batch_size)
            if last_id is not None:
                statement = statement.where(Cve.id > last_id)
            ids = session.execute(statement).scalars().all()
            if not ids:
                session.commit()
                break
            for cve_id in ids:
                result = verify_cve(session, cve_id, reason="rule_change")
                total += 1
                changed += int(result.status_changed)
                events += int(result.event_written)
                last_id = cve_id
            session.commit()
    return {
        "evaluated": total,
        "changed": changed,
        "events": events,
        "advisories_reprocessed": repaired,
    }


def reprocess_ghsa_advisories(session: Session) -> int:
    """Repair normalized advisory fields from retained GHSA raw payloads."""

    ingester = GhsaIngester(session)
    records = session.execute(
        select(SourceRecord).where(SourceRecord.source == "ghsa", SourceRecord.is_current.is_(True))
    ).scalars().all()
    repaired = 0
    for record in records:
        normalized = ingester._normalize(record.payload)
        if normalized is None:
            continue
        advisory = session.execute(
            select(Advisory).where(
                Advisory.source == "ghsa", Advisory.external_id == record.external_id
            )
        ).scalar_one_or_none()
        if advisory is None:
            continue
        advisory.fixed_versions = normalized["fixed_versions"]
        advisory.affected = normalized["affected"]
        advisory.aliases = normalized["aliases"]
        repaired += 1
    ingester.close()
    return repaired


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--batch-size", type=int, default=BATCH_SIZE)
    args = parser.parse_args()
    print(reverify_all(args.batch_size))
