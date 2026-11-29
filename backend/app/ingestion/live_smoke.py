"""Manual live smoke run for the Stage 1 KEV and NVD sources."""

from __future__ import annotations

import json
import sys
from dataclasses import asdict
from datetime import UTC, datetime, timedelta
from typing import Any

from sqlalchemy import select

from app.core.db import SessionLocal
from app.ingestion.kev import SOURCE as KEV_SOURCE
from app.ingestion.kev import KevIngester
from app.ingestion.nvd import SOURCE as NVD_SOURCE
from app.ingestion.nvd import NvdIngester
from app.models import SourceHealth


def _run_kev() -> dict[str, Any]:
    with SessionLocal() as session:
        ingester = KevIngester(session)
        error = None
        try:
            ingester.run()
        except Exception as exc:  # A source failure must not prevent the other smoke run.
            error = type(exc).__name__
        return {"source": KEV_SOURCE, **asdict(ingester.stats), "error": error}


def _run_nvd() -> dict[str, Any]:
    since = datetime.now(UTC) - timedelta(hours=24)
    with SessionLocal() as session:
        ingester = NvdIngester(session, modified_since=since)
        error = None
        try:
            ingester.run()
        except Exception as exc:  # Keep errors sanitized; never print request URLs or headers.
            error = type(exc).__name__
        return {
            "source": NVD_SOURCE,
            "modified_since": since.isoformat(),
            **asdict(ingester.stats),
            "error": error,
        }


def _source_health_rows() -> list[dict[str, Any]]:
    with SessionLocal() as session:
        rows = session.execute(
            select(SourceHealth).where(SourceHealth.source.in_([KEV_SOURCE, NVD_SOURCE]))
        ).scalars()
        return [
            {
                "source": row.source,
                "family": row.family,
                "state": row.state,
                "state_label": (
                    "Not checked yet" if row.last_attempt_at is None else row.state.capitalize()
                ),
                "poll_interval_seconds": row.poll_interval_seconds,
                "last_attempt_at": row.last_attempt_at.isoformat() if row.last_attempt_at else None,
                "last_checked_at": row.last_success_at.isoformat() if row.last_success_at else None,
                "data_published_at": (
                    row.source_last_updated_at.isoformat()
                    if row.source_last_updated_at
                    else None
                ),
                "last_http_status": row.last_http_status,
                "consecutive_failures": row.consecutive_failures,
                "last_error": row.last_error,
            }
            for row in rows
        ]


def main() -> int:
    """Run both real endpoints and print counts plus resulting source health."""

    results = [_run_kev(), _run_nvd()]
    print(json.dumps({"runs": results, "source_health": _source_health_rows()}, indent=2))
    return int(any(result["error"] is not None for result in results))


if __name__ == "__main__":
    sys.exit(main())
