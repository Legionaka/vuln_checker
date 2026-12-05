"""Run a bounded, accounted NVD lookup for each KEV CVE still lacking NVD data."""

from __future__ import annotations

import sys
import time
from datetime import UTC, datetime, timedelta

from sqlalchemy import select

from app.core.db import SessionLocal
from app.models import Cve, EnrichmentAttempt, SourceRecord
from app.tasks.enrichment_queue import EnqueueResult, enqueue_nvd_cve_enrichment

MAX_ENRICH_ATTEMPTS = 5
BASE_BACKOFF_SECONDS = 30
MAX_BACKOFF_SECONDS = 30 * 60
POLL_SECONDS = 2
TASK_TIMEOUT_SECONDS = 15 * 60


def _missing_nvd_candidates() -> list[str]:
    """Return KEV CVEs without a current non-withdrawn NVD source record."""

    with SessionLocal() as session:
        return list(
            session.scalars(
                select(Cve.id)
                .where(
                    Cve.in_kev.is_(True),
                    ~select(SourceRecord.id)
                    .where(
                        SourceRecord.cve_id == Cve.id,
                        SourceRecord.source == "nvd",
                        SourceRecord.is_current.is_(True),
                        SourceRecord.withdrawn_at.is_(None),
                    )
                    .exists(),
                )
                .order_by(Cve.id)
            ).all()
        )


def _attempt(cve_id: str) -> tuple[int, str | None, datetime | None]:
    with SessionLocal() as session:
        row = session.get(EnrichmentAttempt, (cve_id, "nvd"))
        return (
            row.attempts if row else 0,
            row.outcome if row else None,
            row.last_attempt_at if row else None,
        )


def _is_due(attempts: int, outcome: str | None, attempted_at: datetime | None) -> bool:
    if outcome in {"found", "not_found"} or attempts >= MAX_ENRICH_ATTEMPTS:
        return False
    if outcome not in {"error", "rate_limited"} or attempted_at is None:
        return True
    delay = min(BASE_BACKOFF_SECONDS * (2 ** (attempts - 1)), MAX_BACKOFF_SECONDS)
    if attempted_at.tzinfo is None:
        attempted_at = attempted_at.replace(tzinfo=UTC)
    return datetime.now(UTC) >= attempted_at + timedelta(seconds=delay)


def _wait_for_outcome(cve_id: str, previous_attempts: int) -> tuple[int, str | None]:
    deadline = time.monotonic() + TASK_TIMEOUT_SECONDS
    while True:
        attempts, outcome, _ = _attempt(cve_id)
        if attempts > previous_attempts and outcome is not None:
            return attempts, outcome
        if time.monotonic() >= deadline:
            return attempts, None
        time.sleep(POLL_SECONDS)


def enqueue_kev_enrichment() -> int:
    """Enrich missing KEV/NVD pairs and print candidate/admission/result accounting."""

    candidates = _missing_nvd_candidates()
    admitted = completed = retried = dropped = 0
    print(f"KEV NVD enrichment candidates={len(candidates)}", flush=True)

    for index, cve_id in enumerate(candidates, start=1):
        attempts, outcome, attempted_at = _attempt(cve_id)
        if outcome in {"found", "not_found"}:
            completed += 1
            continue
        if attempts >= MAX_ENRICH_ATTEMPTS:
            dropped += 1
            completed += 1
            continue

        while True:
            attempts, outcome, attempted_at = _attempt(cve_id)
            if outcome in {"found", "not_found"}:
                completed += 1
                break
            if attempts >= MAX_ENRICH_ATTEMPTS:
                dropped += 1
                completed += 1
                break
            if outcome in {"error", "rate_limited"} and attempted_at is not None:
                delay = min(BASE_BACKOFF_SECONDS * (2 ** (attempts - 1)), MAX_BACKOFF_SECONDS)
                if not _is_due(attempts, outcome, attempted_at):
                    time.sleep(min(POLL_SECONDS, delay))
                    continue

            result: EnqueueResult = enqueue_nvd_cve_enrichment(cve_id)
            if result == "full":
                time.sleep(POLL_SECONDS)
                continue
            if result == "unavailable":
                dropped += 1
                break
            if result == "already_queued":
                # Observe another run's task without counting it as our admission.
                new_attempts, outcome = _wait_for_outcome(cve_id, attempts)
                if outcome is None:
                    dropped += 1
                    break
                if outcome in {"found", "not_found"}:
                    completed += 1
                    break
                if new_attempts >= MAX_ENRICH_ATTEMPTS:
                    dropped += 1
                    completed += 1
                    break
                continue

            admitted += 1
            if attempts:
                retried += 1
            new_attempts, outcome = _wait_for_outcome(cve_id, attempts)
            if outcome is None:
                dropped += 1
                break
            if outcome in {"found", "not_found"}:
                completed += 1
                break
            if new_attempts >= MAX_ENRICH_ATTEMPTS:
                dropped += 1
                completed += 1
                break
            # The next loop waits for the documented exponential backoff before retry.
        if index % 25 == 0 or index == len(candidates):
            print(
                f"progress={index}/{len(candidates)} admitted={admitted} "
                f"completed={completed} retried={retried} dropped={dropped}",
                flush=True,
            )

    print(
        "KEV NVD enrichment complete: "
        f"candidates={len(candidates)}, admitted={admitted}, completed={completed}, "
        f"retried={retried}, dropped={dropped}",
        flush=True,
    )
    return 1 if dropped else 0


if __name__ == "__main__":
    sys.exit(enqueue_kev_enrichment())
