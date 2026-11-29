"""Enqueue low-priority enrichment for KEV CVEs with fewer than two families."""

from __future__ import annotations

import sys
import time

from sqlalchemy import select

from app.core.db import SessionLocal
from app.models import Cve
from app.tasks.enrichment_queue import EnqueueResult, enqueue_cve_enrichment
from app.tasks.ingest import _source_family_counts

BATCH_SIZE = 250
FULL_QUEUE_WAIT_SECONDS = 300


def _candidate_ids() -> list[str]:
    with SessionLocal() as session:
        ids = session.execute(
            select(Cve.id).where(Cve.in_kev.is_(True)).order_by(Cve.id)
        ).scalars().all()
        candidates: list[str] = []
        for offset in range(0, len(ids), BATCH_SIZE):
            batch = ids[offset : offset + BATCH_SIZE]
            family_counts = _source_family_counts(session, batch)
            candidates.extend(cve_id for cve_id in batch if family_counts.get(cve_id, 0) < 2)
        return candidates


def enqueue_kev_enrichment() -> int:
    """Queue every eligible KEV CVE and print bounded progress updates."""

    candidates = _candidate_ids()
    total = len(candidates)
    print(f"Found {total} KEV CVEs with fewer than two source families.", flush=True)
    queued = already_queued = failures = 0
    for index, cve_id in enumerate(candidates, start=1):
        wait_started = time.monotonic()
        result: EnqueueResult = enqueue_cve_enrichment(cve_id)
        while result == "full" and time.monotonic() - wait_started < FULL_QUEUE_WAIT_SECONDS:
            time.sleep(1)
            result = enqueue_cve_enrichment(cve_id)
        if result == "full":
            failures += 1
            print("Queue stayed at capacity for five minutes; rerun to continue.", flush=True)
            break
        if result == "queued":
            queued += 1
        elif result == "already_queued":
            already_queued += 1
        else:
            failures += 1
            print(f"Could not enqueue {cve_id}: {result}.", flush=True)
            if result == "unavailable":
                break
        if index % 25 == 0 or index == total:
            print(
                f"Progress {index}/{total}: queued={queued}, already_queued={already_queued}, "
                f"failures={failures}.",
                flush=True,
            )
    print(
        f"Enrichment enqueue complete: queued={queued}, already_queued={already_queued}, "
        f"failures={failures}.",
        flush=True,
    )
    return 1 if failures else 0


if __name__ == "__main__":
    sys.exit(enqueue_kev_enrichment())
