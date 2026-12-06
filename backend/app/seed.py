"""Load recorded KEV and NVD fixture data into the local database."""

from __future__ import annotations

import argparse
import json
from pathlib import Path

import httpx
from sqlalchemy import select

from app.core.db import SessionLocal
from app.ingestion.kev import KevIngester
from app.ingestion.nvd import API_URL as NVD_API_URL
from app.ingestion.nvd import NvdIngester
from app.models import Cve
from app.verification.engine import verify_cve

FIXTURES = Path(__file__).resolve().parents[1] / "tests" / "fixtures"
KEV_URL = "https://seed.invalid/known_exploited_vulnerabilities.json"


def _fixture_transport() -> httpx.MockTransport:
    kev_payload = json.loads((FIXTURES / "kev_sample.json").read_text(encoding="utf-8"))
    nvd_payload = json.loads((FIXTURES / "nvd_sample.json").read_text(encoding="utf-8"))

    def respond(request: httpx.Request) -> httpx.Response:
        if str(request.url).startswith(KEV_URL):
            payload = kev_payload
        elif str(request.url).startswith(NVD_API_URL):
            payload = nvd_payload
        else:
            return httpx.Response(404, request=request)
        return httpx.Response(200, json=payload, request=request)

    return httpx.MockTransport(respond)


def seed() -> int:
    """Ingest local fixtures and evaluate the affected CVEs idempotently."""

    client = httpx.Client(transport=_fixture_transport())
    try:
        with SessionLocal() as session:
            changed = KevIngester(
                session, client=client, request_interval_seconds=0, url=KEV_URL
            ).run()
            changed += NvdIngester(session, client=client, request_interval_seconds=0).run()
            ids = session.execute(select(Cve.id).order_by(Cve.id)).scalars().all()
            for cve_id in ids:
                verify_cve(session, cve_id)
            session.commit()
            return changed
    finally:
        client.close()


def main(argv: list[str] | None = None) -> int:
    """Require an explicit opt-in before loading fixtures into the configured database."""

    parser = argparse.ArgumentParser(description="Load recorded source fixtures for local demos.")
    parser.add_argument(
        "--allow-fixtures",
        action="store_true",
        help="explicitly allow fixture rows in the configured database",
    )
    args = parser.parse_args(argv)
    if not args.allow_fixtures:
        parser.error("refusing to load fixtures without --allow-fixtures")
    print(f"Fixture seed complete; {seed()} source records changed.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
