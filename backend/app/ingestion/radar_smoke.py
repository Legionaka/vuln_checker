"""Run one bounded Cloudflare Radar smoke sync and print counts only."""

from __future__ import annotations

import json
import sys
from dataclasses import asdict

from app.core.db import SessionLocal
from app.ingestion.radar import RadarIngester


def main() -> int:
    """Fetch bounded Radar windows and emit sanitized counters."""
    try:
        with SessionLocal() as session:
            stats = RadarIngester(session).run()
        print(json.dumps(asdict(stats), sort_keys=True))
        return 0
    except Exception as exc:
        print(json.dumps({"error": type(exc).__name__}, sort_keys=True))
        return 1


if __name__ == "__main__":
    sys.exit(main())
