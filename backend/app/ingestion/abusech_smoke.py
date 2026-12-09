"""Run one URLhaus and ThreatFox sync and print counts only."""

from __future__ import annotations

import json
import sys

from app.core.db import SessionLocal
from app.ingestion.abusech import AbuseChIngester, stats_json


def main() -> int:
    """Fetch both bounded abuse.ch feeds without printing indicators or keys."""
    try:
        with SessionLocal() as session:
            stats = AbuseChIngester(session).run()
        print(json.dumps(stats_json(stats), sort_keys=True))
        return 0
    except Exception as exc:
        print(json.dumps({"error": type(exc).__name__}, sort_keys=True))
        return 1


if __name__ == "__main__":
    sys.exit(main())
