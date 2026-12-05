"""Manual-sized feed latency smoke test over a 2k-row PostgreSQL fixture."""

from datetime import UTC, datetime, timedelta
from statistics import quantiles
from time import perf_counter

from fastapi.testclient import TestClient
from sqlalchemy import text
from sqlalchemy.orm import Session

from app.api.rate_limit import enforce_rate_limit
from app.core.db import get_db
from app.main import app
from app.models import Cve


def test_cve_feed_filter_p95_over_two_thousand_rows(db_session: Session, capsys) -> None:
    """Measure p95 across standalone filters and a representative combined query."""

    now = datetime.now(UTC)
    db_session.add_all(
        [
            Cve(
                id=f"CVE-2026-{index + 10000}",
                title=f"Example product security issue {index}",
                description="Recorded performance fixture",
                status=("patched" if index % 5 == 0 else "corroborated"),
                confidence=index % 101,
                cvss_score=9.1 if index % 3 == 0 else 6.5,
                epss_score=(index % 100) / 100,
                in_kev=index % 4 == 0,
                affected=[{"product": "Example Widget", "vendor": "ExampleCo"}],
                updated_at=now - timedelta(minutes=index),
            )
            for index in range(2000)
        ]
    )
    db_session.flush()
    app.dependency_overrides[get_db] = lambda: db_session
    # The benchmark measures database/API latency, not the separate 120/minute
    # public quota; its 135 requests would otherwise test the limiter instead.
    app.dependency_overrides[enforce_rate_limit] = lambda: None
    cases = {
        "q": {"q": "security"},
        "status": {"status": "patched"},
        "severity": {"severity": "critical"},
        "kev": {"kev": "true"},
        "min_epss": {"min_epss": "0.75"},
        "product": {"product": "Example Widget"},
        "vendor": {"vendor": "ExampleCo"},
        "updated_since": {"updated_since": (now - timedelta(days=1)).isoformat()},
        "combined": {
            "status": "patched",
            "severity": "critical",
            "kev": "true",
            "min_epss": "0.5",
            "product": "Example Widget",
            "vendor": "ExampleCo",
        },
    }
    try:
        client = TestClient(app)
        measurements: dict[str, list[float]] = {name: [] for name in cases}
        for _ in range(15):
            for name, params in cases.items():
                started = perf_counter()
                response = client.get("/api/v1/cves", params={**params, "limit": 25})
                measurements[name].append((perf_counter() - started) * 1000)
                assert response.status_code == 200, response.text
        p95_ms = {
            name: round(quantiles(values, n=20)[18], 2)
            for name, values in measurements.items()
        }
        print(f"CVE feed p95 ms (2,000 rows, 15 requests/filter): {p95_ms}")
        plan = db_session.execute(
            text(
                "EXPLAIN (ANALYZE, BUFFERS) SELECT id FROM cve "
                "WHERE status = 'patched' AND severity = 'critical' AND in_kev "
                "AND epss_score >= 0.5 AND affected @> '[{\"product\":\"Example Widget\"}]' "
                "ORDER BY updated_at DESC, id DESC LIMIT 26"
            )
        ).scalars().all()
        print("Combined-filter EXPLAIN:")
        print("\n".join(plan))
    finally:
        app.dependency_overrides.clear()
