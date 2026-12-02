"""Exit non-zero when advisory/CVE verification invariants are violated."""

from sqlalchemy import text

from app.core.db import SessionLocal

INVARIANT_QUERY = text("""
SELECT c.status, count(DISTINCT c.id)
FROM cve c JOIN advisory a ON a.cve_id = c.id
WHERE a.withdrawn_at IS NULL
GROUP BY c.status
""")

FIXED_VERSION_QUERY = text("""
SELECT c.status, count(DISTINCT c.id)
FROM cve c JOIN advisory a ON a.cve_id = c.id
WHERE a.withdrawn_at IS NULL AND a.fixed_versions <> '[]'::jsonb
GROUP BY c.status
""")


def check_consistency(advisory_rows: list[tuple[str, int]], fixed_rows: list[tuple[str, int]]) -> dict[str, list[str]]:
    violations: list[str] = []
    for status, count in advisory_rows:
        if status not in {"vendor_confirmed", "patched", "disputed"}:
            violations.append(f"advisory CVE status={status} count={count}")
    for status, count in fixed_rows:
        if status not in {"patched", "disputed"}:
            violations.append(f"fixed-version CVE status={status} count={count}")
    return {"violations": violations}


def verify_consistency() -> dict[str, list[str]]:
    with SessionLocal() as session:
        advisory_rows = [(str(status), int(count)) for status, count in session.execute(INVARIANT_QUERY).all()]
        fixed_rows = [(str(status), int(count)) for status, count in session.execute(FIXED_VERSION_QUERY).all()]
    return check_consistency(advisory_rows, fixed_rows)


if __name__ == "__main__":
    result = verify_consistency()
    if result["violations"]:
        for violation in result["violations"]:
            print(violation)
        raise SystemExit(1)
    print("consistency: ok")
