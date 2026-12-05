"""Report and enforce current advisory/CVE verification invariants."""

from sqlalchemy import text

from app.core.db import SessionLocal

CHECKS = (
    (
        "active advisory evidence must be vendor_confirmed, patched or disputed",
        text(
            """WITH active AS (
                 SELECT DISTINCT unnest(a.aliases) AS cve_id
                 FROM advisory a
                 JOIN source_record sr ON sr.id=a.source_record_id
                 WHERE a.withdrawn_at IS NULL AND sr.is_current AND sr.withdrawn_at IS NULL
                   AND (sr.source <> 'ghsa' OR sr.payload->>'type'='reviewed')
                   AND (sr.source <> 'osv' OR sr.external_id !~* (
                     '^(' || 'DEBIAN-CVE-|UBUNTU-CVE-|USN-|DSA-|RHSA-|RHBA-|RHEA-'
                     || '|RLSA-|SUSE-|ALAS-|ALPINE-|GLSA-|FEDORA-|FREEBSD-SA-)'
                   )
                        OR (jsonb_typeof(sr.payload->'affected')='array'
                            AND EXISTS (
                              SELECT 1 FROM jsonb_array_elements(sr.payload->'affected') af
                              CROSS JOIN LATERAL jsonb_array_elements(
                                CASE WHEN jsonb_typeof(af->'ranges')='array'
                                     THEN af->'ranges' ELSE '[]'::jsonb END
                              ) rg
                              WHERE jsonb_typeof(rg->'events')='array'
                                AND jsonb_array_length(rg->'events')>0
                            )
                            AND NOT jsonb_path_exists(sr.payload,
                              '$.** ? (@.status == "not_affected" || @.status == "unaffected")')))
               )
               SELECT count(*) FROM active a JOIN cve c ON c.id=a.cve_id
               WHERE c.status NOT IN ('vendor_confirmed','patched','disputed')"""
        ),
    ),
    (
        "active fixed-version evidence must be patched or disputed",
        text(
            """WITH active_fixed AS (
                 SELECT DISTINCT unnest(a.aliases) AS cve_id
                 FROM advisory a
                 JOIN source_record sr ON sr.id=a.source_record_id
                 WHERE a.withdrawn_at IS NULL AND sr.is_current AND sr.withdrawn_at IS NULL
                   AND (sr.source <> 'ghsa' OR sr.payload->>'type'='reviewed')
                   AND (sr.source <> 'osv' OR sr.external_id !~* (
                     '^(' || 'DEBIAN-CVE-|UBUNTU-CVE-|USN-|DSA-|RHSA-|RHBA-|RHEA-'
                     || '|RLSA-|SUSE-|ALAS-|ALPINE-|GLSA-|FEDORA-|FREEBSD-SA-)'
                   )
                        OR (jsonb_typeof(sr.payload->'affected')='array'
                            AND EXISTS (
                              SELECT 1 FROM jsonb_array_elements(sr.payload->'affected') af
                              CROSS JOIN LATERAL jsonb_array_elements(
                                CASE WHEN jsonb_typeof(af->'ranges')='array'
                                     THEN af->'ranges' ELSE '[]'::jsonb END
                              ) rg
                              WHERE jsonb_typeof(rg->'events')='array'
                                AND jsonb_array_length(rg->'events')>0
                            )
                            AND NOT jsonb_path_exists(sr.payload,
                              '$.** ? (@.status == "not_affected" || @.status == "unaffected")')))
                   AND CASE WHEN jsonb_typeof(a.fixed_versions)='array'
                            THEN jsonb_array_length(a.fixed_versions)>0 ELSE false END
                 UNION
                 SELECT DISTINCT sr.cve_id
                 FROM source_record sr
                 WHERE sr.family='vendor' AND sr.is_current AND sr.withdrawn_at IS NULL
                   AND CASE WHEN jsonb_typeof(sr.payload->'fixed_versions')='array'
                            THEN jsonb_array_length(sr.payload->'fixed_versions')>0
                            WHEN jsonb_typeof(sr.payload->'fixedVersions')='array'
                            THEN jsonb_array_length(sr.payload->'fixedVersions')>0
                            ELSE false END
               )
               SELECT count(*) FROM active_fixed f JOIN cve c ON c.id=f.cve_id
               WHERE c.status NOT IN ('patched','disputed')"""
        ),
    ),
    (
        "every patched CVE has current non-withdrawn fixed-version advisory/vendor evidence",
        text(
            """WITH active_fixed AS (
                 SELECT DISTINCT unnest(a.aliases) AS cve_id
                 FROM advisory a
                 JOIN source_record sr ON sr.id=a.source_record_id
                 WHERE a.withdrawn_at IS NULL AND sr.is_current AND sr.withdrawn_at IS NULL
                   AND (sr.source <> 'ghsa' OR sr.payload->>'type'='reviewed')
                   AND (sr.source <> 'osv' OR sr.external_id !~* (
                     '^(' || 'DEBIAN-CVE-|UBUNTU-CVE-|USN-|DSA-|RHSA-|RHBA-|RHEA-'
                     || '|RLSA-|SUSE-|ALAS-|ALPINE-|GLSA-|FEDORA-|FREEBSD-SA-)'
                   )
                        OR (jsonb_typeof(sr.payload->'affected')='array'
                            AND EXISTS (
                              SELECT 1 FROM jsonb_array_elements(sr.payload->'affected') af
                              CROSS JOIN LATERAL jsonb_array_elements(
                                CASE WHEN jsonb_typeof(af->'ranges')='array'
                                     THEN af->'ranges' ELSE '[]'::jsonb END
                              ) rg
                              WHERE jsonb_typeof(rg->'events')='array'
                                AND jsonb_array_length(rg->'events')>0
                            )
                            AND NOT jsonb_path_exists(sr.payload,
                              '$.** ? (@.status == "not_affected" || @.status == "unaffected")')))
                   AND CASE WHEN jsonb_typeof(a.fixed_versions)='array'
                            THEN jsonb_array_length(a.fixed_versions)>0 ELSE false END
                 UNION
                 SELECT DISTINCT sr.cve_id
                 FROM source_record sr
                 WHERE sr.family='vendor' AND sr.is_current AND sr.withdrawn_at IS NULL
                   AND CASE WHEN jsonb_typeof(sr.payload->'fixed_versions')='array'
                            THEN jsonb_array_length(sr.payload->'fixed_versions')>0
                            WHEN jsonb_typeof(sr.payload->'fixedVersions')='array'
                            THEN jsonb_array_length(sr.payload->'fixedVersions')>0
                            ELSE false END
               )
               SELECT count(*) FROM cve c
               WHERE c.status='patched'
                 AND NOT EXISTS (SELECT 1 FROM active_fixed f WHERE f.cve_id=c.id)"""
        ),
    ),
    (
        "vendor_confirmed/patched CVEs have current advisory/vendor evidence",
        text(
            """WITH active_advisory AS (
                 SELECT DISTINCT unnest(a.aliases) AS cve_id
                 FROM advisory a
                 JOIN source_record sr ON sr.id=a.source_record_id
                 WHERE a.withdrawn_at IS NULL AND sr.is_current AND sr.withdrawn_at IS NULL
                   AND (sr.source <> 'ghsa' OR sr.payload->>'type'='reviewed')
                   AND (sr.source <> 'osv' OR sr.external_id !~* (
                     '^(' || 'DEBIAN-CVE-|UBUNTU-CVE-|USN-|DSA-|RHSA-|RHBA-|RHEA-'
                     || '|RLSA-|SUSE-|ALAS-|ALPINE-|GLSA-|FEDORA-|FREEBSD-SA-)'
                   )
                        OR (jsonb_typeof(sr.payload->'affected')='array'
                            AND EXISTS (
                              SELECT 1 FROM jsonb_array_elements(sr.payload->'affected') af
                              CROSS JOIN LATERAL jsonb_array_elements(
                                CASE WHEN jsonb_typeof(af->'ranges')='array'
                                     THEN af->'ranges' ELSE '[]'::jsonb END
                              ) rg
                              WHERE jsonb_typeof(rg->'events')='array'
                                AND jsonb_array_length(rg->'events')>0
                            )
                            AND NOT jsonb_path_exists(sr.payload,
                              '$.** ? (@.status == "not_affected" || @.status == "unaffected")')))
                 UNION
                 SELECT DISTINCT sr.cve_id FROM source_record sr
                 WHERE sr.family='vendor' AND sr.is_current AND sr.withdrawn_at IS NULL
               )
               SELECT count(*) FROM cve c
               WHERE c.status IN ('vendor_confirmed','patched')
                 AND NOT EXISTS (SELECT 1 FROM active_advisory a WHERE a.cve_id=c.id)"""
        ),
    ),
)


def check_consistency(
    advisory_rows: list[tuple[str, int]], fixed_rows: list[tuple[str, int]]
) -> dict[str, list[str]]:
    """Retain the pure helper used by unit tests for grouped legacy checks."""

    violations: list[str] = []
    for status, count in advisory_rows:
        if status not in {"vendor_confirmed", "patched", "disputed"}:
            violations.append(f"advisory CVE status={status} count={count}")
    for status, count in fixed_rows:
        if status not in {"patched", "disputed"}:
            violations.append(f"fixed-version CVE status={status} count={count}")
    return {"violations": violations}


def verify_consistency() -> dict[str, list[str]]:
    """Run every invariant and report the violating row count for each."""

    violations: list[str] = []
    with SessionLocal() as session:
        for name, statement in CHECKS:
            count = int(session.execute(statement).scalar_one())
            print(f"{name}: {count} violation(s)")
            if count:
                violations.append(f"{name}: {count} violation(s)")
    print(f"total violations: {len(violations)}")
    return {"violations": violations}


if __name__ == "__main__":
    result = verify_consistency()
    if result["violations"]:
        raise SystemExit(1)
