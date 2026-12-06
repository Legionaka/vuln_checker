# Stage 3 closeout report

Date: 2026-12-07 (Africa/Johannesburg)

This report records fresh checks on the final Stage 3 worktree. No secret values were read or printed. The Stage 4 gate is assessed at the end.

## 1. Environment and full checks

Docker Desktop started successfully. Raw version output:

```text
29.8.2
```

Final core Compose service health output:

```text
api        Up (healthy)
db         Up (healthy)
frontend   Up (healthy)
redis      Up (healthy)
```

Celery workers and Beat were kept stopped during the final database snapshot so scheduled ingestion would not change the evidence while tests and reconciliation queries ran.

`npm ci --offline --no-audit --no-fund` completed against `frontend/package-lock.json`:

```text
added 395 packages in 8m
```

Backend full suite:

```text
> docker compose exec -T api pytest -q
84 passed, 1 warning in 98.85s
```

Backend lint and types:

```text
> docker compose exec -T api ruff check app tests
All checks passed!

> docker compose exec -T api mypy app
Success: no issues found in 47 source files
```

Frontend lint, TypeScript, and unit tests:

```text
> npm run lint
`next lint` is deprecated and will be removed in Next.js 16.
✔ No ESLint warnings or errors

> npm run typecheck
> tsc --noEmit && tsc --project tsconfig.e2e.json --noEmit

> npm test -- --reporter=dot
Test Files  6 passed (6)
Tests       14 passed (14)
```

The Next lint deprecation is informational; lint exited successfully. E2E test artifacts are ignored by Git; requested screenshots are committed under `docs/screenshots/`.

Final offline production build command:

```text
> docker run --rm --network none -v "${PWD}\frontend:/app" -v vuln_checker_frontend_node_modules:/app/node_modules -v /app/.next -w /app vuln_checker-frontend:latest npm run build
> next build
✓ Compiled successfully in 51s
✓ Generating static pages (6/6)
Route (app)                                 Size  First Load JS
┌ ○ /                                     3.4 kB         110 kB
├ ○ /_not-found                            991 B         104 kB
├ ○ /changelog                           1.79 kB         108 kB
├ ƒ /cve/[id]                            3.11 kB         109 kB
└ ○ /sources                             1.49 kB         104 kB
```

The first offline build attempt exposed that Next's app typecheck included the Playwright config while the persistent Compose dependency volume had not been refreshed with Playwright. The app and E2E TypeScript checks are now split into `tsconfig.json` and `tsconfig.e2e.json`; both pass with the host lockfile installation. The Compose frontend now keeps `.next` in its own named volume, and the offline build used an isolated anonymous `.next` volume, so it could not overwrite the running development cache. The subsequent build passed with networking disabled. Compose's `run --network none` option was unavailable in this Docker Compose version; direct `docker run --network none` was used instead.

## 2. Search and status performance

The API uses cursor pagination with a 26-row SQL limit and no `COUNT(*)`. The previous search predicate ORed full-text search with `id ILIKE` and JSON text `ILIKE`, which prevented the planner from using the full-text GIN index. Search now uses `search_vector @@ websearch_to_tsquery('english', :q)`; the generated vector includes affected product text. Status filtering retained the updated-time index. The response's source-family lookup now filters current, non-withdrawn, non-score records so PostgreSQL can use its partial current-record index.

Before query, showing the prior OR predicate plan on the final 23,693-row snapshot:

```text
QUERY: SELECT * FROM cve WHERE search_vector @@ websearch_to_tsquery('english', 'linux') OR id ILIKE '%linux%' OR affected::text ILIKE '%linux%' ORDER BY updated_at DESC, id DESC LIMIT 26;
QUERY PLAN
Limit  (cost=0.29..2068.21 rows=26 width=1059) (actual time=8.112..31.097 rows=26 loops=1)
  Buffers: shared hit=133
  ->  Index Scan using ix_cve_updated_at_id on cve (actual time=7.820..30.334 rows=26 loops=1)
        Filter: ((search_vector @@ '''linux'''::tsquery) OR (id ~~* '%linux%'::text) OR ((affected)::text ~~* '%linux%'::text))
        Rows Removed by Filter: 12
        Buffers: shared hit=133
Planning Time: 201.327 ms
Execution Time: 33.029 ms
```

After query, exact search SQL plan (GIN match, then top-N sort for the default updated sort):

```text
QUERY: SELECT * FROM cve WHERE search_vector @@ websearch_to_tsquery('english', 'linux') ORDER BY updated_at DESC, id DESC LIMIT 26;
QUERY PLAN
Limit  (cost=1925.47..1925.54 rows=26 width=1059) (actual time=101.461..101.474 rows=26 loops=1)
  Buffers: shared hit=1416
  ->  Sort (actual time=101.456..101.462 rows=26 loops=1)
        Sort Key: updated_at DESC, id DESC
        Sort Method: top-N heapsort  Memory: 130kB
        Buffers: shared hit=1416
        ->  Bitmap Heap Scan on cve (actual time=37.072..86.743 rows=2639 loops=1)
              Recheck Cond: (search_vector @@ '''linux'''::tsquery)
              Heap Blocks: exact=1054
              Buffers: shared hit=1410
              ->  Bitmap Index Scan on ix_cve_search_vector (actual time=36.679..36.680 rows=3055 loops=1)
                    Index Cond: (search_vector @@ '''linux'''::tsquery)
                    Buffers: shared hit=356
Planning Time: 47.204 ms
Execution Time: 102.218 ms
```

The first cold full-text plan on the same database took 887.826 ms; after warming the cache the recorded plan above took 102.218 ms. The API benchmark below includes HTTP, application and source-family response work, not just the main SQL statement.

Default-sort status query plan:

```text
QUERY: SELECT * FROM cve WHERE status IN ('patched') ORDER BY updated_at DESC, id DESC LIMIT 26;
QUERY PLAN
Limit  (cost=0.29..168.26 rows=26 width=1059) (actual time=3.002..11.395 rows=26 loops=1)
  Buffers: shared hit=18
  ->  Index Scan using ix_cve_updated_at_id on cve (actual time=2.365..10.654 rows=26 loops=1)
        Filter: (status = 'patched'::text)
        Rows Removed by Filter: 11
        Buffers: shared hit=18
Planning Time: 103.133 ms
Execution Time: 15.234 ms
```

No status index was added: the plan shows the existing updated/id index finds the page after filtering only 11 rows. The evidence-count lookup was also optimized. Before the change its source-record history scan took 2,114 ms; after filtering to current rows, it uses `ix_source_record_cve_current` and took 13.051 ms for the page. The alias overlap lookup uses the added `ix_advisory_aliases` GIN index and took 12.495 ms. Migration `0005a_search_and_lookup_indexes` adds those measured lookup indexes and rebuilds the generated search vector.

Warm-up and HTTP benchmark results used the running Compose API, 10 warm-up requests and 100 measured requests per case. Each case used a 25-row page and default sort. The two cases were rate-limit paced between minute windows. The 2,000-row numbers are from the isolated benchmark database; the 23,008-row numbers were captured before fixture cleanup; the current numbers are after cleanup and re-verification.

```text
rows      filter  n    p50_ms  p95_ms
2,000     q       100  97.36   174.34
2,000     status  100  94.01   223.11
23,008    q       100  68.01   135.67
23,008    status  100  79.75   161.77
23,693    q       100  110.47  233.91
23,693    status  100  82.74   151.15
```

Raw current benchmark output:

```text
q: n=100 p50_ms=110.47 p95_ms=233.91
Waiting 65 seconds for the per-client public API quota window.
status: n=100 p50_ms=82.74 p95_ms=151.15
```

All measured q/status p95 values are below the 300 ms target. These are local Compose measurements, not a production traffic guarantee.

## 3. Browser, accessibility, keyboard and responsive checks

Playwright Chromium ran against the running Compose frontend at `http://localhost:3000`:

```text
> npm run e2e
```

The keyboard flow used Tab/Enter/Space and typed search input to exercise the visible navigation, search, a status filter and a feed row. The suite opened the feed, a real CVE page, Sources and Changelog at widths 375, 768 and 1280, saved viewport screenshots, and ran axe WCAG 2.1 A/AA rules including `color-contrast`.

Initial axe baseline before correcting the test harness: the feed at 375 and 768 and the CVE page at 375 each reported zero violations; the first runs stopped on test selectors before scanning the remaining page/width combinations. After correcting navigation selection and screenshot behavior, final axe output was:

```text
AXE feed-375: {"violations":0,"details":[]}
AXE feed-768: {"violations":0,"details":[]}
AXE feed-1280: {"violations":0,"details":[]}
AXE cve-375: {"violations":0,"details":[]}
AXE cve-768: {"violations":0,"details":[]}
AXE cve-1280: {"violations":0,"details":[]}
AXE sources-375: {"violations":0,"details":[]}
AXE sources-768: {"violations":0,"details":[]}
AXE sources-1280: {"violations":0,"details":[]}
AXE changelog-375: {"violations":0,"details":[]}
AXE changelog-768: {"violations":0,"details":[]}
AXE changelog-1280: {"violations":0,"details":[]}
  12 passed (6.1m)
```

There were no colour-contrast violations, so the DESIGN.md palette was not changed. Screenshots: `docs/screenshots/{feed,cve,sources,changelog}-{375,768,1280}.png`.

## 4. CVE-2024-54321 and fixture-data cleanup

Before cleanup, the two CVE fixture IDs found in the live database were `CVE-2024-54321` and `CVE-2025-12345`. `CVE-2024-54321` came from the recorded KEV/NVD fixtures; its old fixture NVD record said `vulnStatus=Rejected`, which caused the misleading disputed status. It was not in CISA's current KEV response. `CVE-2025-12345` was also fixture data and was not in the current KEV response. The current official feed request returned HTTP 200 with 1,814 entries and neither ID present. Both fixture CVEs and their cascaded evidence/events were removed; the append-only event trigger was disabled only inside the deletion transaction and immediately re-enabled.

Raw source evidence for `CVE-2024-54321` before cleanup (NVD's `vulnStatus` was read from the retained NVD payload; the KEV date is from the normalized CVE row):

```text
id              source   family     fetched_at                       is_current nvd_vulnStatus kev_date_added
CVE-2024-54321  cisa_kev kev        2026-11-29 17:40:00.953496+00     t          NULL           2024-11-18
CVE-2024-54321  nvd      cve-record 2026-11-29 17:40:01.022199+00     t          Rejected       NULL
```

Current CISA feed check:

```text
CISA KEV HTTP status: 200
CISA KEV records in response: 1814
CVE-2024-54321 in current CISA KEV feed: no
CVE-2025-12345 in current CISA KEV feed: no
```

After cleanup, raw queries:

```text
SELECT id, source, family, fetched_at, is_current, withdrawn_at
FROM source_record WHERE cve_id = 'CVE-2024-54321' ORDER BY source;
 id | source | family | fetched_at | is_current | withdrawn_at
----+--------+--------+------------+------------+--------------
(0 rows)

SELECT id FROM cve WHERE id IN
('CVE-0000-0000','CVE-2024-54321','CVE-2025-12345','CVE-2025-12346',
 'CVE-2025-99999','CVE-2026-41001','CVE-2026-41002','CVE-2026-41003',
 'CVE-2026-41004','CVE-2026-41005') ORDER BY id;
 id
----
(0 rows)

SELECT count(*) FROM source_record WHERE payload::text ILIKE '%seed.invalid%';
 count
-------
     0
(1 row)
```

The broader text-only `payload ILIKE '%fixture%'` query returned 17 source records, all attached to current GHSA/NVD/OSV CVE records; this word is not a reliable provenance marker. No known fixture CVE IDs or `seed.invalid` payloads remain. `make seed` could not be run directly because GNU Make is not installed in this Windows shell (`make : The term 'make' is not recognized`). The actual seed module guard was checked in Compose:

```text
> docker compose exec -T api python -m app.seed
usage: seed.py [-h] [--allow-fixtures]
seed.py: error: refusing to load fixtures without --allow-fixtures
```

The seed command and `dev.ps1` now require an explicit fixture opt-in. The test suite covers the refusal path.

Re-verification was run after the two-row cleanup. Final raw distribution:

```text
SELECT status, count(*) FROM cve GROUP BY status ORDER BY status;
      status      | count
------------------+-------
 corroborated     |  1679
 disputed         |   235
 patched          |  2167
 unverified       | 19408
 vendor_confirmed |   204
(5 rows)

SELECT status, count(*) FROM cve WHERE in_kev GROUP BY status ORDER BY status;
      status      | count
------------------+-------
 corroborated     |  1679
 patched          |   130
 vendor_confirmed |     5
(3 rows)

SELECT count(*) AS cves, count(*) FILTER (WHERE in_kev) AS kev FROM cve;
 cves  | kev
-------+------
 23693 | 1814
(1 row)
```

Full `verify-consistency` output after re-verification:

```text
active advisory evidence must be vendor_confirmed, patched or disputed: 0 violation(s)
active fixed-version evidence must be patched or disputed: 0 violation(s)
every patched CVE has current non-withdrawn fixed-version advisory/vendor evidence: 0 violation(s)
vendor_confirmed/patched CVEs have current advisory/vendor evidence: 0 violation(s)
total violations: 0
```

The re-verification module emitted no stdout. The post-run distribution above and the consistency output are the recorded results.

Uvicorn access logging is disabled in Compose because its default format includes query strings. After the benchmark requests, the log check returned:

```text
URL-bearing API access log lines: 0
```

## Final status and deviations

Stage 3 checks pass: backend and frontend suites, Ruff, mypy, frontend lint/typecheck, the offline production build, real HTTP p95 targets, Playwright/axe with color contrast, and the fixture-ID/seed-marker checks. One intermediate frontend unit run timed out while CPU-bound browser/build checks ran concurrently; rerunning the unit suite alone passed all 14 tests, and the final browser suite passed all 12 cases. No fixture CVEs remain in the live database. The broad word `fixture` appears in 17 legitimate source payloads; no seed marker or fixture ID was found.

The API query behavior now searches the generated full-text vector, including affected product text. Performance values are local to this Docker environment and the benchmark dataset. No status logic or DESIGN.md colors were changed. Stage 4 was not part of this report's implementation.
