# Stage 4 UI Review Closeout

## Scope and outcome

This report closes the supplied Stage 4 review for items 0–12 and the separately supplied tasks 5–7. It records the production-build checks and changes to typography, the feed, CVE evidence, dates, changelog, source links, live layout, navigation, live-source ingestion and screenshots.

## Production typography measurements

Measurements were captured in Chromium against `next build` + `next start`, not `next dev`.

Before:

```text
TYPE_METRICS 375: {"bodyFont":"\"Times New Roman\"","bodySize":"16px","headingFont":"\"Times New Roman\"","headingSize":"32px","sectionTitleFont":"\"Times New Roman\"","sectionTitleSize":"16px","identifierFont":"\"Times New Roman\"","identifierSize":"16px","interLoaded":false,"cormorantLoaded":true,"jetbrainsLoaded":true}
TYPE_METRICS 768: {"bodyFont":"\"Times New Roman\"","bodySize":"16px","headingFont":"\"Times New Roman\"","headingSize":"16px","sectionTitleFont":"\"Times New Roman\"","sectionTitleSize":"16px","identifierFont":"\"Times New Roman\"","identifierSize":"16px","interLoaded":false,"cormorantLoaded":true,"jetbrainsLoaded":true}
TYPE_METRICS 1280: {"bodyFont":"\"Times New Roman\"","bodySize":"16px","headingFont":"\"Times New Roman\"","headingSize":"16px","sectionTitleFont":"\"Times New Roman\"","sectionTitleSize":"16px","identifierFont":"\"Times New Roman\"","identifierSize":"16px","interLoaded":false,"cormorantLoaded":true,"jetbrainsLoaded":true}
```

After:

```text
TYPE_METRICS 375: {"bodyFont":"inter, \"inter Fallback\", Arial, sans-serif","bodySize":"16px","headingFont":"cormorant, \"cormorant Fallback\", Georgia, serif","headingSize":"32px","sectionTitleFont":"cormorant, \"cormorant Fallback\", Georgia, serif","sectionTitleSize":"28px","identifierFont":"jetbrains, \"jetbrains Fallback\", monospace","identifierSize":"14px","interLoaded":true,"cormorantLoaded":true,"jetbrainsLoaded":true}
TYPE_METRICS 768: {"bodyFont":"inter, \"inter Fallback\", Arial, sans-serif","bodySize":"16px","headingFont":"cormorant, \"cormorant Fallback\", Georgia, serif","headingSize":"48px","sectionTitleFont":"cormorant, \"cormorant Fallback\", Georgia, serif","sectionTitleSize":"28px","identifierFont":"jetbrains, \"jetbrains Fallback\", monospace","identifierSize":"14px","interLoaded":true,"cormorantLoaded":true,"jetbrainsLoaded":true}
TYPE_METRICS 1280: {"bodyFont":"inter, \"inter Fallback\", Arial, sans-serif","bodySize":"16px","headingFont":"cormorant, \"cormorant Fallback\", Georgia, serif","headingSize":"48px","sectionTitleFont":"cormorant, \"cormorant Fallback\", Georgia, serif","sectionTitleSize":"28px","identifierFont":"jetbrains, \"jetbrains Fallback\", monospace","identifierSize":"14px","interLoaded":true,"cormorantLoaded":true,"jetbrainsLoaded":true}
```

The `next/font/local` variables now apply at the root element, local font faces load, and the heading scale is responsive. The test asserts computed font family/size and `document.fonts` readiness.

## Production browser and accessibility checks

Playwright Chromium ran against the production frontend with real content selectors awaited; the menu starts closed. Captures are under `docs/screenshots/`: feed, CVE, Sources, Changelog and Live at 375, 768 and 1280 pixels, plus `live-detail-375.png`, `live-detail-768.png`, and `live-detail-1280.png` with the observation detail open.

Full browser test summary:

```text
18 passed (1.2m)
```

Axe ran with the color-contrast rule enabled. Before the fix, Sources at 375px had one `landmark-unique` violation because the source directory region had no unique accessible name. After adding a distinct region name, the final results were:

```text
AXE live-375: {"violations":0,"details":[]}
AXE live-detail-375: {"violations":0,"details":[]}
AXE live-768: {"violations":0,"details":[]}
AXE live-detail-768: {"violations":0,"details":[]}
AXE live-1280: {"violations":0,"details":[]}
AXE live-detail-1280: {"violations":0,"details":[]}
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
```

No palette contrast adjustment was needed. Keyboard interaction, focus visibility, responsive content, and screenshot checks are included in the Playwright suite.

## Test and build outputs

Frontend dependency install:

```text
added 395 packages, and audited 396 packages in 18s
found 0 vulnerabilities
```

Frontend:

```text
Test Files  10 passed (10)
Tests       22 passed (22)
```

```text
> tsc --noEmit && tsc --project tsconfig.e2e.json --noEmit
```

```text
✔ No ESLint warnings or errors
```

Backend:

```text
97 passed, 1 warning in 32.44s
```

```text
All checks passed!
Success: no issues found in 53 source files
```

The warning was Starlette's deprecation warning for the installed httpx integration. Backend Ruff and mypy were rerun after the final formatting-only backend change; the test suite had passed before that non-semantic formatting change.

Offline production build:

```text
Next.js 15.5.29
Route (app)                              Size     First Load JS
┌ ○ /                                    4.06 kB         110 kB
├ ○ /_not-found                            991 B         104 kB
├ ○ /changelog                           2.63 kB         109 kB
├ ƒ /cve/[id]                            3.95 kB         110 kB
├ ○ /live                                10.7 kB         117 kB
└ ○ /sources                             2.22 kB         109 kB
+ First Load JS shared by all             103 kB
```

## CISA KEV source health investigation

The offline production build used a separate container with networking disabled. That setting did not change networking for the Compose worker. Worker logs from 6 December 08:47 onward contained no `ConnectError` entry, so retained evidence cannot attribute the earlier reported failure to DNS, the offline build, or a CISA outage.

Manual task output:

```text
[2026-12-08 16:57:14,275: INFO/MainProcess] Task vulnwatch.ingest_kev[777fb63c-5964-4869-9fbb-0b3c5ee7f108] received
[2026-12-08 16:57:26,533: INFO/ForkPoolWorker-8] Task vulnwatch.ingest_kev[777fb63c-5964-4869-9fbb-0b3c5ee7f108] succeeded in 12.257s: {'changed': 0, 'verified': 0, 'enqueued': 0, 'fetched': 1815, 'kept': 0, 'unchanged_hash': 1815, 'minimal_cve_created': 0, 'withdrawn': 0}
```

Source-health query output after the successful fetch:

```text
source   | state |        last_attempt_at        |        last_success_at        |   source_last_updated_at    | last_error
cisa_kev | live  | 2026-12-08 16:57:26.446808+00 | 2026-12-08 16:57:26.446808+00 | 2026-12-07 17:52:49.0146+00 |
```

The task fetched 1,815 entries and found all 1,815 unchanged by hash. The current state is `live`. KEV is a catalogue source, so its own publication timestamp does not determine source state.

## Changes delivered

- Restored self-hosted typography at every breakpoint; added production computed-style assertions.
- Improved feed filter selection/accessibility, mobile disclosure, horizontal tab behavior, row focus, and title/excerpt handling.
- Added concise NVD-derived titles and safer fixed-version/evidence rendering on CVE pages.
- Unified displayed timestamp formatting in UTC.
- Grouped bulk rule-change activity in Changelog and added a re-evaluation toggle.
- Linked source entries to official terms and clarified source labels.
- Refined the Live page layout, observation controls, signal wording and mobile signal rows; kept demo reference text non-linkable.
- Added current-page navigation state and footer layout behavior.
- Refreshed production screenshots for all pages and widths.

## Cloudflare and abuse.ch credential presence

Presence check only, with values withheld:

```text
CLOUDFLARE_API_TOKEN: yes
ABUSECH_AUTH_KEY: yes
```

## Required prior commit message

Full message for `79f8e8c`:

```text
feat(frontend): add accessible live threats map and signal feed

The live API needs a clear public view that preserves source context and makes
its country-level percentage measurements understandable. Stage 4 adds a
responsive map, source status, target breakdown and recent signal list.

What:
- frontend/components/LiveMap.tsx and frontend/app/live/page.tsx: render the
  live map, country detail panel, source health, target shares and recent
  signals; subscribe to SSE with a polling fallback
- frontend/lib/api.ts: add typed live API requests and response shapes
- frontend/lib/landMask.ts and frontend/lib/countryCentroids.ts: provide the
  prototype map outline and public-domain Natural Earth country labels
- frontend/app/globals.css, layout.tsx and MobileMenu.tsx: style the page and
  add navigation and attribution links
- frontend/components/LiveMap.test.tsx and frontend/e2e/live.spec.ts: cover
  loading, keyboard interaction, demo labeling, responsive screenshots and axe
- docs/screenshots/live-*.png: capture the page at 375, 768 and 1280 pixels
- docker-compose.yml and frontend/playwright.config.ts: provide a compatible
  Playwright runner profile and configurable browser/base URL
- docs/DATA_SOURCES.md, DESIGN.md and docs/USER_STORIES.md: document
  geography provenance and percentage-share presentation
- frontend/app/cve/[id]/page.test.tsx: stabilize the route params promise in
  the existing pending-details test

Notes:
- Natural Earth Admin 0 map-unit and tiny-country layers supply 205 ISO alpha-2
  labels; countries without coordinates remain visible in the data lists and
  in a map note.
- Country marker sizes and target bars show relative share percentages, not
  attack counts. Synthetic observations remain controlled by LIVE_DEMO.
- Verification remains deterministic; this UI does not alter status decisions.
- The optional Compose E2E profile uses Playwright 1.58.2 and does not add a
  runtime application dependency.

Refs: DESIGN.md "Live map", docs/DATA_SOURCES.md "Live sources" and "Live map geography", docs/USER_STORIES.md "Live threats"
Tests: backend pytest 92 passed (one Starlette/httpx deprecation warning); Ruff and mypy clean; frontend typecheck clean, lint clean, 16 unit tests passed; Playwright Chromium 3 passed with zero axe violations at all widths; offline production build passed
```

## Deviations and remaining scope

- The KEV error's original cause is not recoverable from the retained logs; the report gives the successful retry and current healthy state without inferring an outage cause.
- Stage 4 tasks 5–7 were supplied after the earlier report draft and are covered below.

## Stage 4 tasks 5–7 closeout

### Task 5: Cloudflare Radar

Radar polling now runs on a dedicated Celery queue and worker. It requests target-location aggregates only, retains hashed response history, and uses 15-minute buckets. The latest successful real run returned:

```text
Task vulnwatch.ingest_live_radar[da760cd2-0a7e-44c0-a167-9be03ebe9ec8] succeeded in 13.611102658000164s: {'requests': 4, 'buckets': 2, 'observations_new': 10, 'observations_changed': 0, 'observations_unchanged': 0, 'source_records_new': 4, 'source_records_changed': 0, 'source_records_unchanged': 0, 'signals_created': 0}
```

Radar reported successful HTTP 200 responses from both target endpoints. A second queued task found no new buckets:

```text
Task vulnwatch.ingest_live_radar[c3a0aea8-87b1-49df-bc1d-82042ac33137] succeeded in 1.1481961230001616s: {'requests': 0, 'buckets': 0, 'observations_new': 0, 'observations_changed': 0, 'observations_unchanged': 0, 'source_records_new': 0, 'source_records_changed': 0, 'source_records_unchanged': 0, 'signals_created': 0}
```

### Task 6: URLhaus and ThreatFox

The real abuse.ch task fetches up to 1,000 URLhaus records and a bounded one-day ThreatFox response. Its first final run and immediate repeat were:

```text
Task vulnwatch.ingest_live_abusech[a307de35-0dfc-48b6-b766-17e0e2d3f232] succeeded in 41.66516861400032s: {'urlhaus_fetched': 1000, 'urlhaus_new': 86, 'urlhaus_changed': 0, 'urlhaus_unchanged': 914, 'threatfox_fetched': 2377, 'threatfox_new': 9, 'threatfox_changed': 3, 'threatfox_unchanged': 2365, 'signals_created': 95, 'urlhaus_error': None, 'threatfox_error': None}
Task vulnwatch.ingest_live_abusech[4b80cb7e-373d-4a1e-94ba-0a8829f3a763] succeeded in 29.165662874999725s: {'urlhaus_fetched': 1000, 'urlhaus_new': 0, 'urlhaus_changed': 0, 'urlhaus_unchanged': 1000, 'threatfox_fetched': 2377, 'threatfox_new': 0, 'threatfox_changed': 0, 'threatfox_unchanged': 2377, 'signals_created': 0, 'urlhaus_error': None, 'threatfox_error': None}
Task vulnwatch.ingest_live_abusech[d2e7c534-b72c-49c7-943f-26263083bc7b] succeeded in 19.31284122999932s: {'urlhaus_fetched': 1000, 'urlhaus_new': 0, 'urlhaus_changed': 0, 'urlhaus_unchanged': 1000, 'threatfox_fetched': 2377, 'threatfox_new': 0, 'threatfox_changed': 0, 'threatfox_unchanged': 2377, 'signals_created': 0, 'urlhaus_error': None, 'threatfox_error': None}
```

The repeats inserted no additional source versions or signals. Cloudflare and abuse.ch credentials were present (`yes` for each); their values were not printed. URLhaus and ThreatFox use separate source calls within the abuse.ch task; sanitized generic signals and official source links are public, while raw indicator values stay internal. ThreatFox host-country metadata is discarded.

### Task 7: scheduling, source health and retention

Beat dispatched the configured abuse.ch task, and the worker startup logs showed separate `live_radar` and `live_abusech` queues. Schedule tests assert Radar at 900 seconds and abuse.ch at 300 seconds. The exact recent Beat lines were:

```text
beat-1  | [2026-12-09 23:11:13,752: INFO/MainProcess] Scheduler: Sending due task ingest-live-abusech-configured-interval (vulnwatch.ingest_live_abusech)
```

Final live-source database query and output (timestamps are UTC):

```sql
SELECT source, state, last_attempt_at, last_success_at, source_last_updated_at
FROM source_health
WHERE source IN ('cloudflare_radar', 'abusech', 'demo_radar', 'demo_signals')
ORDER BY source;
```

```text
{'source': 'abusech', 'state': 'live', 'last_attempt_at': datetime.datetime(2026, 12, 9, 23, 12, 15, 475892, tzinfo=datetime.timezone.utc), 'last_success_at': datetime.datetime(2026, 12, 9, 23, 12, 15, 475892, tzinfo=datetime.timezone.utc), 'source_last_updated_at': datetime.datetime(2026, 12, 9, 23, 10, 34, tzinfo=datetime.timezone.utc)}
{'source': 'cloudflare_radar', 'state': 'delayed', 'last_attempt_at': datetime.datetime(2026, 12, 9, 23, 10, 53, 410018, tzinfo=datetime.timezone.utc), 'last_success_at': datetime.datetime(2026, 12, 9, 23, 10, 53, 410018, tzinfo=datetime.timezone.utc), 'source_last_updated_at': datetime.datetime(2026, 12, 9, 21, 30, tzinfo=datetime.timezone.utc)}
{'source': 'demo_radar', 'state': 'offline', 'last_attempt_at': None, 'last_success_at': None, 'source_last_updated_at': None}
{'source': 'demo_signals', 'state': 'offline', 'last_attempt_at': None, 'last_success_at': None, 'source_last_updated_at': None}
```

The corresponding `GET /api/v1/live/sources` response returned `demo_data: false`; its source labels were `abusech=live`, `cloudflare_radar=delayed`, and both demo sources `Not checked yet`. Radar's source-reported published time is behind its fetch time, so it is shown Delayed. The stale demo health rows were reset after the demo-mode check; raw demo observations and signals both counted zero after cleanup.

Retention query counts before the prune were:

```text
observations_older_30d 0
signals_older_14d 0
demo_rows (0, 0)
```

The task call returned ID `f010f05c-43e1-4a61-b3dd-87dfb3b3267e`; the worker result and after-query were:

```text
Task vulnwatch.prune_live_data[f010f05c-43e1-4a61-b3dd-87dfb3b3267e] succeeded in 4.373283354000705s: (0, 0)
observations_older_30d 0
signals_older_14d 0
demo_rows 0
```

### Real HTTP latency

The measurement used a warm-up then 100 real HTTP requests per route against `http://localhost:8000`, spaced to remain under the public per-client quota. Every request returned 200. Client-side results, verbatim:

```json
{"case": "GET /api/v1/live/sources", "requests": 100, "statuses": {"200": 100}, "p50_ms": 41.16, "p95_ms": 202.94, "min_ms": 18.29, "max_ms": 2621.85}
{"case": "GET /api/v1/live/hotspots?window=1h", "requests": 100, "statuses": {"200": 100}, "p50_ms": 39.97, "p95_ms": 478.04, "min_ms": 17.7, "max_ms": 12926.81}
{"case": "GET /api/v1/live/hotspots/DE?window=1h", "requests": 100, "statuses": {"200": 100}, "p50_ms": 64.56, "p95_ms": 526.48, "min_ms": 21.23, "max_ms": 6193.16}
{"case": "GET /api/v1/live/signals?limit=10", "requests": 100, "statuses": {"200": 100}, "p50_ms": 37.07, "p95_ms": 308.08, "min_ms": 18.3, "max_ms": 2190.47}
```

Country detail is the sole measured p95 above the 500 ms goal (526.48 ms). The remaining p95 values are below 500 ms. Individual outliers are retained above rather than omitted.

### Frontend browser and build verification

Playwright Chromium ran against the running Compose frontend/API with real data required. It captured `live-{375,768,1280}.png` and `live-detail-{375,768,1280}.png`. Keyboard selection, Escape dismissal, and focus visibility passed. Axe ran with color contrast enabled on both overview and selected-country states:

```text
AXE live-375: {"violations":0,"details":[]}
AXE live-detail-375: {"violations":0,"details":[]}
AXE live-768: {"violations":0,"details":[]}
AXE live-detail-768: {"violations":0,"details":[]}
AXE live-1280: {"violations":0,"details":[]}
AXE live-detail-1280: {"violations":0,"details":[]}
3 passed (2.3m)
```

The Compose Playwright image was not cached and its large image pull stalled; the spec was run with the installed Windows Playwright Chromium against the same Compose stack instead. The first attempt also encountered temporary Next.js `ENOMEM` errors while the container was compiling. After stopping nonessential workers and allowing the route to compile, the complete real-data run passed.

The Windows demo controls were also exercised. Raw command messages:

```text
LIVE_DEMO enabled; .env values were not displayed.
"demo_data":true
LIVE_DEMO disabled; .env values were not displayed.
```

After the disable command, `live_demo --clear` reset demo source-health timestamps and removed demo rows. The final real-mode response returned `"demo_data":false`.

Final code checks:

```text
backend: 104 passed, 1 Starlette/httpx deprecation warning, 274.44s
ruff check .: All checks passed!
mypy app: Success: no issues found in 57 source files
frontend npm run typecheck: exit 0
frontend npm run lint: ✔ No ESLint warnings or errors
frontend npm test: Test Files 10 passed (10); Tests 23 passed (23)
frontend npm run build with HTTP_PROXY/HTTPS_PROXY/ALL_PROXY set to 127.0.0.1:9: exit 0; optimized build compiled and all 7 static pages generated without network access
```

```text
✓ Compiled successfully in 3.5s
✓ Generating static pages (7/7)
○ (Static) prerendered as static content
ƒ (Dynamic) server-rendered on demand
```

The Task 7 changes add independent Radar and abuse.ch queues, scheduled wrappers, runtime demo-mode guarding, task registration tests, updated API/schema/product/operations docs, and real-data E2E coverage. No secret value, raw indicator, origin country, victim IP or exploit details were added to this report.

## Review item 1: canonical files and last-failure history

Tracked design/instruction file inventory (`git ls-files | Select-String -Pattern '(?i)(^|/)(DESIGN|AGENTS)\.md$'`):

```text
AGENTS.md
DESIGN.md
```

There is no tracked `docs/AGENTS.md` or `docs/DESIGN.md`; consequently there was no duplicate content to merge or copy to delete. Report references now point to the root `DESIGN.md`.

The requested last-failure schema is already present in migration `0007_source_health_last_failure` (commit `52d2c9d`), so no duplicate migration was added. `source_health.last_failure_at` and `last_failure_reason` are nullable. The shared ingester writes them for every failed attempt using only an HTTP status or exception class and does not clear them on a successful retry. The Sources page displays “Last failure” only for timestamps in the preceding seven days.

Existing coverage is in `backend/tests/test_initial_migration.py` (upgrade/downgrade column assertions), `backend/tests/test_ingestion_kev.py` (403, 429 and 503 failures followed by success), `backend/tests/test_meta_api.py` (API serialization), and `frontend/app/sources/page.test.tsx` (visible within seven days, hidden after seven days). These focused tests were rerun for this review.

Focused test output:

```text
backend: 9 passed, 1 StarletteDeprecationWarning in 17.41s
frontend: Test Files 1 passed (1); Tests 2 passed (2)
```

## Review item 2: bounded Radar 24-hour backfill

Before the backfill, the aligned coverage check found 59 complete layer pairs in the rolling 24-hour window. The Radar ingester now checks current source-record bucket IDs by layer, fills missing pairs oldest first, and skips complete pairs. The configured bound remains 96 buckets per run; every fetched bucket has two requests paced one second apart.

`make ingest-live-radar-smoke` could not run in this PowerShell environment because GNU Make is not installed (`make : The term 'make' is not recognized...`). I ran the Make target's exact command directly instead:

```text
docker compose exec -T api python -m app.ingestion.radar_smoke
{"buckets": 36, "observations_changed": 0, "observations_new": 320, "observations_unchanged": 0, "requests": 72, "signals_created": 39, "source_records_changed": 0, "source_records_new": 72, "source_records_unchanged": 0}
```

The post-run aligned-bucket query found no missing bucket in the 24-hour window. Query output for the complete pairs (the query window was evaluated at 08:06 UTC, so the oldest aligned bucket is just outside the exact rolling 24-hour boundary):

```text
 complete_bucket_pairs_last_24h |    oldest_complete     |       newest_complete
--------------------------------+------------------------+------------------------
                             95 | 2026-12-09 08:15:00+00 | 2026-12-10 07:45:00+00
(1 row)

 bucket
--------
(0 rows)
```

The smoke command fetched 36 absent bucket pairs and stored 72 layer responses. The current database now contains this many observations by layer:

```text
    attack_type    | buckets | observations
-------------------+---------+--------------
 application_layer |     126 |          630
 network_layer     |     124 |          620
(2 rows)
```

Observation counts by layer and target country:

```text
    attack_type    | target_country | observations
-------------------+----------------+--------------
 application_layer | CA             |          126
 application_layer | CW             |            8
 application_layer | DE             |            7
 application_layer | FR             |            8
 application_layer | GB             |          126
 application_layer | HK             |            4
 application_layer | IL             |           99
 application_layer | MY             |          126
 application_layer | US             |          126
 network_layer     | BG             |            9
 network_layer     | BR             |           48
 network_layer     | CA             |            2
 network_layer     | CN             |          113
 network_layer     | CY             |           15
 network_layer     | DE             |            7
 network_layer     | ES             |            6
 network_layer     | FI             |            7
 network_layer     | GB             |            4
 network_layer     | GE             |            4
 network_layer     | GT             |           12
 network_layer     | HK             |          124
 network_layer     | IN             |            8
 network_layer     | JP             |            1
 network_layer     | KR             |            9
 network_layer     | MY             |            4
 network_layer     | PH             |           48
 network_layer     | SE             |            4
 network_layer     | SG             |            4
 network_layer     | TW             |           62
 network_layer     | US             |          124
 network_layer     | VN             |            5
(31 rows)
```

The cumulative Radar `traffic_change` signal count after the run is 120, up from 81 before it. This run created 39 signals. The rule is an absolute difference of at least 5 percentage points in a country's share between adjacent buckets; it is not a relative 5% change. Changes below that threshold intentionally create no signal. Cloudflare documents a 1,200 request per five-minute global limit; the 72-request run at one request per second stayed below that limit.

Focused verification after the backfill:

```text
All checks passed!
..                                                                       [100%]
2 passed in 4.76s
```

## Review item 3: Radar data freshness

The freshness measure is `source_record.fetched_at - payload.result.meta.lastUpdated` for each current Radar layer response. The query read only the source-published timestamp metadata, not the API token or request headers:

```text
 samples |     min_lag     |     p50_lag     |     p95_lag     |     max_lag
---------+-----------------+-----------------+-----------------+-----------------
     280 | 01:12:42.132338 | 01:42:41.092894 | 01:57:41.092894 | 02:12:42.403169
(1 row)
```

I set `max_data_age_seconds` to 10,800 (3 hours), above the observed maximum of 2h 13m by about 48 minutes. The former 1,800-second value incorrectly classified normal Radar publication lag as delayed. Reversible migration `0009_radar_data_age` updates the stored allowance and recalculates Radar's state under the new threshold; downgrade restores 1,800 seconds and the former state rule. It follows the existing `0008_nullable_source_record_cve` migration.

The real source health row after the migration:

```text
      source      | state | max_data_age_seconds | source_last_updated_at |        last_success_at
------------------+-------+----------------------+------------------------+-------------------------------
 cloudflare_radar | live  |                10800 | 2026-12-10 06:30:00+00 | 2026-12-10 08:06:17.132579+00
(1 row)
```

The newest current source record separately reported:

```text
          fetched_at           |    data_published
-------------------------------+----------------------
 2026-12-10 08:06:17.132579+00 | 2026-12-10T06:15:00Z
(1 row)
```

`GET /api/v1/meta/sources` continues to return `data_published_at`; the Sources page now places `Data up to HH:MM UTC` next to the state and also retains the full `Data published` timestamp below. The real API response excerpt confirmed `state: live`, `data_published_at: 2026-12-10T06:30:00Z`, and `age_seconds: 411` at the check time. The post-migration bounded smoke command returned zero buckets and zero requests because the current window was already complete.

Verification output:

```text
All checks passed!
1 passed in 9.25s
Test Files 1 passed (1)
Tests 2 passed (2)
```

## Review item 4: live endpoint latency

I captured the PostgreSQL plans for the endpoint queries before adding Redis response caching. The tables were small for this local run, so the hotspot aggregate scanned 790 rows in 0.833 ms and the US aggregate used the country/bucket index in 1.004 ms. The most expensive query selected the latest five US signals: PostgreSQL used the observed-time index, read 2,808 recent rows, removed 2,781 by country/source, then did a top-N sort; execution took 95.540 ms. No database index was added because the HTTP measurements below showed the short-lived response cache brought the route p95 far below the requested target.

Before caching, `EXPLAIN (ANALYZE, BUFFERS)` output for the observation queries:

```text
Seq Scan on attack_observation (actual time=0.130..0.554 rows=790 loops=1)
  Filter: ((source <> ALL ('{demo_radar,demo_signals}'::text[])) AND (bucket_start <= now()) AND (bucket_start >= (now() - '24:00:00'::interval)))
  Rows Removed by Filter: 460
  Buffers: shared hit=21
Planning Time: 5.396 ms
Execution Time: 0.833 ms

Bitmap Heap Scan on attack_observation (actual time=0.463..0.563 rows=158 loops=1)
  Recheck Cond: ((target_country = 'US'::bpchar) AND (bucket_start >= (now() - '24:00:00'::interval)) AND (bucket_start <= now()))
  Filter: (source <> ALL ('{demo_radar,demo_signals}'::text[]))
  Heap Blocks: exact=17
  Buffers: shared hit=19
  -> Bitmap Index Scan on ix_attack_observation_country_bucket (actual time=0.228..0.229 rows=158 loops=1)
       Index Cond: ((target_country = 'US'::bpchar) AND (bucket_start >= (now() - '24:00:00'::interval)) AND (bucket_start <= now()))
Planning Time: 2.270 ms
Execution Time: 1.004 ms
```

Before caching, `EXPLAIN (ANALYZE, BUFFERS)` for the selected-country latest-signals query:

```text
Limit (actual time=95.257..95.261 rows=5 loops=1)
  Buffers: shared hit=6 read=136
  -> Sort (actual time=95.199..95.201 rows=5 loops=1)
       Sort Key: observed_at DESC, id DESC
       Sort Method: top-N heapsort Memory: 27kB
       -> Bitmap Heap Scan on live_signal (actual time=53.983..94.217 rows=27 loops=1)
            Recheck Cond: (observed_at >= (now() - '24:00:00'::interval))
            Filter: ((source <> ALL ('{demo_radar,demo_signals}'::text[])) AND (target_country = 'US'::bpchar))
            Rows Removed by Filter: 2781
            Heap Blocks: exact=118
            -> Bitmap Index Scan on ix_live_signal_observed_id (actual time=18.220..18.221 rows=2808 loops=1)
                 Index Cond: (observed_at >= (now() - '24:00:00'::interval))
Planning Time: 15.359 ms
Execution Time: 95.540 ms
```

Before caching, `EXPLAIN (ANALYZE, BUFFERS)` for source health:

```text
Index Scan using pk_source_health on source_health (actual time=0.059..0.090 rows=4 loops=1)
  Filter: (family = 'live'::text)
  Rows Removed by Filter: 5
  Buffers: shared hit=8
Planning Time: 1.493 ms
Execution Time: 0.136 ms
```

I added a 30-second Redis cache for `/api/v1/live/hotspots?window=…`, `/api/v1/live/hotspots/{country}?window=…`, and `/api/v1/live/sources`. Cache keys include window, country and real/demo mode. Successful source ingestion and each enabled demo write clear cached responses. Cache read/write errors fall through to PostgreSQL, and the normal 120-request-per-minute API rate limit still applies.

Warm-up plus 100 HTTP requests per endpoint against the Compose API, with 520 ms between requests, returned:

| Endpoint | Before p50 / p95 / max (ms) | After p50 / p95 / max (ms) |
|---|---:|---:|
| `/live/hotspots?window=24h` | 30.77 / 108.00 / 777.77 | 8.70 / 16.10 / 33.89 |
| `/live/hotspots/US?window=24h` | 21.49 / 44.16 / 91.94 | 8.33 / 14.08 / 44.69 |
| `/live/sources` | 11.40 / 25.13 / 503.80 | 8.46 / 19.36 / 162.24 |

Each series had 100 responses with HTTP 200. All p95 values are below 300 ms, and worst observed response time is below 500 ms. No additional index was justified by the plan and measured route results.

Focused verification:

```text
All checks passed!
16 passed, 1 warning in 9.50s
Success: no issues found in 3 source files
```

## Review item 5: live data retention boundaries

The existing daily retention task deletes observations only when `bucket_start < now - 30 days` and signals only when `observed_at < now - 14 days`. I expanded the fixture to cover 29, 30 and 31 days for both real and demo observation sources, and 13, 14 and 15 days for real and demo signal sources. Rows exactly on the cutoff remain because the delete comparison is strictly less-than.

Focused verification output:

```text
All checks passed!
.                                                                        [100%]
1 passed in 3.82s
```

The test asserts the task reports exactly 2 expired observations and 2 expired signals, then verifies the remaining rows include the exact 30-day and 14-day boundaries and both real and demo sources.

## Review item 6: live smoke and IOC leak coverage

GNU Make is unavailable in this PowerShell environment, so the two Make target commands were executed directly through Compose. Radar's first attempt returned a source HTTP 400 on one 15-minute bucket:

```text
Ingestion fetch failed for cloudflare_radar (HTTP 400)
{"error": "SourceFetchError"}
```

A targeted metadata-only request identified Cloudflare error code 2001 (`String cannot represent value: inf`). The ingestion now stores such raw responses as non-current history, does not turn them into zero observations, skips only the affected bucket, continues the bounded run, and retries the gap later. The rerun completed:

```text
{"buckets": 34, "buckets_with_invalid_values": 0, "observations_changed": 0, "observations_new": 320, "observations_unchanged": 0, "requests": 68, "signals_created": 30, "source_error_records": 0, "source_records_changed": 0, "source_records_new": 68, "source_records_unchanged": 0}
```

The abuse.ch smoke completed with counts only:

```text
{"signals_created": 3125, "threatfox_changed": 48, "threatfox_error": null, "threatfox_fetched": 2448, "threatfox_new": 2125, "threatfox_unchanged": 275, "urlhaus_changed": 0, "urlhaus_error": null, "urlhaus_fetched": 1000, "urlhaus_new": 1000, "urlhaus_unchanged": 0}
```

No source payload, indicator or key was printed. Post-run health and row counts:

```text
      source      | state | last_http_status | last_error
------------------+-------+------------------+------------
 abusech          | live  |              200 |
 cloudflare_radar | live  |              200 |
(2 rows)

      source      | observations
------------------+--------------
 cloudflare_radar |         1570
(1 row)

      source      | signals
------------------+---------
 abusech          |   24415
 cloudflare_radar |     150
(2 rows)
```

The recorded-fixture leak test exercises every live REST route (`/sources`, `/hotspots`, `/hotspots/{country}`, `/signals`) and the SSE stream. It walks all displayed strings and rejects URLs, IP addresses, domains and long hashes outside the approved attribution and source-reference fields. Focused verification after the Radar error handling change:

```text
All checks passed!
30 passed, 1 warning in 12.61s
Success: no issues found in 6 source files
```

## Review item 7: live layout and pending CVE feed behavior

The Live page now keeps the source and target cards at their natural height in a sticky right column, removes the empty targets card, puts the observation selector in the map header, capitalizes source state labels, and explains that the map and target ranking are Cloudflare Radar data. Abuse.ch signals are not attached to country map details. Per-layer percentages name their own denominator, and country/signal rows put the sentence first and UTC/source attribution on the next line. The footer has a brand line and five content columns.

The feed clamps title and excerpt to two lines, avoids repeating the title in the excerpt, and puts the updated time and source-count sentence on separate metadata lines. Active reviewed GHSA summaries fill missing CVE title/description and carry `details_source`; the default feed includes those usable summaries. CVEs with neither NVD text nor an active reviewed GHSA summary appear only when `include_pending=true`, with the existing plain pending title, NVD-fetching description and “No score yet” fallback. The CVE page labels the advisory source when it supplies the details. These display-only fallbacks do not affect status decisions.

Raw database count before/after comparison for the current 24,140 CVEs:

```text
 previous_default_visible | new_default_visible | newly_visible_from_ghsa | pending_toggle_only
--------------------------+---------------------+-------------------------+---------------------
                    11652 |               12282 |                     630 |               11858
(1 row)
```

The query compared the previous title/description/CVSS visibility predicate with title/description or a current, non-withdrawn, reviewed GHSA summary. The pending-only count is the exact textless set available through the toggle.

Focused verification on this change:

```text
19 passed, 1 warning in 10.21s
All checks passed!
Success: no issues found in 3 source files
Test Files  11 passed (11)
Tests  25 passed (25)
> tsc --noEmit && tsc --project tsconfig.e2e.json --noEmit
✔ No ESLint warnings or errors
```

## Review item 8: full committed-tree verification

The full backend suite, Ruff, mypy, frontend unit tests, TypeScript checks and lint ran against commit `7077240` plus the mobile E2E wait adjustment below. The summary lines were:

```text
================== 111 passed, 1 warning in 116.01s (0:01:56) ==================
All checks passed!
Success: no issues found in 57 source files
Test Files  11 passed (11)
Tests  25 passed (25)
> tsc --noEmit && tsc --project tsconfig.e2e.json --noEmit
✔ No ESLint warnings or errors
```

The first full browser run exposed two test timing/mode issues: the mobile feed was still loading when the default five-second assertion expired, and Live was checked without enabling its real-source assertions. The feed assertion now allows 30 seconds, matching the page-load checks. The complete suite was rerun with `PLAYWRIGHT_REQUIRE_REAL=true` against the running Compose app:

```text
Running 15 tests using 1 worker
AXE live-375: {"violations":0,"details":[]}
AXE live-detail-375: {"violations":0,"details":[]}
AXE live-768: {"violations":0,"details":[]}
AXE live-detail-768: {"violations":0,"details":[]}
AXE live-1280: {"violations":0,"details":[]}
AXE live-detail-1280: {"violations":0,"details":[]}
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
15 passed (2.5m)
```

Each page/viewport has keyboard navigation and visible-focus checks. Live also checks keyboard map selection and the selected-country detail state. Axe ran with color contrast enabled and reported zero violations in every tested state.

The offline production build ran in a Docker container with `--network none` (Compose `run` rejected its `--network` option, so the equivalent direct container command was used):

```text
✓ Compiled successfully in 60s
Linting and checking validity of types ...
✓ Generating static pages (7/7)
Route (app)
┌ ○ /
├ ○ /_not-found
├ ○ /changelog
├ ƒ /cve/[id]
├ ○ /live
└ ○ /sources
```

The reproducible E2E feed wait adjustment is in `frontend/e2e/stage3.spec.ts`. The five requested viewport-crop screenshots are generated separately under `docs/screenshots/` and are recorded under review item 9 after capture.

## Review item 9: requested real-data viewport crops

The screenshots below are viewport crops, not full-page captures. The Playwright capture test confirmed the demo ribbon was absent, demo-only source rows were hidden, and the Live map used stored Cloudflare Radar observations. The Live top screenshot selects a 24-hour window so actual observations are visible; the details screenshot has a selected US point.

| View | File | Dimensions |
|---|---|---:|
| Live, selected country | `docs/screenshots/live-1280x900-country-selected.png` | 1280 × 900 |
| Live, top of page | `docs/screenshots/live-375x812-top.png` | 375 × 812 |
| Live, details open | `docs/screenshots/live-375x812-details-open.png` | 375 × 812 |
| Feed, top of page | `docs/screenshots/feed-375x812-top.png` | 375 × 812 |
| Sources | `docs/screenshots/sources-1280x900.png` | 1280 × 900 |

Screenshot QA revealed that the two layer labels in the mobile country detail could overlap. At widths up to 600px they now stack vertically, with a Playwright geometry assertion covering the label, percentage and bar positions. The Live source-health list hides demo-only source rows while demo mode is off.

The screenshot capture test passed:

```text
ok 1 e2e\\review-screenshots.spec.ts:7:5 › capture requested real-data viewport crops (50.4s)
1 passed (1.0m)
```

After these final responsive changes, the full browser suite was rerun by itself against the Compose app with real-source assertions enabled:

```text
15 passed (3.6m)
```

All 18 axe page/state checks again reported `{"violations":0,"details":[]}` with color contrast enabled. Frontend Vitest reported 25 passing tests; TypeScript checks and lint passed. The source feed workers were stopped after capture as requested, so displayed source freshness advances normally and may become delayed/offline until those services are started again.

Final offline production build after the responsive changes, with Docker networking disabled and the Compose stack stopped to avoid sharing `.next` with the dev server:

```text
✓ Compiled successfully in 47s
Linting and checking validity of types ...
✓ Generating static pages (7/7)
├ ○ /_not-found
├ ○ /changelog
├ ƒ /cve/[id]
├ ○ /live
└ ○ /sources
```

## Follow-up: abuse.ch signal summaries and NVD text backfill (2026-12-11)

### Abuse.ch signal conversion

The conversion ran in migration `0010_abusech_signal_summaries`; the reversible archive retains the replaced rows. Captured conversion output:

```text
archived_rows=24415
abusech_summary_signals=22
  c2=5
  malware=14
  other=3
cloudflare_radar=150
```

The API leak test passed in the 13-test focused live suite. The two source-filter chips and ordering are documented in the Stage 4 commit `f783b37`.

The country detail latest-signals query used `ix_live_signal_observed_id` before and after the conversion; measured execution was 0.104 ms before and 0.818 ms after. No country-specific index was added.

### NVD backfill progress

Migration `0011_enrichment_first_attempt` and the independent `nvd_backfill` worker are committed in `db7c3ee`. The dispatcher runs every minute, prioritizes KEV, fixed-version advisories, EPSS, then recency, and shares a runtime-key-aware Redis request limiter with the periodic NVD worker. Key presence was reported as `True`; the value was not printed. Targeted backend tests: 20 passed. Ruff, mypy and Ruff format checks passed.

The local database backfill did not drain during this run. Most recent raw database output captured before Docker Desktop became unresponsive:

```text
SELECT outcome, count(*) FROM enrichment_attempt WHERE source='nvd' GROUP BY outcome ORDER BY outcome;
 outcome | count
---------+-------
 found   |  2644
(1 row)

SELECT count(*) AS textless FROM cve
WHERE coalesce(title,'')='' AND coalesce(description,'')='';
 textless
----------
    11573
(1 row)
```

A later command intended to collect final status distributions, run `reverify-all` and `verify-consistency`, and drain the worker could not complete: Docker Desktop stopped responding to `docker compose ps`, `docker compose stop`, and PostgreSQL `exec` requests. Therefore these values are not final, the remaining textless reasons are not classified, and no final consistency result is claimed. The worker and Beat may need Docker Desktop restarted before continuing; the periodic dispatcher must also have the default `worker` service running.

### Radar timestamp and coverage copy

For Radar, `source_health.last_success_at` (exposed as `last_updated`) is the successful VulnWatch fetch time. `source_health.source_last_updated_at` (exposed as `data_published_at`) comes from the source response field `result.meta.lastUpdated`. “Data up to” now displays `data_published_at` on both Sources and Live pages; `/meta/sources` already returned the same value. One captured database query showed the health value and maximum stored Radar `meta.lastUpdated` both at `2026-12-10 15:30:00+00`; the latest observation time is a separate `attack_observation.observed_at` value.

The Live map note now states that Radar reports only its top target locations, so the map does not imply every country is represented. The frontend component test was added, but local and Compose Vitest runs stalled while the host/Compose stack was unresponsive; no passing result is claimed for that new test. Full follow-up validation and a clean working tree were not obtained.
