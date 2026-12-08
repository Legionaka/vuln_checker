# Stage 4 UI Review Closeout

## Scope and outcome

This report closes the supplied Stage 4 review for items 0–12. It records the production-build checks and changes to typography, the feed, CVE evidence, dates, changelog, source links, live layout, navigation and screenshots. The separate Stage 4 tasks 5–7 prompt is not present in the repository or this review attachment, so work beyond the supplied review scope is not claimed here.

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
- docs/DATA_SOURCES.md, docs/DESIGN.md and docs/USER_STORIES.md: document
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

Refs: docs/DESIGN.md "Live map", docs/DATA_SOURCES.md "Live sources" and "Live map geography", docs/USER_STORIES.md "Live threats"
Tests: backend pytest 92 passed (one Starlette/httpx deprecation warning); Ruff and mypy clean; frontend typecheck clean, lint clean, 16 unit tests passed; Playwright Chromium 3 passed with zero axe violations at all widths; offline production build passed
```

## Deviations and remaining scope

- The KEV error's original cause is not recoverable from the retained logs; the report gives the successful retry and current healthy state without inferring an outage cause.
- The supplied review asks to continue with Stage 4 tasks 5–7, but their task definitions are not included in the provided review text. No additional Stage 4 implementation is represented as completed here.
