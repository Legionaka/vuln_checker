# VulnWatch Stage 2 Report

## Built

- Added GHSA, OSV.dev and EPSS ingestion using the source terms and attributions recorded in `docs/DATA_SOURCES.md`.
- Added migration 0002 advisory and score-family storage, then migration 0003 for constrained verification-event reasons. Both migrations have downgrade coverage; the migration test passed.
- Updated deterministic verification to recompute status, confidence and source count when evidence changes. Explicit withdrawals can raise or lower status; incomplete fetches, missing records, empty responses and outages do not retract evidence.
- Added API product, vendor and minimum EPSS filters; advisory details and source attribution; and reasoned status events. The CVE page now lists affected products, fixes, advisories and source attribution, and explains downgrades in the same verification history.
- Scheduled GHSA every 30 minutes, OSV hourly and EPSS daily. EPSS updates scores on CVE rows and does not create per-CVE source records.

## Live smoke run

Ran the manual `make ingest-live-smoke` command's Docker Compose action on 2026-11-29. The host did not have GNU Make installed, so the equivalent command `docker compose exec -T api python -m app.ingestion.live_smoke` was used.

| Source | Fetched | New | Changed | Unchanged | CVEs created | Result |
|---|---:|---:|---:|---:|---:|---|
| CISA KEV | 1,808 | 1,808 | 0 | 0 | 1,808 | HTTP 200; no error |
| NVD, last 24 hours | 125 | 117 | 0 | 8 | 117 | HTTP 200; no error |

The resulting `source_health` rows reported KEV family `kev`, delayed state, 21,600-second poll interval, last HTTP status 200 and zero failures; NVD family `cve-record`, live state, 1,800-second interval, HTTP 200 and zero failures. The KEV feed was reachable, but its source data timestamp classified it as delayed.

## Verification

- Backend: 49 tests passed; Ruff passed; mypy passed.
- Frontend: TypeScript passed; ESLint passed; production Next.js build passed.
- Live smoke: both KEV and NVD completed successfully as summarized above.

## Skipped by scope

Live threats, watchlists, alerts, accounts, community sources, vendor feeds and AI summaries remain unbuilt. Vendor-family rule behavior is implemented and fixture-tested, but no vendor feed was added. No LLM is involved in status decisions.

## Deviations and open questions

- The live-smoke make target could not be invoked by name on this Windows host because GNU Make is not installed; its Docker Compose command was run directly. No product or API behavior changed for this reason.
- Frontend TypeScript and ESLint checks pass. The production build succeeded once, but a later repeat intermittently failed while parsing a Google Fonts response in `next/font`; this is an external font-loader issue and should be rechecked in the deployment build environment.
- OSV records can carry different upstream licences; the implementation excludes the restricted Chainguard/Wolfi ecosystems and shows OSV attribution with the source metadata caveat documented in `docs/DATA_SOURCES.md`.
- FIRST's terms limit EPSS use to vulnerability disclosure, incident response or preventative cybersecurity. Confirm the intended deployment purpose remains within those terms before any broader use.
- No known implementation questions remain for the Stage 2 scope beyond confirming the intermittent Google Fonts build behavior in the deployment environment.
