# VulnWatch Stage 1 Report

## Delivered

- Docker Compose services for PostgreSQL 16, Redis 7, FastAPI, Celery worker, Celery Beat and Next.js, with PostgreSQL and Redis health checks and a named PostgreSQL volume.
- PostgreSQL schema for CVEs, source records, verification events and source health, with constraints, indexes, full-text search and append-only verification history.
- Idempotent CISA KEV and NVD API 2.0 ingestion with recorded-response tests, SHA-256 source hashes, retry/backoff, rate pacing, source health updates and NVD incremental windows.
- Deterministic verification rules R1–R5, confidence scoring from environment weights and first-evaluation `no_match` events.
- Public feed, search, CVE detail, source-record and verification-event endpoints with documented error envelopes, cursor pagination and rate-limit headers.
- Celery tasks that run verification for changed CVEs; KEV is scheduled every 6 hours and NVD every 30 minutes.
- Monochrome Next.js feed and CVE pages with the design tokens, status shapes and labels, filters, evidence trail, responsive layout, keyboard focus and reduced-motion support.
- Fixture seed command; first run changed four source records and the second run changed zero.

## Skipped by Stage 1 scope

- Live threat observations or maps.
- Watchlists, alerts, accounts and authentication.
- Community sources and discussion.
- AI summaries.

## Deviations and implementation decisions

- The API documentation mentions a per-client quota but gives no number. Stage 1 uses the user-selected quota of 120 requests per minute and returns the documented limit, remaining, reset and retry headers.
- `FRONTEND_ORIGIN` was added to `.env.example` and Compose so the browser feed can call the public API through a narrowly configured CORS origin.
- Integration tests create a disposable PostgreSQL database for the test session. This keeps tests isolated from fixture seeds and preserves append-only verification events.
- The fixture seed uses the real ingestion parsers through a local mock HTTP transport; tests and seed do not call live data endpoints.
- NVD initial sync uses 119-day windows to stay within the source's 120-day limit, with a two-minute overlap for incremental sync.
- A final API contract review added the documented standalone `/search` and `/cves/{id}/sources` routes alongside the initially enumerated Stage 1 routes.

## Validation

- Backend: 28 tests passed; Ruff and mypy passed.
- Frontend: ESLint, TypeScript check and optimized Next.js production build passed.
- Frontend production dependency audit: zero vulnerabilities.
- Compose: all six services started; PostgreSQL and Redis became healthy; `/api/v1/health`, `/api/v1/cves` and the homepage returned HTTP 200. The feed response included the 120-request quota headers and the configured CORS origin.
- Fixture seed: repeated runs produced no source-record changes on the second run.

## Open questions and limits

- KEV and NVD polling intervals and source mappings should be reviewed against operational needs before a production deployment.
- The API rate limiter uses Redis when available and falls back to process-local counters during Redis errors; quotas are therefore not shared across API replicas during a Redis outage.
- Automated tests use recorded JSON fixtures only. A live ingestion run was not part of verification, so source availability and current payload compatibility remain operational checks.
- The public API currently returns cursor pages without a total count, as specified in the API contract.
- The API and frontend libraries emit a Starlette `TestClient`/httpx deprecation warning and a Next.js `next lint` deprecation notice; checks still pass.
