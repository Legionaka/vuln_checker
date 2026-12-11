# VulnWatch operations

This guide covers the Stage 3 self-hosted Compose deployment. Run commands from the repository root. Docker Compose reads `.env`; start from `.env.example` and replace development credentials before exposing services.

## Start and stop

Copy `.env.example` to `.env`, review the database password, public API URLs, frontend origin and optional source credentials, then start the stack:

```sh
make up
make migrate
# Optional, disposable development database only:
make seed ALLOW_FIXTURE_SEED=1
```

The stack exposes the web app on port 3000, the API on port 8000, PostgreSQL on 5432 and Redis on 6379. PostgreSQL data is held in the `postgres_data` named volume. `make down` stops containers and preserves that volume. To remove it, use `docker compose down --volumes`; this permanently deletes the local database.

On Windows PowerShell, use `./dev.ps1 -Task up`, then `migrate`. Fixture seeding is blocked unless explicitly allowed with `./dev.ps1 -Task seed -AllowFixtureSeed`; only use that switch for a disposable development database. `make seed` likewise requires `ALLOW_FIXTURE_SEED=1`. The script also accepts `down`, `test`, `lint`, `status`, `logs`, `enrich-kev`, `reverify-all` and `verify-consistency`.

## Health and logs

Docker health checks wait for PostgreSQL and Redis before starting dependent services. The API health endpoint is `GET /api/v1/health`; it checks both stores and returns HTTP 500 with a generic error if either is unavailable. Check container state and follow service logs with:

```sh
docker compose ps
docker compose logs -f api worker nvd-worker ghsa-worker alias-worker enrichment-worker beat
```

API application logs are JSON lines. HTTP request log entries include the request method, path, status, duration and `request_id`. The response includes `X-Request-ID`; valid incoming IDs use letters, digits, `.`, `_` or `-` and are at most 128 characters. Other values are replaced with a generated ID. Uvicorn access logging is disabled because it emits full URLs. Query strings, request headers and credential values are not logged. Do not add credentials to URLs or log messages.

## Scheduled ingestion and pacing

Celery Beat runs KEV every 6 hours, NVD every 30 minutes, GHSA at `GHSA_POLL_INTERVAL_SECONDS` (default 30 minutes), OSV at `OSV_POLL_INTERVAL_SECONDS` (default 60 minutes), and EPSS at `EPSS_POLL_INTERVAL_SECONDS` (default 24 hours). The source-specific workers isolate NVD, GHSA, OSV alias matching and enrichment work so a slow source does not block the others. Ingestion records source health and avoids changing evidence-based status when a source is missing, empty or offline.

Cloudflare Radar runs on its own `live_radar` queue every `RADAR_POLL_INTERVAL_SECONDS` (default 900 seconds); URLhaus and ThreatFox run on `live_abusech` every `ABUSECH_POLL_INTERVAL_SECONDS` (default 300 seconds). Dedicated `live-radar-worker` and `live-abusech-worker` services prevent either feed from being held behind CVE enrichment or the other live source. Both tasks skip real ingestion while `LIVE_DEMO=true`; the demo writer runs every 30 seconds but writes only when demo mode is enabled. With real feeds enabled, keep `LIVE_DEMO=false` so real and simulated data are never mixed.

The `/api/v1/live/hotspots`, `/api/v1/live/hotspots/{country}` and `/api/v1/live/sources` responses are cached in Redis for 30 seconds. A successful Radar or abuse.ch ingestion, and each enabled demo write, clears the cached live responses. If Redis is unavailable, the API falls through to PostgreSQL; the cache does not hold the endpoint response hostage.

Radar can return HTTP 400 for a bucket whose aggregate contains a non-finite value. The ingester retains that raw response as a non-current `source_record`, skips the affected bucket for that run, continues with later buckets, and retries the gap on a later run. The malformed response is not treated as a zero-value observation.

NVD pacing reads whether `NVD_API_KEY` is configured at task runtime: 5 requests per 30 seconds without a key or 50 with one. `GITHUB_TOKEN`, `CLOUDFLARE_API_TOKEN` and `ABUSECH_AUTH_KEY` are read at task runtime. Keep credentials only in `.env` or the deployment secret manager. Never paste values into issue reports or command output. Source attribution, licence notes, limits and polling guidance are maintained in [DATA_SOURCES.md](DATA_SOURCES.md).

The NVD text backfill dispatcher runs once per minute. It prioritizes KEV CVEs, then current advisories with fixed versions, EPSS score and recency. It sends only CVE lookups to the isolated `nvd_backfill` queue; `nvd-backfill-worker` has concurrency five and cannot delay periodic NVD ingestion. One Redis limiter spaces all NVD requests across both workers and gives a waiting periodic sync the next available slot. The dispatcher admits up to 100 per minute with a key (50 requests per 30 seconds) or 10 per minute without one (6 seconds between requests). Key presence and pacing are read at runtime.

Monitor progress and outcomes without displaying credentials:

```sh
docker compose logs -f beat nvd-backfill-worker
docker compose exec -T db psql -U vulnwatch -d vulnwatch -c \
  "SELECT outcome, count(*) FROM enrichment_attempt WHERE source='nvd' GROUP BY outcome ORDER BY outcome"
```

Restart a stalled backfill by restarting only its worker; Beat continues scheduling eligible work and Redis deduplicates queued CVE IDs:

```sh
docker compose restart nvd-backfill-worker
make nvd-backfill # manually request an immediate dispatcher pass
```

NVD `found` attempts are final. Empty `cveId` responses remain eligible for retry; `not_found` becomes final after at least three attempts over seven days. Error and rate-limit outcomes use exponential backoff. `nvd_vuln_status`, including `Reserved` or `Rejected` when NVD returns it, is stored on the CVE. The latest attempt and first-attempt time are in `enrichment_attempt`.

Manual verification and ingestion maintenance commands are available after the API container is running:

```sh
make ingest-live-smoke  # full KEV fetch and NVD last-24-hours smoke run
make ingest-live-radar-smoke # bounded real Radar run; prints counts only
make ingest-live-abusech-smoke # URLhaus and one-day ThreatFox run; prints counts only
make enrich-kev         # admit missing KEV CVEs to targeted NVD enrichment
make reverify-all       # recompute evidence-derived statuses in batches
make verify-consistency # audit status/evidence invariants
```

`ingest-live-smoke` contacts real source endpoints and is intentionally not part of tests. Tests use recorded fixtures. Do not use it as a health probe.

For abuse.ch, URLhaus returns at most 1,000 recent additions across three days and ThreatFox is queried for one day. A repeat poll is safe and deduplicated by source ID and payload hash. Raw indicator fields remain in internal source records; only generic titles and upstream entry links are public. ThreatFox host country data is discarded because it identifies indicator infrastructure, not a target location. Never print raw records when investigating a task.

To rotate Cloudflare or abuse.ch credentials, change `CLOUDFLARE_API_TOKEN` or `ABUSECH_AUTH_KEY` in `.env` (or the deployment secret manager) and recreate the relevant worker; no credential value belongs in task arguments. Verify only presence (`yes`/`no`) in shared output. If either source is Offline, check `last_attempt_at`, the sanitized `last_error` and retained `last_failure_at`/reason on `/sources`, then check only that source worker's logs. Do not infer that older observations were withdrawn during an outage. The manual smoke commands can verify a credential but contact real endpoints.

Use `make live-demo-on` only for an explicitly synthetic demonstration. It writes labelled demo records and restarts the API/worker/Beat/frontend. Return to real data with `make live-demo-off`; this disables the flag, removes demo rows and restarts those services. The dedicated live workers also check the current flag before each real run.

## Database backup and restore

Create a compressed logical backup while the database is available:

```sh
docker compose exec -T db pg_dump -U vulnwatch -d vulnwatch -Fc > vulnwatch.dump
```

Restore into an empty database after stopping API and worker processes:

```sh
docker compose stop api worker nvd-worker ghsa-worker alias-worker enrichment-worker beat
docker compose exec -T db pg_restore -U vulnwatch -d vulnwatch --clean --if-exists < vulnwatch.dump
```

Replace `vulnwatch` with the configured database user and name if they differ from the defaults. Keep backups encrypted and access-controlled. Verify a backup by restoring it into a separate test database before relying on it.

## Routine checks

```sh
make test
make lint
docker compose ps
curl -fsS http://localhost:8000/api/v1/health
```

Review `/sources` for last checked time, source state, published-data time and attribution. A source without `last_attempt_at` is presented as `Not checked yet`; an attempted source is Live, Delayed or Offline according to the documented freshness and grace rules. Investigate repeated errors in source health and logs, then rerun the relevant task after resolving connectivity or credentials. Never mark evidence withdrawn because a fetch was empty or a source was unavailable.

## Deployment notes

Compose settings are suitable for local development and a single-host review deployment. Before public production use, put the services behind TLS and a reverse proxy, restrict database and Redis ports to private networks, replace development credentials, configure durable backups and monitoring, and set `FRONTEND_ORIGIN` and `NEXT_PUBLIC_API_BASE_URL` to the deployed origins. The public API applies a per-client quota documented in [API.md](API.md).
