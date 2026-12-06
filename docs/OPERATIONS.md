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

NVD pacing reads whether `NVD_API_KEY` is configured at task runtime: 5 requests per 30 seconds without a key or 50 with one. `GITHUB_TOKEN` is optional and its presence is also read at runtime. Keep both values only in `.env` or the deployment secret manager. Never paste them into issue reports or command output. Source attribution, licence notes, limits and polling guidance are maintained in [DATA_SOURCES.md](DATA_SOURCES.md).

Manual verification and ingestion maintenance commands are available after the API container is running:

```sh
make ingest-live-smoke  # full KEV fetch and NVD last-24-hours smoke run
make enrich-kev         # admit missing KEV CVEs to targeted NVD enrichment
make reverify-all       # recompute evidence-derived statuses in batches
make verify-consistency # audit status/evidence invariants
```

`ingest-live-smoke` contacts real source endpoints and is intentionally not part of tests. Tests use recorded fixtures. Do not use it as a health probe.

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
