# VulnWatch

**Vulnerability intelligence with explainable evidence.**

VulnWatch is a vulnerability-intelligence application that brings vulnerability records, advisory context, patch information and observed threat signals into a searchable interface. Its verification model is deterministic: statuses are derived from documented rules and source evidence, not an AI-generated verdict.

> **Project status:** a substantial local, containerised application has been implemented across the backend and frontend. This repository does not currently claim a publicly hosted production service or production uptime.

## What is implemented

- **Vulnerability feed:** searchable CVE records, filters, evidence summaries and source context.
- **CVE detail:** vulnerability descriptions, affected-version context, references and verification history.
- **Explainable verification:** documented rule precedence, evidence and dated changes for verification decisions.
- **Source ingestion:** integrations and background workflows for vulnerability catalogues, exploit-likelihood context and public threat-intelligence sources.
- **Live observations:** a separate view for aggregated observations from public sources, with freshness and source context. Geographic observations are not attribution.
- **Operations and history:** source-health metadata, changelog views, background ingestion and enrichment queues.
- **Responsive interface:** feed, CVE, Sources, Changelog and Live views, with keyboard and accessibility checks in the recorded Stage 4 review.

## Architecture

| Layer | Technologies |
|---|---|
| API | Python, FastAPI, Pydantic |
| Database | PostgreSQL, JSONB, Alembic migrations |
| Background work | Redis, Celery and Celery Beat |
| Frontend | Next.js 15, React, TypeScript |
| Runtime | Docker, Docker Compose |
| Quality | pytest, Ruff, mypy, Vitest, Playwright and axe |

PostgreSQL is the primary datastore. Redis and Celery handle background ingestion and enrichment work. Source-specific terms, rate limits and attribution requirements are documented in `docs/DATA_SOURCES.md`.

## Recorded Stage 4 verification

The Stage 4 closeout report records the following validation snapshot:

| Check | Recorded result |
|---|---:|
| Backend tests | 97 passed, 1 deprecation warning |
| Frontend unit tests | 22 passed across 10 files |
| Playwright browser tests | 18 passed |
| axe accessibility checks | 0 violations in the documented page/viewport runs |
| Frontend production build | Passed |
| TypeScript checks and lint | Passed |

See [STAGE4_REPORT.md](STAGE4_REPORT.md) for the browser dimensions, individual accessibility results, build output, source-ingestion checks and the limits of the recorded evidence.

**Important qualification:** a later source-freshness follow-up changed the Radar display and recorded that its focused Vitest attempt stalled before producing a result. The Stage 4 figures above are therefore historical recorded results, not a claim that every test has been rerun successfully on the current HEAD. There are no GitHub Actions runs recorded for this repository in the checked history.

## Data sources and responsible presentation

Each source has distinct licensing, rate-limit and attribution requirements. Review [docs/DATA_SOURCES.md](docs/DATA_SOURCES.md) before enabling or changing an integration.

VulnWatch separates public source observations from attribution. It does not host exploit code, publish victim IP addresses or infer an attacker's identity from a country-level observation. The Live view communicates source, age and aggregate context rather than presenting geography as proof of origin.

## Current limitations

- No public production deployment or uptime claim is made.
- External source coverage and freshness depend on provider availability, credentials, rate limits and scheduled workers.
- The NVD enrichment/backfill work was still recorded as in progress in the latest follow-up notes; consult the Stage 4 report and subsequent commit history for that context.
- Data-source terms and reuse conditions vary; a public repository does not imply that every upstream dataset is unrestricted.
- The repository has not declared a project licence. Do not assume permission to reuse the code without an explicit licence.

## Documentation

| Document | Purpose |
|---|---|
| [docs/PRODUCT_SPEC.md](docs/PRODUCT_SPEC.md) | Product scope, requirements and roadmap |
| [docs/USER_STORIES.md](docs/USER_STORIES.md) | Personas, stories and acceptance criteria |
| [docs/VERIFICATION_RULES.md](docs/VERIFICATION_RULES.md) | Deterministic verification rules |
| [docs/DATA_SOURCES.md](docs/DATA_SOURCES.md) | Source access, limits, attribution and licensing |
| [docs/API.md](docs/API.md) | API contract |
| [docs/SCHEMA.md](docs/SCHEMA.md) | Database schema |
| [DESIGN.md](DESIGN.md) | Visual and interaction design |
| [STAGE4_REPORT.md](STAGE4_REPORT.md) | Recorded implementation and verification closeout |

## Repository layout

```text
backend/       FastAPI application, ingestion, verification, tasks and tests
frontend/      Next.js application, components, unit and browser tests
docs/          Product, API, data-source, design and verification documents
docker-compose.yml
DESIGN.md
AGENTS.md
README.md
```

## Licence

No licence has been declared yet. All rights remain reserved unless and until a licence is added.
