# VulnWatch

Public vulnerability intelligence with visible proof.

VulnWatch pulls advisories, patches, exploitation signals and community discussion into one searchable feed. Every item carries a **verification level** and an explanation of how it got that level, so you can tell a rumour from a vendor-confirmed, patched issue in seconds. A **Live threats** view shows attacks observed by public sensor networks, with the source and age of every signal.

> Working title. Status: planning and design. A clickable frontend prototype exists; the backend is not scaffolded yet.

## Why it exists

Security information is scattered across NVD, CISA, GitHub, vendor pages and social media. Answering "is this real, is it being exploited, is there a patch?" means checking a dozen places and judging how much to trust each. VulnWatch does that work once, in the open, with rules you can inspect.

## Core ideas

- **One record per CVE.** Sources are deduplicated and linked, and raw payloads are kept for audit.
- **Deterministic verification.** Statuses come from published rules, never from an AI model. See [docs/VERIFICATION_RULES.md](docs/VERIFICATION_RULES.md).
- **Show the working.** Each CVE page has a verification trail: the rule that fired, the evidence, and a dated history.
- **Observed, not accused.** The live map shows where traffic was observed, never who sent it.

## Features

| Phase | Features |
|---|---|
| MVP | Unified feed, search and filters, verification badges and confidence score, CVE detail page with trail, public REST API |
| Phase 2 | Watchlists and alerts (email, RSS, webhooks), community discussion linking, **Live threats** map and signals, exploit-likelihood views |
| Phase 3 | Accounts and API keys, vendor dispute process, trend dashboards, public changelog of status changes |

## Tech stack

| Layer | Technology |
|---|---|
| API | Python, FastAPI |
| Database | PostgreSQL (JSONB for raw payloads, full-text search) |
| Cache and broker | Redis |
| Background jobs | Celery and Celery Beat |
| Frontend | React, Next.js |
| Containers | Docker, Docker Compose |
| Edge | Cloudflare |
| Migrations and tests | Alembic, pytest, httpx |

PostgreSQL is the only primary datastore. Firebase and Firestore were considered and ruled out (no full-text search, awkward combined filters, per-operation billing during bulk ingestion).

## Documentation

| Document | Purpose |
|---|---|
| [docs/PRODUCT_SPEC.md](docs/PRODUCT_SPEC.md) | Goals, scope, requirements, roadmap, risks |
| [docs/USER_STORIES.md](docs/USER_STORIES.md) | Personas and stories with acceptance criteria |
| [docs/VERIFICATION_RULES.md](docs/VERIFICATION_RULES.md) | Statuses, rule precedence, confidence score |
| [docs/DATA_SOURCES.md](docs/DATA_SOURCES.md) | Every source, access method, limits and licence notes |
| [docs/API.md](docs/API.md) | Draft REST API contract |
| [docs/SCHEMA.md](docs/SCHEMA.md) | Column-level schema for the Stage 1 tables |
| [DESIGN.md](DESIGN.md) | Visual design system (Ink wash palette) |
| [AGENTS.md](AGENTS.md) | Context and rules for AI coding agents |

Detailed backend architecture (ingestion pipeline, queues, later-stage tables) is the next documentation phase.

## Planned repository layout

```
vulnwatch/
  backend/        FastAPI app, ingestion, verification, tasks, tests
  frontend/       Next.js app
  docs/           Specs and reference docs
  docker-compose.yml
  DESIGN.md  AGENTS.md  README.md
```

## Data and licensing

Each data source has its own terms, rate limits and attribution rules. Some are non-commercial only. Check [docs/DATA_SOURCES.md](docs/DATA_SOURCES.md) before enabling a source, and keep attribution visible in the product.

## Security and responsible use

VulnWatch does not host exploit code, list victim IP addresses, or attribute attacks to countries. Report problems with a status through the vendor dispute process (Phase 3) or by opening an issue.

## Licence

To be decided.
