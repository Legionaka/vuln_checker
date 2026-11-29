# VulnWatch

VulnWatch is a public vulnerability intelligence platform. It collects vulnerability records, assigns transparent deterministic verification statuses, and exposes the evidence behind each status.

This repository is being built in stages. See [the product overview](docs/README.md), [product specification](docs/PRODUCT_SPEC.md), [verification rules](docs/VERIFICATION_RULES.md), [data sources](docs/DATA_SOURCES.md), [API contract](docs/API.md), and [design system](docs/DESIGN.md).

## Development

Copy `.env.example` to `.env`, then use Docker Compose through the Makefile:

```sh
make up
make migrate
make seed
```

The API is available at <http://localhost:8000/api/v1> and the frontend at <http://localhost:3000>.

## Scope

Stage 1 covers PostgreSQL, the public API, CISA KEV and NVD ingestion, deterministic verification, and a minimal vulnerability feed. Live threat data, watchlists, alerts, accounts, community sources, and AI summaries are out of scope.
