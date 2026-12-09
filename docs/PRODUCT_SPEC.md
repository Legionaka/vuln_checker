# VulnWatch product specification

Status: draft v0.1. Working title.

## 1. Introduction

Security information is scattered. Advisories sit in NVD, CISA, GitHub and vendor pages, while early signals appear on Hacker News, Mastodon and security blogs. Anyone asking "is this vulnerability real, is it being exploited, and is there a patch?" has to check a dozen places and judge each source.

VulnWatch is a public vulnerability intelligence platform. It collects advisories, patches, exploitation signals and community discussion into one searchable feed keyed by CVE ID. Every item shows a verification level and the rule that produced it. A Live threats view shows attacks observed by public sensor networks.

## 2. Goals and non-goals

**Goals**
- One deduplicated feed, keyed by CVE ID.
- Transparent trust labels that anyone can trace to a rule and its evidence.
- Useful to developers, sysadmins and small teams who cannot afford enterprise threat-intel tools.
- Honest live threat view that says what was observed, by whom, and how old it is.

**Non-goals**
- Not a vulnerability scanner.
- No exploit code or proof-of-concept hosting.
- No AI-decided verification statuses.
- No attribution of attacks to countries or actors.
- Not a complete picture of all attacks. No public source sees everything.

## 3. Audience

Developers, system administrators, small security teams and students who need quick, trustworthy answers. Secondary: vendors and maintainers who want to correct a status. See docs/USER_STORIES.md.

## 4. Scope by phase

| Phase | Scope |
|---|---|
| MVP | Ingestion (KEV, NVD, OSV, GHSA, EPSS), verification engine, feed, search and filters, CVE page with verification trail, public REST API |
| Phase 2 | Community sources (HN, Mastodon, RSS) with AI-labelled summaries, watchlists and alerts, **Live threats** (map, feed status, signals), exploit-likelihood views |
| Phase 3 | Accounts and API keys, vendor dispute process, trend dashboards, public changelog of status changes, hardening and launch |

## 5. Functional requirements

| ID | Requirement |
|---|---|
| FR-1 | Ingest data on a schedule from authoritative and community sources (docs/DATA_SOURCES.md). |
| FR-2 | Normalise and deduplicate records by CVE ID and keep every raw payload with a content hash. |
| FR-3 | Run the verification engine on every new or changed record and log each status change as a `verification_event`. |
| FR-4 | Provide full-text search and filters: status, severity, EPSS, KEV, product, vendor, date range. |
| FR-5 | Show a CVE page with summary, affected products, fixed versions, sources, linked community posts, confidence score and the verification trail. |
| FR-6 | Let users build watchlists (products, vendors, keywords) and receive alerts by email, RSS and webhook (Phase 2). |
| FR-7 | Expose a public, rate-limited REST API (docs/API.md). |
| FR-8 | Show feed status (Live, Delayed, Offline) and last-updated time for every data source. |
| FR-9 | Live threats: a world map with one point per country, sized by signal count and faded by age; selecting a point opens a details panel with type breakdown and latest signals. |
| FR-10 | Live threat signals that mention a CVE link to that CVE page. |
| FR-11 | Label AI-generated summaries of community posts as such. Never label or change a status with AI. |
| FR-12 | Store and display source attribution wherever data is shown. |
| FR-13 | Vendor dispute process: a documented route to challenge a status, with every outcome logged (Phase 3). |

## 6. Non-functional requirements

| Area | Requirement |
|---|---|
| Reliability | One failing source never blocks others. Ingestion is idempotent and safe to re-run. |
| Explainability | Every status traces to a rule id, evidence and timestamp. |
| Performance | Cached reads. Feed page loads in about one second on a normal connection. Live view updates within a few seconds of new data. |
| Freshness | Each source has a target poll interval and a Live threshold of 5 minutes before it shows as Delayed. |
| Compliance | Honour each source's rate limits, key requirements, attribution and use restrictions. |
| Security | Hashed credentials, input validation, rate limiting, no secrets in the repo. |
| Accessibility | WCAG 2.1 AA. Status never relies on colour alone. Full keyboard use, including the map. Reduced-motion supported. |
| Privacy | Aggregate live data to country level. No victim IPs or targets. |

## 7. System overview

```
Sources -> Ingestion workers (Celery) -> source_record (raw, hashed)
        -> Normaliser -> cve / advisory / community_item / attack_observation
        -> Verification engine -> verification_event
        -> FastAPI (Redis cache, SSE for live) -> Next.js frontend
        -> Alerts (email, RSS, webhooks)
```

### Core entities

| Entity | Purpose |
|---|---|
| `cve` | One row per CVE: description, CVSS, dates, status, confidence, EPSS, KEV flag |
| `source_record` | Raw payload per source with fetched time and hash |
| `advisory` | Vendor, GHSA and OSV advisories: affected products, fixed versions, URL |
| `community_item` | Posts and articles: URL, text, extracted CVE IDs, optional AI summary |
| `verification_event` | Audit trail: CVE, old and new status, rule id, evidence, time |
| `attack_observation` | Time-bucketed live counts by country and type, with source and observed time |
| `source_health` | Per-source last success, last attempt, state (Live, Delayed, Offline) |
| `watchlist`, `alert_rule`, `alert_delivery` | Phase 2 alerting |

The column-level schema for the Stage 1 tables is in docs/SCHEMA.md. Queues and task design are the next documentation phase.

## 8. Technology

Python and FastAPI, PostgreSQL, Redis, Celery and Celery Beat, Alembic, pytest, Next.js and React, Docker, Cloudflare. PostgreSQL is the only primary datastore. See README.md.

## 9. Live threats: what is realistic

- No public source sees all attacks. The page says "observed attacks", never "all attacks".
- Real feeds differ in shape. Cloudflare Radar gives aggregated time series and top locations by country. abuse.ch gives indicator records. Scanner-tag services link activity to CVEs. Production signal rows therefore read like aggregates or indicators, not one row per attack.
- Locations come from IP geolocation and can be wrong. The UI shows where traffic was observed, never who sent it.
- Radar's Layer 3 and Layer 7 target-location endpoints provide relative percentage shares in 15-minute buckets, not attack counts. A signal is emitted when adjacent bucket shares change by at least five percentage points.
- URLhaus and ThreatFox provide malware distribution and C2 indicators. Indicator values stay in internal source history; public signals show generic wording, the malware/C2 category and a link to the source entry. Host-country metadata is not stored as a target location.
- Radar and abuse.ch ingestion use separate Celery queues and workers. Their observed rows have 30-day (observations) and 14-day (signals) retention.
- Store time-bucketed aggregates and safe display signals, not individual traffic events, with a retention policy.
- Some sources are non-commercial only or need attribution. See docs/DATA_SOURCES.md.

## 10. Roadmap

1. Foundation: Docker, database, FastAPI skeleton.
2. KEV and NVD ingestion.
3. OSV, GHSA, EPSS.
4. Verification engine and tests.
5. Public API and search.
6. Frontend.
7. Community ingestion and AI-labelled summaries.
8. Live threats ingestion and page.
9. Watchlists and alerts.
10. Hardening, vendor dispute process and launch.

## 11. Risks and mitigations

| Risk | Mitigation |
|---|---|
| Source terms forbid commercial use or require approval | Track terms per source, keep the project non-commercial until approved, show attribution |
| Source outage or API change | Per-source isolation, source health states, raw payload storage, recorded-response tests |
| Wrong status damages trust | Deterministic rules, audit trail, dispute process, public changelog |
| Live data misread as complete or accurate | Explicit labels, geolocation caveat, show age and source on every signal |
| Rate limits slow backfill | Use API keys where offered, incremental sync by modified date, backoff |
| Misuse of data | No exploit code, no victim details, aggregate to country level |

## 12. Success measures

- Median time from source publication to VulnWatch status under 15 minutes for the fastest sources.
- Zero status changes without a logged rule and evidence.
- A reader can answer "is this real, exploited, patched?" from the feed row alone.
- Every live signal shows its source and age.

## 13. Open questions

- Project licence.
- Whether the ransomware view shows organisation names or only sector and country.
- Which sources need written approval before public launch.
- Public hosting plan and budget for Postgres and Redis.
