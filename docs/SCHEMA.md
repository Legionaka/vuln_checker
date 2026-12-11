# Stage 1 database schema

Column-level definition for the first Alembic migration: `cve`, `source_record`, `verification_event`, `source_health`. Entity purposes are in docs/PRODUCT_SPEC.md section 7, and the rules that use these tables are in docs/VERIFICATION_RULES.md. If this file and another doc disagree, stop and ask.

## Conventions

- PostgreSQL 16. All timestamps are `timestamptz`, stored and handled in UTC.
- Enumerations are `text` columns with `CHECK` constraints, not native Postgres enums, so values can change in a normal migration.
- Surrogate keys on append-style tables are `bigint GENERATED ALWAYS AS IDENTITY`. The CVE ID is the natural primary key of `cve`.
- Use a SQLAlchemy `MetaData(naming_convention=...)` so constraint names are stable: `pk_`, `fk_`, `uq_`, `ck_`, `ix_` prefixes.
- Extensions: `pg_trgm` (partial matching on titles and IDs).
- JSON columns are `jsonb`.
- No column ever stores a secret.

### Allowed values

| Name | Values |
|---|---|
| status | `unverified`, `corroborated`, `vendor_confirmed`, `patched`, `disputed` |
| family | `cve-record`, `kev`, `advisory`, `vendor`, `community`, `score`, `live` |
| source state | `live`, `delayed`, `offline` |
| severity | `none`, `low`, `medium`, `high`, `critical` (derived, see `cve.severity`) |

## Table `cve`

One row per CVE.

| Column | Type | Null | Default | Notes |
|---|---|---|---|---|
| `id` | text | no | | **PK.** Uppercase CVE ID. `CHECK (id ~ '^CVE-[0-9]{4}-[0-9]{4,}$')` |
| `title` | text | yes | | Short title. NVD has none, so derive it from the first sentence of the description, trimmed to 200 characters. Later sources (GHSA summary) may replace it. |
| `description` | text | yes | | English description |
| `status` | text | no | `'unverified'` | `CHECK` in status values. Written only by the verification engine. |
| `confidence` | smallint | no | `0` | `CHECK (confidence BETWEEN 0 AND 100)`. Written only by the engine. |
| `status_changed_at` | timestamptz | yes | | When `status` last changed |
| `cvss_score` | numeric(3,1) | yes | | `CHECK (cvss_score BETWEEN 0 AND 10)`. Highest-version base score available. |
| `cvss_version` | text | yes | | For example `3.1`, `4.0` |
| `cvss_vector` | text | yes | | Vector string |
| `severity` | text | yes | generated | `GENERATED ALWAYS AS (CASE WHEN cvss_score IS NULL THEN NULL WHEN cvss_score >= 9.0 THEN 'critical' WHEN cvss_score >= 7.0 THEN 'high' WHEN cvss_score >= 4.0 THEN 'medium' WHEN cvss_score > 0 THEN 'low' ELSE 'none' END) STORED` |
| `epss_score` | numeric(6,5) | yes | | Probability, `CHECK (epss_score BETWEEN 0 AND 1)` |
| `epss_percentile` | numeric(6,5) | yes | | `CHECK (epss_percentile BETWEEN 0 AND 1)` |
| `epss_date` | date | yes | | Date of the EPSS score |
| `in_kev` | boolean | no | `false` | Listed in CISA KEV |
| `kev_date_added` | date | yes | | |
| `kev_due_date` | date | yes | | |
| `nvd_vuln_status` | text | yes | | NVD's own status, for example `Analyzed`, `Rejected`. Used by rule `r5_disputed`. |
| `published_at` | timestamptz | yes | | Source publication time |
| `modified_at` | timestamptz | yes | | Source last-modified time. Used for incremental sync. |
| `affected` | jsonb | no | `'[]'` | List of `{ "vendor", "product", "versions" }` objects |
| `fixed_versions` | jsonb | no | `'[]'` | List of `{ "product", "version", "source" }` objects |
| `reference_links` | jsonb | no | `'[]'` | List of `{ "url", "label" }` objects. Not named `references`, which is reserved in SQL. |
| `source_count` | smallint | no | `0` | Number of distinct sources with current, non-withdrawn records attached to this CVE, including advisories matched through their CVE aliases. Maintained by the engine. |
| `search_vector` | tsvector | no | generated | `GENERATED ALWAYS AS (to_tsvector('english', coalesce(id,'') || ' ' || coalesce(title,'') || ' ' || coalesce(description,'') || ' ' || coalesce(affected::text,''))) STORED`; covers IDs, titles, descriptions, products and vendors |
| `created_at` | timestamptz | no | `now()` | |
| `updated_at` | timestamptz | no | `now()` | Our last change to the row. Kept current by trigger `set_updated_at()`. The feed sorts on this. |

**Indexes on `cve`**

| Name | Definition | Purpose |
|---|---|---|
| `pk_cve` | `(id)` | Primary key |
| `ix_cve_status` | `(status)` | Status filter |
| `ix_cve_severity` | `(severity)` | Severity filter |
| `ix_cve_in_kev` | `(id) WHERE in_kev` (partial) | KEV filter |
| `ix_cve_updated_at_id` | `(updated_at DESC, id DESC)` | Feed order and cursor pagination |
| `ix_cve_cvss_score` | `(cvss_score DESC NULLS LAST, id)` | Sort by severity |
| `ix_cve_epss_score` | `(epss_score DESC NULLS LAST, id)` | Sort by EPSS |
| `ix_cve_search_vector` | `GIN (search_vector)` | Full-text search |
| `ix_cve_title_trgm` | `GIN (title gin_trgm_ops)` | Partial title matching |
| `ix_cve_affected` | `GIN (affected jsonb_path_ops)` | Product and vendor filters |

The `advisory.aliases` array has `ix_advisory_aliases` (`GIN (aliases)`) for alias-to-CVE lookups.

## Table `source_record`

Raw payload per source, per record, with history. A new row is added only when the payload changes.

| Column | Type | Null | Default | Notes |
|---|---|---|---|---|
| `id` | bigint | no | identity | **PK** |
| `source` | text | no | | **FK** to `source_health(source)` `ON UPDATE CASCADE ON DELETE RESTRICT`. For example `nvd`, `cisa_kev`. |
| `family` | text | no | | `CHECK` in family values. Copied from `source_health.family` at insert time. |
| `external_id` | text | no | | The source's own ID for the record. For NVD and KEV this is the CVE ID. |
| `cve_id` | text | yes | | **FK** to `cve(id)` `ON DELETE CASCADE`. CVE-related sources must link a CVE. Null is allowed from migration `0008` for non-CVE aggregate feeds such as Cloudflare Radar. |
| `payload` | jsonb | no | | Raw response for this record, unmodified. Radar snapshots contain only target-location aggregates. |
| `content_hash` | char(64) | no | | Lowercase SHA-256 hex of the canonical payload |
| `source_modified_at` | timestamptz | yes | | The source's own last-modified time, if given |
| `fetched_at` | timestamptz | no | `now()` | |
| `is_current` | boolean | no | `true` | Exactly one current row per `(source, external_id)` |
| `withdrawn_at` | timestamptz | yes | | Set when the source withdraws the record. Rules ignore withdrawn records. |
| `created_at` | timestamptz | no | `now()` | |

**Behaviour:** on a changed payload, in one transaction set `is_current = false` on the old row and insert the new row. On an unchanged payload, only update `source_health`. Verification reads rows where `is_current AND withdrawn_at IS NULL`.

Non-CVE source responses use a null `cve_id`; they remain internal source history and are not returned by public APIs. Radar requests only target-location endpoints, so the retained response contains target-country aggregates and no origin locations. abuse.ch indicator values (URLs, IPs, domains and hashes) are retained only in internal `source_record.payload`; public API and SSE expose one aggregate per provider (URLhaus or ThreatFox), signal type and 15-minute bucket, plus at most one signal per known tagged CVE per UTC day. Geographic country fields describing indicator hosts are removed before storing the ThreatFox record, and no source origin country is stored.

**Indexes and constraints on `source_record`**

| Name | Definition | Purpose |
|---|---|---|
| `pk_source_record` | `(id)` | Primary key |
| `uq_source_record_version` | `UNIQUE (source, external_id, content_hash)` | Never store the same payload twice |
| `uq_source_record_current` | `UNIQUE (source, external_id) WHERE is_current` (partial) | One current row per record |
| `ix_source_record_cve_current` | `(cve_id) WHERE is_current` (partial) | Engine lookup of a CVE's evidence |
| `ix_source_record_source_fetched` | `(source, fetched_at DESC)` | Source activity and debugging |

## Table `verification_event`

Append-only audit trail. Rows are never updated or deleted. Enforce this with a trigger that raises an error on `UPDATE` and `DELETE`.

| Column | Type | Null | Default | Notes |
|---|---|---|---|---|
| `id` | bigint | no | identity | **PK** |
| `cve_id` | text | no | | **FK** to `cve(id)` `ON DELETE CASCADE` |
| `old_status` | text | yes | | `NULL` for the first evaluation of a CVE. `CHECK` in status values when not null. |
| `new_status` | text | no | | `CHECK` in status values |
| `rule_id` | text | no | | For example `r2_two_sources`. Later `manual_dispute`. |
| `rule_version` | text | no | `'1'` | Version of the rule set used |
| `reason` | text | yes | | Added in migration `0003`. Why the evaluation ran. `CHECK (reason IN ('initial','evidence_added','evidence_changed','evidence_withdrawn','dispute_withdrawn','rule_change'))`. `NULL` only for rows written before 0003. |
| `evidence` | jsonb | no | `'[]'` | Snapshot list of `{ "source_record_id", "source", "family", "content_hash" }`. A snapshot, so the trail stays readable after a record is superseded. The API renders `source_record_id` as `"source_record:<id>"`. |
| `confidence` | smallint | no | | Score after the change. `CHECK (confidence BETWEEN 0 AND 100)` |
| `created_at` | timestamptz | no | `now()` | |

Constraint: `CHECK (old_status IS DISTINCT FROM new_status)`. An event is written only when the status changes, plus once for a CVE's first evaluation.

**Indexes on `verification_event`**

| Name | Definition | Purpose |
|---|---|---|
| `pk_verification_event` | `(id)` | Primary key |
| `ix_verification_event_cve_created` | `(cve_id, created_at DESC, id DESC)` | The verification trail on a CVE page |
| `ix_verification_event_created` | `(created_at DESC, id DESC)` | Public changelog |
| `ix_verification_event_rule` | `(rule_id)` | Rule analytics and re-run audits |

## Table `source_health`

One row per data source. Seeded by the migration and updated by ingestion.

| Column | Type | Null | Default | Notes |
|---|---|---|---|---|
| `source` | text | no | | **PK.** For example `nvd`, `cisa_kev` |
| `family` | text | no | | `CHECK` in family values |
| `display_name` | text | no | | For example `NVD`, `CISA KEV` |
| `state` | text | no | `'offline'` | `CHECK` in source state values |
| `poll_interval_seconds` | integer | no | | `CHECK (poll_interval_seconds > 0)` |
| `grace_intervals` | smallint | no | `3` | Intervals without success before `offline` |
| `max_data_age_seconds` | integer | yes | `NULL` | Added in migration `0004`. When set, `live` also requires the source's own last-updated time within this many seconds (live threat feeds, 300). `NULL` for catalogue sources such as KEV and NVD. |
| `last_attempt_at` | timestamptz | yes | | |
| `last_success_at` | timestamptz | yes | | |
| `source_last_updated_at` | timestamptz | yes | | The source's own last-updated time, when it provides one |
| `last_http_status` | smallint | yes | | |
| `consecutive_failures` | integer | no | `0` | `CHECK (consecutive_failures >= 0)` |
| `last_error` | text | yes | | Short, sanitised message. Never include keys, tokens or full URLs with credentials. |
| `last_failure_at` | timestamptz | yes | | Added in migration `0007`. Most recent failed periodic fetch; not cleared by a later success. |
| `last_failure_reason` | text | yes | | Added in migration `0007`. Sanitized exception class or HTTP status only; no URL, response body, or secret. |
| `attribution_text` | text | yes | | Shown in the product |
| `licence` | text | yes | | |
| `updated_at` | timestamptz | no | `now()` | Kept current by trigger `set_updated_at()` |

**Indexes on `source_health`:** `pk_source_health (source)` and `ix_source_health_state (state)`.

**State rules** (computed by the ingestion layer, see docs/DATA_SOURCES.md): `live` when the last success is within 1.5 poll intervals (and, if `max_data_age_seconds` is set, the source's own timestamp is within that age), `delayed` when the last success is older but inside the grace period, `offline` after `grace_intervals` poll intervals without success. Targeted CVE enrichment does not update periodic `last_attempt_at`, `last_success_at`, `state` or `source_last_updated_at` values.

### Seed rows (inserted by the migration)

| source | family | display_name | poll_interval_seconds | attribution_text |
|---|---|---|---|---|
| `cisa_kev` | `kev` | CISA KEV | 21600 | Source: CISA Known Exploited Vulnerabilities Catalog |
| `nvd` | `cve-record` | NVD | 1800 | Source: NIST National Vulnerability Database |

`licence` stays `NULL` until the terms are confirmed (see docs/DATA_SOURCES.md).

## Functions and triggers

- `set_updated_at()`: `BEFORE UPDATE` trigger function setting `NEW.updated_at = now()`. Attach to `cve` and `source_health`.
- `forbid_modification()`: trigger function raising an exception. Attach to `verification_event` for `BEFORE UPDATE OR DELETE`.

## Relationships

```
source_health 1 --- * source_record * --- 1 cve 1 --- * verification_event
```

## Live threats (migration `0006_live_observations`)

### Table `attack_observation`

One aggregated measurement for a target/observed country and source time bucket. The `value` and `unit`
are stored as returned by the source; Radar target-location percentages use `share_percent`, not event counts.

| Column | Type | Null | Default | Notes |
|---|---|---|---|---|
| `id` | bigint identity | no | | PK |
| `source` | text | no | | FK to `source_health(source)` |
| `attack_type` | text | no | | CHECK: `network_layer`, `application_layer`, `other` |
| `target_country` | char(2) | no | | ISO 3166-1 alpha-2 target or observed location only |
| `bucket_start` | timestamptz | no | | |
| `bucket_seconds` | integer | no | | CHECK > 0 |
| `value` | double precision | no | | Source value |
| `unit` | text | no | | For example `share_percent` or `normalized` |
| `observed_at` | timestamptz | no | | Bucket end or source timestamp |
| `fetched_at` | timestamptz | no | `now()` | |

Unique `(source, attack_type, target_country, bucket_start, bucket_seconds)`. Indexes:
`ix_attack_observation_bucket_start (bucket_start DESC)` and
`ix_attack_observation_country_bucket (target_country, bucket_start DESC)`. Daily retention deletes rows
whose `bucket_start` is older than 30 days.

### Table `live_signal`

Sanitized signal metadata suitable for display. Raw indicator values belong only in `source_record.payload` and
are never exposed from the public API.

| Column | Type | Null | Default | Notes |
|---|---|---|---|---|
| `id` | bigint identity | no | | PK |
| `source` | text | no | | FK to `source_health(source)` |
| `external_id` | text | no | | Source record identity; URLhaus/ThreatFox summaries use `<provider>:<signal_type>:<bucket_start>` and linked CVEs use `abusech:cve:<CVE-ID>:<UTC-date>` |
| `signal_type` | text | no | | CHECK: `traffic_change`, `malware_indicator`, `c2_indicator`, `scanner_activity`, `other` |
| `title` | text | no | | Plain sentence, never URL, IP or hash |
| `target_country` | char(2) | yes | | Target or observed location only |
| `cve_id` | text | yes | | FK to `cve(id)` ON DELETE SET NULL; only a known, source-tagged CVE |
| `reference_url` | text | yes | | Link to source's own entry page |
| `observed_at` | timestamptz | no | | |
| `fetched_at` | timestamptz | no | `now()` | |

Unique `(source, external_id)`. Indexes: `ix_live_signal_observed_id (observed_at DESC, id DESC)` and
partial `ix_live_signal_cve_id (cve_id) WHERE cve_id IS NOT NULL`. Daily retention deletes rows whose
`observed_at` is older than 14 days.

Migration `0010_abusech_signal_summaries` first copies the former per-indicator abuse.ch display rows
to `live_signal_abusech_archive`, then replaces them with bucket summaries and daily known-CVE signals.
The archive contains sanitized signal metadata only and exists to make the migration downgrade reversible;
raw indicators remain only in `source_record.payload`.

### Live source seeds

| source | family | poll interval | max data age | attribution | licence |
|---|---|---:|---:|---|---|
| `cloudflare_radar` | `live` | 900s | 10800s | Source: Cloudflare Radar | CC BY-NC 4.0; non-commercial use only |
| `abusech` | `live` | 300s | 900s | Source: abuse.ch (URLhaus and ThreatFox) | Community API fair use; commercial or for-profit use may require a paid subscription |

Radar's stored polling interval is one 15-minute bucket. Its 3-hour freshness allowance is based on the
observed maximum 2-hour-13-minute publication lag across 280 source records, with additional headroom.
VulnWatch polls the bounded URLhaus recent endpoint and ThreatFox
one-day query every five minutes, with a three-interval freshness allowance. Both live sources use separate
Celery queues and workers.

## Table `enrichment_attempt` (migration `0005`)

One durable latest-result row per CVE and targeted source. Each run increments `attempts` and updates the outcome and timestamp. For the NVD text backfill, `found` is final; `not_found` becomes final only after three attempts spanning at least seven days. `error` and `rate_limited` retry with exponential backoff. Error text contains sanitized error categories only.

| Column | Type | Null | Default | Notes |
|---|---|---|---|---|
| `cve_id` | text | no | | **PK**, **FK** to `cve(id)` `ON DELETE CASCADE` |
| `source` | text | no | | **PK**, **FK** to `source_health(source)` |
| `last_attempt_at` | timestamptz | no | `now()` | Most recent completed source attempt |
| `first_attempt_at` | timestamptz | no | `now()` | First completed source attempt; migration `0011` adds this to enforce the NVD retry window |
| `attempts` | integer | no | `1` | Number of recorded source attempts |
| `outcome` | text | no | | `CHECK` in `found`, `not_found`, `error`, `rate_limited` |
| `last_error` | text | yes | | Sanitized category; never a URL, response body, or secret |

Primary key: `(cve_id, source)`. This table records targeted lookup outcomes independently from periodic `source_health` and the raw response history in `source_record`.

## Migration notes

1. Migrations are incremental and provide working `downgrade` functions. `0001_initial_schema` creates the initial extensions, functions, tables, indexes, triggers and seed rows in that order; migration `0007` adds durable last-failure source health fields and `0008` permits source records without a CVE for aggregate sources. Downgrading `0008` deletes unlinked source records before restoring the non-null constraint.
2. Generated columns (`severity`, `search_vector`) use `sa.Computed(..., persisted=True)`. Partial and GIN indexes use `postgresql_where` and `postgresql_using`.
3. Do not add tables that are not listed here. Community, advisory, attack observation and watchlist tables come in later stages.
4. Add a test that applies the migration to an empty database, checks each constraint rejects bad data, and confirms `downgrade` removes everything.
