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
| family | `cve-record`, `kev`, `advisory`, `vendor`, `community`, `score` (Stage 2; excluded from corroboration/source counts) |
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
| `source_count` | smallint | no | `0` | Number of distinct sources with a current, non-withdrawn `source_record` for this CVE. Maintained by the engine. |
| `search_vector` | tsvector | no | generated | `GENERATED ALWAYS AS (to_tsvector('english', coalesce(id,'') \|\| ' ' \|\| coalesce(title,'') \|\| ' ' \|\| coalesce(description,''))) STORED` |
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

## Table `source_record`

Raw payload per source, per record, with history. A new row is added only when the payload changes.

| Column | Type | Null | Default | Notes |
|---|---|---|---|---|
| `id` | bigint | no | identity | **PK** |
| `source` | text | no | | **FK** to `source_health(source)` `ON UPDATE CASCADE ON DELETE RESTRICT`. For example `nvd`, `cisa_kev`. |
| `family` | text | no | | `CHECK` in family values. Copied from `source_health.family` at insert time. |
| `external_id` | text | no | | The source's own ID for the record. For NVD and KEV this is the CVE ID. |
| `cve_id` | text | no | | **FK** to `cve(id)` `ON DELETE CASCADE`. Ingestion upserts the `cve` row first. |
| `payload` | jsonb | no | | Raw response for this record, unmodified |
| `content_hash` | char(64) | no | | Lowercase SHA-256 hex of the canonical payload |
| `source_modified_at` | timestamptz | yes | | The source's own last-modified time, if given |
| `fetched_at` | timestamptz | no | `now()` | |
| `is_current` | boolean | no | `true` | Exactly one current row per `(source, external_id)` |
| `withdrawn_at` | timestamptz | yes | | Set when the source withdraws the record. Rules ignore withdrawn records. |
| `created_at` | timestamptz | no | `now()` | |

**Behaviour:** on a changed payload, in one transaction set `is_current = false` on the old row and insert the new row. On an unchanged payload, only update `source_health`. Verification reads rows where `is_current AND withdrawn_at IS NULL`.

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
| `last_attempt_at` | timestamptz | yes | | |
| `last_success_at` | timestamptz | yes | | |
| `source_last_updated_at` | timestamptz | yes | | The source's own last-updated time, when it provides one |
| `last_http_status` | smallint | yes | | |
| `consecutive_failures` | integer | no | `0` | `CHECK (consecutive_failures >= 0)` |
| `last_error` | text | yes | | Short, sanitised message. Never include keys, tokens or full URLs with credentials. |
| `attribution_text` | text | yes | | Shown in the product |
| `licence` | text | yes | | |
| `updated_at` | timestamptz | no | `now()` | Kept current by trigger `set_updated_at()` |

**Indexes on `source_health`:** `pk_source_health (source)` and `ix_source_health_state (state)`.

**State rules** (computed by the ingestion layer, see docs/DATA_SOURCES.md): `live` when the last success and the source's own last-updated time are within 5 minutes, `delayed` when reachable but older, `offline` after `grace_intervals` intervals without success.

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

## Stage 2 extension (migration `0002_advisories_and_scores`)

The `score` family identifies non-corroborating probability data such as EPSS. It is permitted by the `source_health.family` and `source_record.family` checks, but score-family records are excluded from verification corroboration and `cve.source_count`. EPSS runs are tracked in `source_health` and do not create per-CVE `source_record` rows.

### Table `advisory`

One normalized advisory linked to a source payload and CVE.

| Column | Type | Null | Default | Notes |
|---|---|---|---|---|
| `id` | bigint | no | identity | **PK** |
| `source` | text | no | | **FK** to `source_health(source)` |
| `external_id` | text | no | | Source ID, such as GHSA ID or OSV ID |
| `cve_id` | text | no | | **FK** to `cve(id)` `ON DELETE CASCADE` |
| `aliases` | text[] | no | `{}` | Source aliases |
| `summary` | text | yes | | Advisory summary |
| `url` | text | yes | | Source advisory URL |
| `affected` | jsonb | no | `[]` | List of affected ecosystem/package/range or version objects |
| `fixed_versions` | jsonb | no | `[]` | List of package/version objects |
| `source_record_id` | bigint | no | | **FK** to `source_record(id)` |
| `published_at` | timestamptz | yes | | |
| `modified_at` | timestamptz | yes | | |
| `withdrawn_at` | timestamptz | yes | | Withdrawn advisories are ignored by verification |
| `created_at` | timestamptz | no | `now()` | |
| `updated_at` | timestamptz | no | `now()` | Maintained by `set_updated_at()` trigger |

Constraints and indexes: `UNIQUE (source, external_id)`, index on `cve_id`, and partial index on `withdrawn_at` where null.

Migration 0002 seeds `osv` (`advisory`, 3600 seconds), `ghsa` (`advisory`, 1800 seconds), and `epss` (`score`, 86400 seconds) in `source_health`, with their confirmed attribution and licence terms as recorded in docs/DATA_SOURCES.md.

## Migration notes

1. One migration named `0001_initial_schema`. Create extensions, functions, tables, indexes, triggers and seed rows in that order. Provide a working `downgrade`.
2. Generated columns (`severity`, `search_vector`) use `sa.Computed(..., persisted=True)`. Partial and GIN indexes use `postgresql_where` and `postgresql_using`.
3. Migration 0001 creates the Stage 1 tables above. Later-stage tables are added only by their stage migration; migration 0002 adds the Stage 2 advisory table described above.
4. Add a test that applies the migration to an empty database, checks each constraint rejects bad data, and confirms `downgrade` removes everything.
