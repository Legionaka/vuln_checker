# Stage 3 Report

## GHSA and OSV recovery proof

Periodic GHSA and OSV runs now complete successfully. GHSA uses newest-first incremental pagination with a bounded 500-record periodic run and Redis-shared quota budgeting. OSV uses the modified-ID GCS index, incremental timestamps, and a bounded 500-record periodic run.

### Source health

| Source | Last attempt | Last success | Data published | State |
|---|---|---|---|---|
| cisa_kev | 2026-12-01 12:25:19 UTC | 2026-12-01 12:25:19 UTC | 2026-11-30 19:44:39 UTC | live |
| epss | 2026-12-01 12:34:20 UTC | 2026-12-01 12:34:20 UTC | 2026-11-30 00:00:00 UTC | live |
| ghsa | 2026-12-01 14:23:55 UTC | 2026-12-01 14:23:55 UTC | 2026-12-01 14:20:43 UTC | live |
| nvd | 2026-12-01 14:23:44 UTC | 2026-12-01 14:23:44 UTC | 2026-12-01 14:18:23 UTC | live |
| osv | 2026-12-01 14:04:57 UTC | 2026-12-01 14:04:57 UTC | empty | live |

### Advisory counts

| Source | Advisories | Max `modified_at` |
|---|---:|---|
| ghsa | 12,320 | 2026-12-01 02:58:49 UTC |

GitHub's newest observed advisory: `GHSA-86w9-cpqp-85rv`, `CVE-2026-85393`, updated `2026-12-01T14:07:51Z`. The GHSA health row's source-published timestamp is `2026-12-01 14:20:43 UTC`, reflecting the newest record seen in the bounded run. The normalized advisory table's older max reflects CVE-linked records that were reached or had changed content in the run.

### CVE status distribution

| Status | Count |
|---|---:|
| corroborated | 273 |
| disputed | 167 |
| unverified | 16,533 |
| vendor_confirmed | 286 |

## Corrected recovery status

After bulk advisory repair and full re-verification:

| Status | Count |
|---|---:|
| corroborated | 25 |
| disputed | 203 |
| patched | 956 |
| unverified | 4,927 |
| vendor_confirmed | 13,550 |

Live invariant checks pass: advisory-backed CVEs are only disputed, patched or vendor-confirmed; fixed-version advisory CVEs are only patched or disputed.

### KEV breakdown

| Status | KEV CVEs |
|---|---:|
| corroborated | 25 |
| disputed | 1 |
| patched | 41 |
| unverified | 1,248 |
| vendor_confirmed | 497 |

KEV CVEs total 1,812. KEV CVEs with an NVD source record: 543. Celery Redis queues for celery, ghsa, nvd and enrichment are all empty.

### Drop audit and fixes

- GHSA currently retains 12,947 source records and 12,947 advisories. The stale 12,320 row snapshot was superseded by subsequent bounded ingestion.
- OSV has 51 source records and 51 advisories. Its observed bounded run processed 292 modified-index entries and changed 51 records.
- GHSA and OSV ingesters now create a minimal CVE row before retaining any advisory for a new alias.
- Re-verification repairs normalized GHSA fixed versions from retained raw payloads and re-evaluates all CVEs in bounded batches.
- `reverify-all` writes status-change events only; unchanged CVEs are not duplicated.
- `verify-consistency` checks both required advisory invariants and exits non-zero on violations.

`GHSA-86w9-cpqp-85rv` / `CVE-2026-85393` was not retained when audited: there was no matching CVE, advisory or source record. It was outside the bounded periodic result or not present in the fetched page, not a parsing failure.

## Corrected audit — 2026-12-05 UTC

This section supersedes the earlier counts above. Live ingestion continued after that snapshot; current database counts and source freshness are recorded here.

### Durable NVD enrichment and KEV reconciliation

Runtime key-presence check (value intentionally not read or printed):

```text
NVD_API_KEY present: True
```

The `enrich-kev` command's current accounting is:

```text
KEV NVD enrichment candidates=0
KEV NVD enrichment complete: candidates=0, admitted=0, completed=0, retried=0, dropped=0
```

The queue was empty and the current selector found no missing KEV/NVD records. The durable attempt table did not exist when the earlier 1,812/543 snapshot was taken, so it cannot reconstruct those historical outcomes. Current reconciliation finds all 1,816 KEV CVEs have current NVD records: 1,264 have a targeted NVD `found` attempt and 552 are covered by periodic NVD ingestion without a targeted attempt. There are no KEV NVD `not_found` rows, so there are no ten `not_found` CVE IDs to list. This is the current state; no claim is made that every historical queue drop can be reconstructed.

All targeted attempt outcomes at audit time:

| Source | Outcome | Rows |
|---|---|---:|
| ghsa | error | 2 |
| ghsa | found | 1,268 |
| ghsa | not_found | 66 |
| nvd | found | 1,336 |
| osv | found | 1 |
| osv | not_found | 1,335 |

KEV-only NVD outcomes: `found=1,264`; `not_found=0`; `error=0`; `rate_limited=0`.

### Current status and patched evidence

| Status | All CVEs | KEV CVEs |
|---|---:|---:|
| corroborated | 70 | 70 |
| disputed | 236 | 1 |
| patched | 1,522 | 130 |
| unverified | 5,121 | 0 |
| vendor_confirmed | 16,058 | 1,615 |
| **Total** | **23,007** | **1,816** |

The requested old patched count of 956 was a prior data snapshot. The current patched count is 1,522, and the current fixed-evidence comparison matches it exactly:

| Query result | Rows |
|---|---:|
| `patched` CVEs | 1,522 |
| Current non-withdrawn fixed-version advisory/vendor CVEs, excluding disputed | 1,522 |
| Patched without fixed evidence | 0 |
| Fixed evidence without patched or disputed status | 0 |

Both set-difference queries returned zero rows (no example IDs in either direction). There are no remaining patched CVEs without evidence. The earlier consistency audit found `CVE-2026-141323` unverified even though an OSV advisory carried it as an alias; alias-aware re-verification changed it to patched. No stale status repair was needed beyond re-verifying that alias.

The full `verify-consistency` output is:

```text
active advisory evidence must be vendor_confirmed, patched or disputed: 0 violation(s)
active fixed-version evidence must be patched or disputed: 0 violation(s)
every patched CVE has current non-withdrawn fixed-version advisory/vendor evidence: 0 violation(s)
vendor_confirmed/patched CVEs have current advisory/vendor evidence: 0 violation(s)
total violations: 0
```

### Ingestion accounting and freshness

One bounded 24-hour GHSA audit run:

```text
GHSA_24H_AUDIT {'fetched': 500, 'kept': 500, 'skipped': 0, 'skipped_reasons': {}, 'unchanged_hash': 500, 'minimal_cve_created': 0, 'withdrawn': 0}
```

One bounded OSV periodic run after the cursor fix:

```text
OSV_REPLAY_RESULT {'changed': 270, 'verified': 271, 'enqueued': 220, 'fetched': 500, 'kept': 374, 'unchanged_hash': 104, 'minimal_cve_created': 220, 'withdrawn': 1, 'skipped_no_cve_alias': 126, 'skipped_excluded_ecosystem': 14612}
```

`fetched=500` counts JSON fetches; 14,612 excluded ecosystem index entries were skipped without using that 500-fetch budget. The task verified 271 affected CVEs, enqueued 220 independent enrichment jobs, and the queue drained. This live replay also exposed an identical withdrawn payload being counted as changed; the follow-up fix now leaves equal payload hashes unchanged, covered by a fixture replay test. The earlier `changed=51` number is a changed-record count; it does not itself report how many normalized advisory rows committed. The old zero-advisory snapshot is no longer available, so its precise cause cannot be established from current database state. Current queries show 786 OSV advisory rows and 832 OSV source-record versions, so the normalized upsert path is populated now.

Current source totals:

| Source | Advisory rows | Source-record versions |
|---|---:|---:|
| cisa_kev | — | 1,816 |
| ghsa | 17,043 | 17,094 |
| nvd | — | 14,674 |
| osv | 786 | 832 |

Freshness check at `2026-12-05T19:55:21.0567051Z` queried GitHub's modified advisories endpoint (`modified >= 2026-12-05T07:55:21Z`, newest first). The newest returned CVE-linked record was `GHSA-44qg-7429-fwfj` / `CVE-2026-144991`, updated `2026-12-05T18:30:54Z`. The following periodic GHSA task returned zero new fetched rows because the record was already present; a database query confirmed its current advisory and source record (`fetched_at=2026-12-05 18:47:13.394599+00`). GitHub's modified-time filtered result and the database `max(modified_at)` both showed `2026-12-05 18:30:54Z`; there is no evidence of a bounded-pagination omission in this check.

| Source | Last attempt (UTC) | Last success (UTC) | Data published (UTC) | State |
|---|---|---|---|---|
| cisa_kev | 2026-12-05 18:47:57 | 2026-12-05 18:47:57 | 2026-12-04 18:49:17 | live |
| epss | 2026-12-05 18:58:07 | 2026-12-05 18:58:07 | 2026-12-05 00:00:00 | live |
| ghsa | 2026-12-05 19:55:38 | 2026-12-05 19:55:38 | 2026-12-05 18:30:54 | live |
| nvd | 2026-12-05 19:47:10 | 2026-12-05 19:47:10 | 2026-12-05 18:17:14 | live |
| osv | 2026-12-05 20:07:52 | 2026-12-05 20:07:52 | 2026-12-05 20:01:05 | live |

### UI fallback and validation

Minimal CVE rows now display `<CVE id> (details pending)`, `Details are still being fetched from NVD.`, and `No score yet` in both the feed and CVE detail page. The feed API now includes the nullable CVE description as `summary`; `docs/API.md` describes it. Component tests cover the feed and detail fallbacks.

Validation: backend `pytest -q` passed (75 tests); Ruff and mypy passed; frontend Vitest passed (4 tests) and TypeScript typecheck passed. The latency benchmark bypasses the separate public rate-limit dependency because its 135 benchmark requests exceed the documented 120/minute quota. The production quota remains unchanged.

### Query log and outputs

```sql
SELECT status, count(*) FROM cve GROUP BY status ORDER BY status;
```

```text
corroborated 70; disputed 236; patched 1,522; unverified 5,121; vendor_confirmed 16,058
```

```sql
SELECT status, count(*) FROM cve WHERE in_kev GROUP BY status ORDER BY status;
```

```text
corroborated 70; disputed 1; patched 130; vendor_confirmed 1,615
```

```sql
SELECT source, count(*) FROM advisory GROUP BY source;
```

```text
ghsa 17,043; osv 786
```

```sql
SELECT source, count(*) FROM source_record GROUP BY source;
```

```text
cisa_kev 1,816; ghsa 17,094; nvd 14,674; osv 832
```

```sql
SELECT source, outcome, count(*) FROM enrichment_attempt GROUP BY source, outcome;
```

```text
ghsa/error 2; ghsa/found 1,268; ghsa/not_found 66
nvd/found 1,336
osv/found 1; osv/not_found 1,335
```

```sql
SELECT max(modified_at), count(*) FROM advisory WHERE source = 'ghsa';
```

```text
max(modified_at)=2026-12-05 18:30:54+00; count=17,043
```

The KEV/NVD current-record query returned `kev_total=1,816`, `kev_with_current_nvd=1,816`. Filtering `enrichment_attempt` to NVD attempts joined to KEV returned `found=1,264`; the `not_found` query returned zero rows.

The fixed-version reconciliation query returned `patched=1,522`, `fixed_evidence_not_disputed=1,522`, `patched_without_evidence=0`, `evidence_without_patched_or_disputed=0`. Both example-ID queries returned `(0 rows)`.

Final source-health query:

```sql
SELECT source, last_attempt_at, last_success_at, source_last_updated_at, state
FROM source_health
WHERE source IN ('cisa_kev','nvd','ghsa','osv','epss')
ORDER BY source;
```

Output is the source-health table above; all five states were `live`. Every last-attempt and last-success value was populated.

## Stage 3 task 3: metadata pages

Added the `/sources` page with state, last-checked, last-success, data-published, attribution and licence values from `/meta/sources`. Sources without an attempt render as `Not checked yet`, while preserving the stored state. Added the `/changelog` page with cursor pagination, CVE links, rules, confidence and plain-language explanations for evidence withdrawals and other status changes. Both pages use the design tokens and responsive list layout.

Validation for this task: frontend Vitest passed (6 tests across pending CVE, source status and changelog pages); TypeScript typecheck passed.
