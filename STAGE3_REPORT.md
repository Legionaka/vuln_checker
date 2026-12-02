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
