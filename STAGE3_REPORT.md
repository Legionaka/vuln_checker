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
