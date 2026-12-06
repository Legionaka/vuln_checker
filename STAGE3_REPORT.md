# Stage 3 report

Stage 3 implementation is complete. This report records the final evidence-eligibility correction and the final database snapshot. Earlier snapshots in the previous version of this report are superseded by the raw outputs below.

## Final status distribution

Raw PostgreSQL query:

```sql
SELECT status, count(*) FROM cve GROUP BY status ORDER BY status;
SELECT status, count(*) FROM cve WHERE in_kev GROUP BY status ORDER BY status;
```

```text
status          all CVEs
corroborated     1,680
disputed           236
patched          1,523
unverified      19,461
vendor_confirmed   108
total           23,008

status          KEV CVEs
corroborated     1,680
disputed             1
patched            130
unverified           0
vendor_confirmed     5
total             1,816
```

Eligibility review showed that unreviewed GitHub Security Advisories were creating unsupported vendor-confirmed decisions. GHSA unreviewed records remain stored for provenance, but the verification engine excludes them from advisory-family evidence, family counts, and confidence. OSV distro-tracker records count only when they state an affected range. Reviewed GHSA records with affected ranges remain eligible. No NVD or KEV source record is counted as advisory/vendor-family evidence. After changing eligibility, `reverify-all` evaluated 23,008 CVEs and changed 15,950 statuses; `verify-consistency` reported zero violations for every invariant.

The consistency command's full output at the final evidence audit was:

```text
active advisory evidence must be vendor_confirmed, patched or disputed: 0 violation(s)
active fixed-version evidence must be patched or disputed: 0 violation(s)
every patched CVE has current non-withdrawn fixed-version advisory/vendor evidence: 0 violation(s)
vendor_confirmed/patched CVEs have current advisory/vendor evidence: 0 violation(s)
total violations: 0
```

The disputed KEV CVE is `CVE-2024-54321`. Its NVD status is `Rejected` (`cve.vulnStatus` in the retained NVD payload), and it remains in the current KEV catalogue.

## Enrichment outcomes

Raw query:

```sql
SELECT source, outcome, count(*)
FROM enrichment_attempt
GROUP BY source, outcome
ORDER BY source, outcome;
```

```text
source  outcome     attempts
ghsa    error              2
ghsa    found          1,268
ghsa    not_found         66
nvd     found          1,336
osv     found              1
osv     not_found       1,335
```

At the final audit, all 1,816 KEV CVEs had a current NVD source record. Targeted NVD attempts had `found=1,264`, `not_found=0`, `error=0`, and `rate_limited=0`; the remaining 552 current NVD records came from periodic ingestion. The durable attempt table cannot reconstruct queue outcomes from before migration 0005.

The final advisory/source-record totals at the last recorded source-count query were:

```text
source    advisory rows    source-record versions
cisa_kev  —                1,816
ghsa      17,043           17,094
nvd       —                14,674
osv          786              832
```

## GET /cves latency

The benchmark used 15 requests for each case, a 25-row page, and p95 across measured client request durations. The 2,000-row run used PostgreSQL fixture rows. The current-size run used the 23,008-row database. The rate-limit dependency was overridden for the benchmark only; the public quota remains 120 requests/minute per client. These are local Docker/TestClient measurements, not production capacity estimates.

```text
filter case    p95 at 2,000 rows (ms)    p95 at 23,008 rows (ms)
q                         661.72                    8,283.46
status                     65.32                    1,135.46
severity                   39.31                      339.78
kev                        36.66                      257.74
min_epss                   36.02                      224.00
product                    40.19                       64.47
vendor                     35.13                       57.22
updated_since             438.85                      187.90
combined                   54.77                       65.04
```

The current-size full-text query is notably slower than the other cases and should be profiled before production scaling.

## Accessibility and responsive checks

The initial isolated axe renders reported eight harness violations across four pages: each lacked the document title and `html` language normally supplied by the root layout. After adding those document values to the test harness, all four axe checks reported zero violations. The jsdom axe run disables only `color-contrast` because jsdom cannot compute canvas-based contrast; the test result does not claim a measured contrast audit.

Responsive behavior is defined at the 768px breakpoint: the compact disclosure navigation is used at 375px, and desktop navigation at 768px and 1280px. CSS and component behavior were checked. Rendered viewport inspection could not be performed because the in-app browser runtime exposed no available browser sessions.

## Offline production build and checks

The production build passed with Docker networking disabled after bundling local Cormorant Garamond, Inter, and JetBrains Mono WOFF2 assets. Next.js reported four routes built. npm audit reported zero findings after upgrades; pip-audit reported no known vulnerabilities in the audited environment (the local editable project is not a PyPI distribution and was skipped). Backend pytest previously passed 81 tests, with Ruff and mypy clean. The final request-log focused suite passed 4 tests after the follow-up that suppresses URL-bearing HTTPX logs.

At final report preparation, Docker Desktop was unavailable, so a fresh complete backend test run could not be repeated. The local frontend dependencies were stale (Vitest 3.2.4 while the lockfile specifies 5.1.2); that local run failed with `React is not defined`. The recorded container run after the dependency upgrade passed 14 frontend tests and TypeScript type checking. No secret values were read or included in this report.

## Delivered Stage 3 work

- Completed the sources and changelog pages, retryable loading/error states, pending-CVE fallbacks, footer, mobile navigation, self-hosted fonts, axe tests, and Windows `dev.ps1` helpers.
- Added dependency audits, JSON request logs with request IDs, credential redaction, and PostgreSQL/Redis health checks.
- Added `docs/OPERATIONS.md` for Compose operation, scheduled ingestion, pacing, logs, backups, restore, and routine checks.
- Corrected GHSA/OSV evidence eligibility and reverified stored statuses. No live-threat feeds, community sources, watchlists, alerts, accounts, or AI summaries were built in Stage 3.

## Deviations and open items

- Visual responsive inspection was not available in the in-app browser runtime; layout verification was limited to CSS breakpoints and component tests.
- The two large-dataset p95 cases for `q` and `status` warrant query/index profiling before production traffic. The local measurements are environment-sensitive.
- No other deviations from the Stage 3 scope were identified.
