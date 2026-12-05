# Verification rules

Verification statuses are set by deterministic rules. No AI model sets, changes or labels a status.

## Statuses

| Status | Meaning |
|---|---|
| Unverified | Only community mentions, or only one source family has reported the CVE so far. |
| Corroborated | At least two independent source families report the CVE. |
| Vendor-confirmed | A vendor, GitHub or OSV advisory exists. |
| Patched | An authoritative advisory lists a fixed version. |
| Disputed / Rejected | A source marks the CVE disputed or rejected. |

## Source families

Independence is judged by family, not by site. Mirrors and copies of the same record count once.

| Family | Examples |
|---|---|
| `cve-record` | NVD, CVE.org record |
| `kev` | CISA Known Exploited Vulnerabilities |
| `advisory` | GitHub Security Advisories, OSV.dev |
| `vendor` | Vendor advisory feeds |
| `community` | Hacker News, Mastodon, security news RSS |

EPSS is a score, not a report, so it does not count as a source for corroboration.

Evidence eligibility within the `advisory` family is source-aware:

- A GHSA record counts only when its raw GitHub `type` is `reviewed`. Unreviewed GHSA records remain stored for provenance, but do not count for rules, `source_count`, family corroboration or confidence.
- An OSV record whose ID belongs to a distribution tracker (including Debian, Ubuntu, USN, DSA, Red Hat, SUSE, Amazon Linux, Alpine, Gentoo, Fedora and FreeBSD tracker IDs) counts only when its raw `affected[].ranges` contains a non-empty range. A tracker record with no range, or only a not-affected statement, is not evidence.
- Other current OSV records and reviewed GHSA records remain advisory evidence; their source family counts once regardless of how many records match.

NVD and CISA KEV records retain the `cve-record` and `kev` families. They never count as `advisory` or `vendor` evidence.

## Rule order

Rules run in this order. The first that matches decides the status.

| Order | Rule id | Condition | Result |
|---|---|---|---|
| 1 | `r5_disputed` | NVD marks the CVE REJECTED or DISPUTED, or the maintainer disputes it in a vendor source | Disputed / Rejected |
| 2 | `r4_fixed_version` | An `advisory` or `vendor` record lists a fixed version | Patched |
| 3 | `r3_vendor_advisory` | An `advisory` or `vendor` record exists | Vendor-confirmed |
| 4 | `r2_two_sources` | Records from two or more non-community families exist | Corroborated |
| 5 | `r1_community_only` | Only `community` mentions exist | Unverified |

A CVE with a single `cve-record` or `kev` record and nothing else matches no rule. It is Unverified with rule id `no_match`, and the UI explains it as "Reported by one source so far." Targeted enrichment (fetching the CVE from the other authoritative sources by ID as soon as it is created) normally supplies a second family quickly, so this state should be short-lived for KEV entries.

## Allowed transitions

A status is a pure function of the current evidence. The rules are re-run whenever evidence changes, and the result is stored. Statuses are therefore not monotonic.

- **Up:** a status rises when new evidence arrives (Unverified, Corroborated, Vendor-confirmed, Patched).
- **To Disputed / Rejected:** from any state, when a dispute or rejection record appears.
- **Down, only on explicit retraction:** a status falls to the status the remaining evidence supports when a source explicitly retracts evidence. Explicit means a withdrawal marker from the source (GHSA `withdrawn_at`, OSV `withdrawn`), a record edited so it no longer states a fix, or a withdrawn dispute record.
- **Never down for absence:** a record missing from a fetch, an empty or partial response, a 304, a timeout, a source outage or stale data is not a retraction and never changes a status.

Every move is logged with its reason, including downgrades. A downgrade is shown in the verification trail and the public changelog like any other change.

## Confidence score

A number from 0 to 100 shown beside the status. It is separate from the status and does not change it.

| Component | Default weight | How it is scored |
|---|---|---|
| Source authority | 40 | Highest tier present: vendor 40, advisory 32, cve-record 24, kev 24, community 8 |
| Corroboration | 20 | 0 for one family, 10 for two, 20 for three or more non-community families |
| KEV listing | 20 | 20 if listed by CISA KEV, else 0 |
| EPSS | 10 | EPSS probability times 10, rounded |
| Freshness | 10 | 10 if updated in 7 days, scaling down to 0 at 90 days |

Weights live in configuration, not code. Changing a weight is logged in the changelog.

## Audit trail

Every status change writes a `verification_event`:

| Field | Content |
|---|---|
| `cve_id` | The CVE |
| `old_status`, `new_status` | Before and after |
| `rule_id` | The rule that fired |
| `evidence` | References to the `source_record` rows used |
| `reason` | Why the evaluation ran: `initial`, `evidence_added`, `evidence_changed`, `evidence_withdrawn`, `dispute_withdrawn`, `rule_change` |
| `confidence` | Score after the change |
| `created_at` | UTC timestamp |

The CVE page renders these events as the verification trail.

## Edge cases

- **Withdrawn advisory:** ignore its evidence, re-run the rules and store the resulting status, even if it is lower. Example: if the only advisory that listed a fixed version is withdrawn, Patched falls to Vendor-confirmed when another advisory remains, otherwise to the highest status the remaining families support. If the advisory is later restored, the status rises again.
- **Conflicting fixed versions:** list all, keep Patched, flag the conflict on the page.
- **Rejected after patch:** Disputed / Rejected wins (rule order 1).
- **Source outage:** never downgrade a status because a source is offline. Re-evaluate only on new data.
- **Rule or weight change:** re-run on all CVEs in a batch and log events with the rule version.

## AI boundary

An LLM may extract product names and CVE IDs from community posts and write a short summary. Those summaries are labelled "Summary generated by AI". An LLM output is never an input to a rule.

## Testing

Each rule has its own unit tests: one matching case, one non-matching case, and one precedence case. Fixtures are recorded source responses. A regression suite replays known CVEs and checks the status and confidence.

## Bulk re-verification

`reverify-all` re-evaluates every CVE in bounded batches using the current engine and writes `verification_event` rows with reason `rule_change` for status changes. It is idempotent: an unchanged status produces no duplicate event.

`verify-consistency` reports a violation count for every invariant: active advisory-linked CVEs must be disputed, patched or vendor-confirmed; active fixed-version evidence must be patched or disputed; every patched CVE must have current, non-withdrawn fixed-version advisory or vendor evidence; and every vendor-confirmed or patched CVE must have current, non-withdrawn advisory or vendor evidence. It exits non-zero on violations.
