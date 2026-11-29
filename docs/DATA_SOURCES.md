# Data sources

Every source has its own access method, limits and terms. This document records what is known and what must be checked before a source is enabled.

**Status key:** *Checked* means the facts below were confirmed from the source's own documentation or terms in November 2026. *To confirm* means the endpoint and behaviour are expected but licence, limits and keys must be verified before use. Terms change, so re-check before launch.

## Ingestion principles

- Store every response in `source_record` with fetched time and a content hash. Skip unchanged records.
- Ingestion is idempotent. Re-running a task never duplicates data.
- Use incremental sync (modified-since) where the source offers it.
- Back off on 403, 429 and 5xx responses. Record failures in `source_health`.
- One source failing never blocks another.
- Send a descriptive User-Agent. Keep API keys in environment variables.
- Store attribution text and licence per source and show it in the product.

## Vulnerability and advisory sources (MVP)

| Source | Provides | Access | Notes | Status |
|---|---|---|---|---|
| NVD | CVE records, CVSS, CPE, modified dates | REST API 2.0 at `services.nvd.nist.gov/rest/json/cves/2.0`, key sent in the `apiKey` header | 5 requests per rolling 30 seconds without a key, 50 with a free key. Page size up to 2000. Use `lastModStartDate` and `lastModEndDate` for incremental sync. Terms: nvd.nist.gov/general/legal-disclaimer | Checked |
| CISA KEV | Known exploited vulnerabilities | JSON feed from cisa.gov | Poll a few times per day. Confirm feed URL and reuse terms with CISA. | To confirm |
| OSV.dev | Advisories, affected ranges, fixed versions | Public API at `api.osv.dev` | Confirm rate limits and licence per ecosystem. | To confirm |
| GitHub Security Advisories | Advisories, fixed versions | GitHub REST API `/advisories` | Authenticated requests recommended. Confirm limits and terms. | To confirm |
| EPSS (FIRST) | Exploit prediction probability | `api.first.org/data/v1/epss` | Scores update daily. Confirm usage and attribution terms. | To confirm |
| Vendor feeds | Vendor advisories, fixed versions | RSS or JSON per vendor | Add one vendor at a time. Record each vendor's terms. | To confirm |

## Community sources (Phase 2)

| Source | Provides | Access | Notes | Status |
|---|---|---|---|---|
| Hacker News | Discussion threads | Official Firebase API or Algolia search | Match CVE IDs in titles and text. Confirm terms. | To confirm |
| Mastodon | Posts from security accounts | Public timelines or hashtag feeds per instance | Respect each instance's rules and rate limits. Only public posts. | To confirm |
| Security news RSS | Articles | RSS feeds | Store link, title and short excerpt only. Do not copy articles. | To confirm |

Community items are never used as authoritative evidence. AI summaries are labelled.

## Live threat sources (Phase 2)

| Source | Provides | Access | Notes | Status |
|---|---|---|---|---|
| Cloudflare Radar | Layer 3 and layer 7 attack time series, summaries, top origin and target locations, outages | REST API under `api.cloudflare.com/client/v4/radar/attacks/`, free API token as a Bearer header | Aggregated, not per event. Intervals of 15 minutes, 1 hour, 1 day, 1 week. Responses include a last-updated time. **Data is CC BY-NC 4.0**: attribution required and no commercial use. | Checked |
| abuse.ch (URLhaus, ThreatFox, others) | Malicious URLs and indicators of compromise | APIs and exports. A **free Auth-Key is required** and sent in the `Auth-Key` header | Requests without a key are rejected, and an invalid key returns 403. Exports are refreshed about every 5 minutes. Read the terms of use of each platform. | Checked |
| ransomware.live | Ransomware leak-site victim posts, groups | PRO API at `api-pro.ransomware.live` with a free personal key in the `X-API-KEY` header | Terms updated 19 August 2026. **Attribution required** ("Source: Ransomware.live" with a link). **Commercial use needs explicit authorisation.** Do not relay users' queries to them; serve from your own cache. No SLA. A legacy free API exists with tight limits and is for personal use only. | Checked |
| SANS ISC / DShield | Scanning activity | Public API at `isc.sans.edu/api` | Confirm limits and terms. | To confirm |
| GreyNoise | Scanner and exploitation activity with CVE tags | Community API | Confirm free-tier limits and terms. | To confirm |

### What real live data looks like

The prototype shows per-event signals because that makes the interface easy to design. Real feeds are different:

| Prototype element | Production source and shape |
|---|---|
| Map point per country | Radar top origin or target locations for a time window, with country totals |
| Signal count | Summed observation counts in the selected window, not individual events |
| Latest signals list | Mix of Radar aggregate changes (for example elevated layer 7 activity toward a country), abuse.ch indicators, and scanner CVE tags |
| Feed status chips | `source_health` from the last successful fetch and the source's own last-updated time |
| CVE link on a signal | Present only when the source tags a CVE (for example scanner data) |

Signal rows in production should read as aggregates or indicators, for example "Elevated application-layer attack traffic toward Germany, source: Cloudflare Radar, 20 minutes ago".

## Live source states

| State | Rule |
|---|---|
| Live | Last successful fetch within 1.5 times the source's poll interval. Live threat feeds (`max_data_age_seconds` set, default 300) also need the source's own last-updated time within that age. |
| Delayed | Last success is older than 1.5 poll intervals but within the grace period, or (live threat feeds) the source's own data is older than `max_data_age_seconds` |
| Offline | No successful fetch within the grace period (`grace_intervals` poll intervals, default 3) |

The source's own published time is shown separately as "Data published". For catalogue sources such as CISA KEV, which change a few times a week, it does not decide the state.

Always show the state word, a marker shape and the age. Never imply the data is complete.

## Attribution and licence handling

- Keep `attribution_text` and `licence` fields per source in configuration.
- Show attribution on the CVE page, the Live threats page and in the footer.
- A source marked non-commercial (Cloudflare Radar data) limits what the project may do. Keep VulnWatch non-commercial, or obtain permission, before adding paid tiers.
- For ransomware.live, obtain authorisation before any commercial or business use.

## Before enabling a source

1. Read its current terms and rate limits.
2. Record limits, key requirements and attribution in this file.
3. Add an ingestion module and tests using recorded responses.
4. Add the source to the footer and the sources page.
5. Set poll interval, grace period and a `source_health` entry.
