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
- Targeted enrichment requests do not update periodic `source_health` timestamps or fetch state.

## Vulnerability and advisory sources (MVP)

| Source | Provides | Access | Notes | Status |
|---|---|---|---|---|
| NVD | CVE records, CVSS, CPE, modified dates | REST API 2.0 at `services.nvd.nist.gov/rest/json/cves/2.0`, key sent in the `apiKey` header | 5 requests per rolling 30 seconds without a key, 50 with a free key. Page size up to 2000. Use `lastModStartDate` and `lastModEndDate` for incremental sync; targeted enrichment uses the `cveId` filter. Terms: nvd.nist.gov/general/legal-disclaimer | Checked |
| CISA KEV | Known exploited vulnerabilities | Public JSON download: `https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json`, linked by the [CISA KEV catalog](https://www.cisa.gov/known-exploited-vulnerabilities-catalog) | No authentication. `catalogVersion` and `dateReleased` identify the current release; CISA publishes no fixed update schedule. The CISA-linked [KEV licence](https://www.cisa.gov/sites/default/files/licenses/kev/license.txt) applies CC0 1.0 Universal and says linked third-party material retains its own terms; it also prohibits implying endorsement or using CISA/DHS marks. CC0 does not require attribution; VulnWatch attributes `Source: CISA Known Exploited Vulnerabilities Catalog` as a courtesy. No published request limit or polling guidance. VulnWatch polls every 6 hours with a descriptive User-Agent, well below any plausible limit. | Checked |
| OSV.dev | Advisories, affected ranges, fixed versions | Public GCS exports: `https://storage.googleapis.com/osv-vulnerabilities/modified_id.csv`, then `https://storage.googleapis.com/osv-vulnerabilities/{ecosystem}/{id}.json` | No authentication. The OSV API has no published request rate limit; the GCS export documents no numeric request quota. Poll the modified-ID index hourly and request only records newer than the stored success marker. Each run is bounded to 500 JSON record fetches; excluded ecosystems are skipped without consuming that fetch budget, and cursor progress includes excluded index rows so they cannot starve eligible records. OSV's official [export and licence listing](https://google.github.io/osv.dev/data/) gives per-ecosystem licences, including CC-BY 4.0, CC0 1.0, MIT, Apache 2.0, BSD and CC-BY-SA 4.0; its [FAQ](https://google.github.io/osv.dev/faq/) says the API has no rate limit and a 32 MiB HTTP/1.1 response limit. Chainguard/Wolfi includes CC-BY-NC-ND 4.0 and a separate commercial-scanner licence; exclude those records unless separately approved. Enrichment re-matches stored advisory aliases and makes no additional OSV request. Attribution and licence are upstream-specific; retain the OSV record/source links and display `Source: OSV.dev` with upstream attribution. | Checked |
| GitHub Security Advisories | Advisories, affected ranges, fixed versions | `GET https://api.github.com/advisories?per_page=100&sort=updated&direction=asc&modified=...` ([endpoint docs](https://docs.github.com/en/rest/security-advisories/global-advisories)) | Public advisories need no authentication; optional `GITHUB_TOKEN` raises the primary limit from 60 requests/hour unauthenticated to 5,000/hour for an authenticated user. GitHub also applies secondary limits. VulnWatch uses a Redis-shared limiter: periodic GHSA sync reserves 45 unauthenticated requests/hour (4000 with a token) and targeted enrichment is budgeted from 15 unauthenticated requests/hour (1000 with a token). 403/429 responses store only status, remaining/reset/retry headers and a sanitised message in `source_health.last_error`, then Celery retries by countdown instead of sleeping in a worker. `Retry-After` or `X-RateLimit-Reset` takes precedence over fixed backoff. Increment by `modified`; poll every 30 minutes. Targeted enrichment filters on the documented `cve_id` parameter. The GitHub Advisory Database is CC BY 4.0, with no non-commercial restriction stated ([GitHub terms](https://docs.github.com/en/site-policy/github-terms/github-terms-for-additional-products-and-features)). Attribute with a link to `https://github.com/advisories` or the individual advisory. | Checked |
| EPSS (FIRST) | Exploit prediction probability and percentile | Daily CSV: `https://epss.empiricalsecurity.com/epss_scores-current.csv.gz` (linked by FIRST's official [Get the Data](https://www.first.org/epss/data) page); EPSS API: `https://api.first.org/data/v1/epss` ([API docs](https://api.first.org/epss/)) | No authentication. FIRST publishes scores daily. The API allows comma-separated CVE IDs up to 2,000 characters and has a public limit of 1,000 requests/minute, but FIRST says not to use the API for bulk downloads or to keep a local copy in sync; use the daily CSV for VulnWatch's database update. The public data is free; attribution is requested. FIRST [Services Terms](https://www.first.org/about/policies/terms) permit content use for vulnerability disclosure, cybersecurity incident response or preventative cybersecurity only; no explicit non-commercial restriction is stated, but other purposes need prior written permission. Attribute `EPSS maintained by FIRST.org's EPSS SIG; scores generated by Empirical Security.` | Checked |
| Vendor feeds | Vendor advisories, fixed versions | RSS or JSON per vendor | Add one vendor at a time. Record each vendor's terms. | To confirm |

### Advisory evidence eligibility

VulnWatch retains raw GHSA responses, including `unreviewed` records, for source history and provenance. Only GHSA records whose raw `type` is `reviewed` count toward verification rules, `source_count`, corroboration or confidence. Periodic ingestion does not rely on GitHub's implicit type default; the stored `type` field is checked by the deterministic evidence engine.

OSV records whose IDs belong to distribution trackers (including Debian, Ubuntu, USN, DSA, Red Hat, SUSE, Amazon Linux, Alpine, Gentoo, Fedora and FreeBSD tracker IDs) count only when their raw `affected[].ranges` has at least one non-empty range. Records with no range, including not-affected tracker entries, remain stored but do not count toward rules, `source_count`, corroboration or confidence.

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
| Cloudflare Radar | Network-layer and application-layer attack share by target country | `GET https://api.cloudflare.com/client/v4/radar/attacks/layer3/top/locations/target` and `GET https://api.cloudflare.com/client/v4/radar/attacks/layer7/top/locations/target`; [Radar API reference](https://developers.cloudflare.com/api/resources/radar/subresources/attacks/). Authentication is `Authorization: Bearer …`; token needs Account → Radar → Read only ([official first-request guide](https://developers.cloudflare.com/radar/get-started/first-request/)). Each request supplies an explicit `dateStart`/`dateEnd` pair aligned to one 15-minute bucket. | Both responses report relative percentage shares, not event counts. L7 target country uses the attacked zone's billing country when available. The response's `meta.lastUpdated` supplies the source data time. Poll each endpoint every 15 minutes. If fewer than 96 complete 15-minute bucket pairs exist in the preceding 24 hours, fill missing buckets oldest first, up to 96 buckets per run; after 24-hour coverage is complete, poll forward. Each bucket takes two requests, paced at one request per second, so a full backfill uses up to 192 requests over about 3 minutes 12 seconds, well below Cloudflare's documented global limit of 1,200 requests per five minutes per user/token (plus a 200 requests/second per-IP limit). Honor `Ratelimit` and `Retry-After` ([rate limits](https://developers.cloudflare.com/fundamentals/api/reference/limits/)). Emit a `traffic_change` signal only when one country's absolute share changes by at least 5 percentage points between adjacent buckets; smaller fluctuations produce no signal. Use a 3-hour data-age allowance, based on the observed maximum 2-hour-13-minute publication lag across 280 source records plus headroom. Radar API data is **CC BY-NC 4.0**, so commercial use is excluded absent separate permission. Attribute every presentation as `Source: Cloudflare Radar` with a link to [Radar](https://radar.cloudflare.com/). | Checked |
| abuse.ch (URLhaus, ThreatFox) | Malware distribution and C2 indicators | URLhaus `GET https://urlhaus-api.abuse.ch/v1/urls/recent/limit/1000/` (up to 1,000 entries from the past 3 days); ThreatFox `POST https://threatfox-api.abuse.ch/api/v1/` with JSON `query=get_iocs&days=1` ([URLhaus API](https://urlhaus-api.abuse.ch/), [ThreatFox API](https://threatfox.abuse.ch/api/)) | Both require a free `Auth-Key` HTTP header. URLhaus says recent additions are capped at 1,000; ThreatFox `get_iocs` accepts 1–7 days. The APIs publish no numeric request quota or poll interval. VulnWatch polls both every 5 minutes (URLhaus database exports are generated every 5 minutes; ThreatFox's query is bounded to one day to keep each poll bounded), with a 15-minute data-age allowance and one-second pacing between requests. Community API use is free under abuse.ch fair-use principles; commercial or for-profit use may require a paid enhanced API. The reviewed official pages state no standalone attribution requirement or separate dataset licence; VulnWatch displays `Source: abuse.ch` and links each signal to the corresponding URLhaus or ThreatFox entry. | Checked |
| ransomware.live | Ransomware leak-site victim posts, groups | PRO API at `api-pro.ransomware.live` with a free personal key in the `X-API-KEY` header | Terms updated 19 August 2026. **Attribution required** ("Source: Ransomware.live" with a link). **Commercial use needs explicit authorisation.** Do not relay users' queries to them; serve from your own cache. No SLA. A legacy free API exists with tight limits and is for personal use only. | Checked |
| SANS ISC / DShield | Scanning activity | Public API at `isc.sans.edu/api` | Confirm limits and terms. | To confirm |
| GreyNoise | Scanner and exploitation activity with CVE tags | Community API | Confirm free-tier limits and terms. | To confirm |

#### Live map geography

The dot mask in `frontend/lib/landMask.ts` copies the `LR` string from
`docs/vulnwatch-prototype.html` as requested. Country label coordinates in
`frontend/lib/countryCentroids.ts` come from Natural Earth 1:110m Admin 0 map-unit label points
and the companion tiny-country point dataset. Natural Earth is public domain
([official cultural-vector download](https://www.naturalearthdata.com/downloads/110m-cultural-vectors/)).
The table includes all 205 unique ISO alpha-2 codes present in those two Natural Earth layers.

### What real live data looks like

The prototype shows per-event signals because that makes the interface easy to design. Real feeds are different:

| Prototype element | Production source and shape |
|---|---|
| Map point per country | Radar top target locations for a time window, with relative percentage shares |
| Point size | Highest per-layer mean share of observed traffic within the selected window; not an event count |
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
