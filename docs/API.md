# VulnWatch API (draft v0.1)

Base URL: `/api/v1`. JSON only. This is a draft contract; update it in the same change as any code.

## Conventions

- **Pagination:** cursor based. Request `limit` (default 25, max 100) and `cursor`. Responses include `next_cursor` or `null`.
- **Dates:** ISO 8601, UTC.
- **IDs:** CVE IDs in uppercase in bodies (`CVE-2026-1234`), lowercase allowed in paths.
- **Rate limits:** public endpoints allow 120 requests per client per minute. `X-RateLimit-Limit` is `120`; `X-RateLimit-Remaining` is the requests left in the current minute; `X-RateLimit-Reset` is the Unix timestamp when the fixed window resets. Exceeding the limit returns 429 with `Retry-After` in seconds. Redis shares counters across API replicas; if Redis is unavailable, the API falls back to process-local counters, so limits are not shared across replicas until Redis recovers.
- **Frontend origin:** set `FRONTEND_ORIGIN` to the single browser origin allowed to call the public API (default `http://localhost:3000`).
- **Auth:** public endpoints need no key. Watchlists and alerts need a session or an API key in `Authorization: Bearer <key>` (Phase 2 and 3).
- **Errors:** `{ "error": { "code": "not_found", "message": "No CVE with that ID." } }`

| Status | Meaning |
|---|---|
| 400 | Invalid parameter |
| 401 | Missing or invalid credentials |
| 404 | Not found |
| 429 | Rate limited |
| 500 | Server error |

## Vulnerabilities

### `GET /cves`

Filters: `q`, `status` (`unverified`, `corroborated`, `vendor_confirmed`, `patched`, `disputed`; repeatable), `severity` (`critical`, `high`, `medium`, `low`), `kev` (`true`), `min_epss`, `product`, `vendor`, `updated_since`, `include_pending` (`true` to include CVEs whose title, description and CVSS score are all pending), `sort` (`updated`, `severity`, `epss`, `confidence`), `limit`, `cursor`.

Pending-detail CVEs are excluded by default unless an active, reviewed GitHub Security Advisory has a usable summary. The API fills missing title and description from the most recently modified such GHSA; `details_source` is `GitHub Security Advisories` when it supplies either field and is `null` otherwise. CVEs without NVD text or a usable reviewed GHSA summary require `include_pending=true`. This display fallback does not alter verification evidence or status.

```json
{
  "items": [
    {
      "id": "CVE-2026-1234",
      "title": "Remote code execution in ExampleLib 2.x",
      "summary": "A vulnerability in ExampleLib 2.x.",
      "details_source": null,
      "status": "corroborated",
      "confidence": 72,
      "cvss": { "score": 9.8, "severity": "critical" },
      "epss": 0.71,
      "kev": true,
      "source_count": 3,
      "source_family_count": 2,
      "updated_at": "2026-11-27T09:20:00Z"
    }
  ],
  "next_cursor": null
}
```

`source_count` is the number of distinct source records; `source_family_count` is the number of independent evidence families. The feed uses the family count to identify CVEs still reported by only one family.
`summary` is the CVE description and may be `null` while NVD details are pending.

### `GET /cves/{id}`

Adds `affected` (products and versions), `fixed_versions`, active normalized `advisories` (including source, advisory ID, aliases, affected and fixed versions, attribution and licence), `sources` (each includes its source `family`, opaque `source_record_id`, fetched time, link and attribution), `rule` (the rule that set the status, with a one-sentence explanation), `details_source` and `links`. The `summary` description is present in both feed and detail responses. The source record ID is included so clients can resolve event evidence references without exposing internal IDs in user-facing text.

### `GET /cves/{id}/events`

The verification trail, newest first. Bulk `rule_change` events are excluded from this feed so evidence-driven transitions appear first. They remain available from the grouped endpoint below.

```json
{
  "items": [
    {
      "old_status": "unverified",
      "new_status": "corroborated",
      "rule_id": "r2_two_sources",
      "rule_version": "1",
      "reason": "evidence_added",
      "evidence": ["source_record:8841", "source_record:8852"],
      "confidence": 72,
      "created_at": "2026-11-27T09:20:00Z"
    }
  ]
}
```

`reason` is one of `initial`, `evidence_added`, `evidence_changed`, `evidence_withdrawn`, `dispute_withdrawn`, or `rule_change`; it is `null` for events written before the reason field was added. `rule_version` identifies the verification rule set used for this evaluation. Evidence references retain opaque source record IDs for client-side resolution. Downgrades appear in this same newest-first trail.

### `GET /changelog/rule-re-evaluations`

Returns one item per verification rule-set version and UTC day. Each item includes the total CVE count, timestamp of the latest event, and distinct rule IDs for expandable detail. `limit` defaults to 100 and is capped at 500; a `next_cursor` field is reserved and currently `null` because this aggregate list is bounded by rule deployments rather than CVE count.

### `GET /cves/{id}/sources`

Source records for the CVE: name, family, fetched time, link, and optionally the raw payload (`?raw=true`).

### `GET /cves/{id}/community`

Linked community items. AI summaries include `"summary_ai": true`.

## Search

### `GET /search?q=`

Searches CVE IDs, titles, descriptions, products and vendors. Same response shape as `/cves`.

## Live threats (Stage 4)

All observations are aggregated and time-bucketed. Cloudflare Radar ingestion uses the network-layer and
application-layer `/top/locations/target` endpoints with explicit 15-minute `dateStart`/`dateEnd` buckets.
Country codes identify target or observed locations only.
The API never returns origin countries or raw indicator URLs, IPs or hashes. Records are retained for 30 days
for `attack_observation` and 14 days for `live_signal`.

All REST routes below use the public API quota of 120 requests per client per minute and return
`X-RateLimit-Limit`, `X-RateLimit-Remaining` and `X-RateLimit-Reset` headers. Responses include
`demo_data`; when synthetic sources are active the API also returns `X-Data-Mode: Demo data`. Demo-only
aggregates and signals are returned during demo mode and are never combined with real observations.

### `GET /live/sources`

Returns live feed health, terms and attribution. `state_label` is `Not checked yet` when there has never
been an attempt; otherwise it is one of `live`, `delayed` or `offline`.

```json
{
  "items": [
    {
      "source": "cloudflare_radar",
      "name": "Cloudflare Radar",
      "state": "live",
      "state_label": "live",
      "last_attempt_at": "2026-11-29T10:15:00Z",
      "last_updated": "2026-11-29T10:14:00Z",
      "data_published_at": "2026-11-29T10:14:00Z",
      "age_seconds": 60,
      "attribution": "Source: Cloudflare Radar",
      "licence": "CC BY-NC 4.0; non-commercial use only"
    }
  ],
  "demo_data": false
}
```

### `GET /live/hotspots?window=15m|1h|24h`

Returns one point per target country. For Radar `value` is a percentage, not an event count. For each
country and attack type the API takes the mean of the source bucket values inside the window; its point
value is the highest of those per-type means. This preserves each layer's percentage denominator.

```json
{
  "window": "1h",
  "unit": "share_percent",
  "legend": "Point size shows the highest mean layer share of observed attack traffic toward that country in the selected window. Brighter points were observed more recently.",
  "items": [
    { "country": "DE", "value": 18.0, "unit": "share_percent", "latest_at": "2026-11-29T10:12:00Z", "top_type": "network_layer" }
  ],
  "demo_data": false
}
```

### `GET /live/hotspots/{country}?window=1h`

Returns the same aggregation and per-type values plus up to five latest sanitized signals for that target
country. An empty aggregate returns value zero and empty `by_type` and `signals` lists.

### `GET /live/signals?limit=10&source=abusech`

Returns 1–100 sanitized signals. `source` is optional and accepts `cloudflare_radar` or `abusech`.
The unfiltered list includes the newest item from each source, then prioritizes CVE-linked signals and
newer Radar observations. Abuse.ch contributes one summary per signal type and 15-minute bucket, plus
at most one CVE-linked signal per CVE per UTC day; it never exposes one row per indicator. Each item
contains its source name and attribution, age, target country (if supplied), optional CVE link and safe
source landing page. Indicator URLs, IPs, domains and hashes remain internal to `source_record.payload`.
ThreatFox host country metadata is removed before storage and neither REST nor SSE returns origin geography.

The live page attributes Radar as `Source: Cloudflare Radar` (CC BY-NC 4.0) and abuse.ch as `Source: abuse.ch`.
Radar percentages are shares of observed attack traffic; abuse.ch indicators do not provide a target location,
so their `target_country` is null.

### `GET /live/stream`

Server-Sent Events use Redis pub/sub so updates reach all API workers. Event types are `signal` and
`source_state`. A new connection receives current source-state snapshots. Numeric `Last-Event-ID` resumes
signal replay, limited to the latest 100 summary/Radar records after that ID. Abuse.ch SSE events use only
15-minute summaries and daily CVE-linked signals, never individual indicators. The server sends heartbeat comments every
15 seconds. Streams are not charged against the REST quota; Redis leases cap each client to
`LIVE_STREAM_LIMIT` concurrent streams (default 3). Redis unavailability returns 503.

## Watchlists and alerts (Phase 2)

| Method and path | Purpose |
|---|---|
| `GET /watchlists` | List the user's watchlists |
| `POST /watchlists` | Create a watchlist (`name`, `products`, `vendors`, `keywords`, `min_severity`, `statuses`) |
| `PATCH /watchlists/{id}` | Update |
| `DELETE /watchlists/{id}` | Delete |
| `POST /watchlists/{id}/channels` | Add an email, webhook or RSS channel |
| `GET /watchlists/{id}/feed.xml` | RSS feed for the watchlist |

Webhook payloads are signed with an HMAC header and include the CVE, the change and the new status.

## Metadata

| Path | Purpose |
|---|---|
| `GET /meta/sources` | Data sources with attribution and licence |
| `GET /meta/rules` | Verification rules and weights currently in use |
| `GET /changelog` | Public log of status changes and rule changes |
| `GET /health` | Liveness and PostgreSQL and Redis connectivity check |

`GET /meta/sources` returns `items` with `name`, `family`, `attribution`, `licence`, stored `state`, `last_attempt_at` (`last checked`), `last_failure_at`, `last_failure_reason`, and `data_published_at`. `data_published_at` is the source's own published/update timestamp (for Radar, `result.meta.lastUpdated`); `last_success_at`/`last_updated` is when VulnWatch successfully fetched it. The Sources and Live pages label `data_published_at` as “Data up to”. Failure reason contains only a sanitized exception class or HTTP status. The Sources page shows the most recent failure only when it occurred within the last seven days. `state_label` is `Not checked yet` when there has never been an attempt; the stored state is unchanged. `GET /meta/rules` returns the five ordered rules, the `no_match` behavior and the five configured confidence weights. `GET /changelog?limit=50&cursor=...` returns status changes newest first, including `reason`; `limit` is 1–100 and `next_cursor` is opaque and nullable.

`GET /health` returns `{"status":"ok","database":"ok","redis":"ok"}` only when PostgreSQL and Redis both respond. A failed dependency returns the documented error envelope with `database_unavailable` or `redis_unavailable`. API responses include an `X-Request-ID` header. Clients may send a 1–128 character request ID containing letters, digits, `.`, `_` or `-`; invalid values are replaced with a generated ID. JSON application logs include this ID and do not include request query strings or headers.

## Vendor disputes (Phase 3)

`POST /cves/{id}/disputes` with a reason and evidence links. The result is recorded as a `verification_event` and appears in `/changelog`.
