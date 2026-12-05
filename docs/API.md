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

Filters: `q`, `status` (`unverified`, `corroborated`, `vendor_confirmed`, `patched`, `disputed`; repeatable), `severity` (`critical`, `high`, `medium`, `low`), `kev` (`true`), `min_epss`, `product`, `vendor`, `updated_since`, `sort` (`updated`, `severity`, `epss`, `confidence`), `limit`, `cursor`.

```json
{
  "items": [
    {
      "id": "CVE-2026-1234",
      "title": "Remote code execution in ExampleLib 2.x",
      "summary": "A vulnerability in ExampleLib 2.x.",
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

Adds `affected` (products and versions), `fixed_versions`, active normalized `advisories` (including source, advisory ID, aliases, affected and fixed versions, attribution and licence), `sources` (each includes its source `family`), `rule` (the rule that set the status, with a one-sentence explanation) and `links`. The `summary` description is present in both feed and detail responses.

### `GET /cves/{id}/events`

The verification trail, newest first.

```json
{
  "items": [
    {
      "old_status": "unverified",
      "new_status": "corroborated",
      "rule_id": "r2_two_sources",
      "reason": "evidence_added",
      "evidence": ["source_record:8841", "source_record:8852"],
      "confidence": 72,
      "created_at": "2026-11-27T09:20:00Z"
    }
  ]
}
```

`reason` is one of `initial`, `evidence_added`, `evidence_changed`, `evidence_withdrawn`, `dispute_withdrawn`, or `rule_change`; it is `null` for events written before the reason field was added. Downgrades appear in this same newest-first trail.

### `GET /cves/{id}/sources`

Source records for the CVE: name, family, fetched time, link, and optionally the raw payload (`?raw=true`).

### `GET /cves/{id}/community`

Linked community items. AI summaries include `"summary_ai": true`.

## Search

### `GET /search?q=`

Searches CVE IDs, titles, descriptions, products and vendors. Same response shape as `/cves`.

## Live threats (Phase 2)

All values are aggregated and time-bucketed. Locations are where traffic was observed, not who sent it.

### `GET /live/sources`

Feed status per source.

```json
{
  "items": [
    { "name": "Cloudflare Radar", "state": "live", "last_updated": "2026-11-29T10:14:00Z", "attribution": "Source: Cloudflare Radar" }
  ]
}
```

States: `live`, `delayed`, `offline`.

### `GET /live/hotspots?window=1h`

One entry per country for the window (`15m`, `1h`, `24h`).

```json
{
  "window": "1h",
  "items": [
    { "country": "DE", "count": 18, "latest_at": "2026-11-29T10:12:00Z", "top_type": "web_exploit_attempt" }
  ]
}
```

### `GET /live/hotspots/{country}?window=1h`

The details panel data: totals, a breakdown by type, and the latest signals.

```json
{
  "country": "DE",
  "count": 18,
  "by_type": [ { "type": "web_exploit_attempt", "count": 7 } ],
  "signals": [
    { "observed_at": "2026-11-29T10:12:00Z", "type": "web_exploit_attempt", "source": "Cloudflare Radar", "cve": "CVE-2026-1234" }
  ],
  "note": "Location comes from IP geolocation and can be wrong."
}
```

### `GET /live/signals?limit=10`

Latest signals across all countries. `cve` is null when the source gives none.

### `GET /live/stream`

Server-Sent Events. Event types: `signal`, `source_state`. Clients reconnect with `Last-Event-ID`.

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

`GET /meta/sources` returns `items` with `name`, `family`, `attribution`, `licence`, stored `state`, `last_attempt_at` (`last checked`), and `data_published_at`. `state_label` is `Not checked yet` when there has never been an attempt; the stored state is unchanged. `GET /meta/rules` returns the five ordered rules, the `no_match` behavior and the five configured confidence weights. `GET /changelog?limit=50&cursor=...` returns status changes newest first, including `reason`; `limit` is 1–100 and `next_cursor` is opaque and nullable.

`GET /health` returns `{"status":"ok","database":"ok","redis":"ok"}` only when PostgreSQL and Redis both respond. A failed dependency returns the documented error envelope with `database_unavailable` or `redis_unavailable`. API responses include an `X-Request-ID` header. Clients may send a 1–128 character request ID containing letters, digits, `.`, `_` or `-`; invalid values are replaced with a generated ID. JSON application logs include this ID and do not include request query strings or headers.

## Vendor disputes (Phase 3)

`POST /cves/{id}/disputes` with a reason and evidence links. The result is recorded as a `verification_event` and appears in `/changelog`.
