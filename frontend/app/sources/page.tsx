"use client";

import { useEffect, useState } from "react";
import { getSources } from "@/lib/api";
import type { SourceHealthItem } from "@/lib/api";
import { formatUtcDate, formatUtcTime } from "@/lib/dates";

const SOURCE_TERMS: Record<string, string> = {
  cisa_kev: "https://www.cisa.gov/sites/default/files/licenses/kev/license.txt",
  nvd: "https://nvd.nist.gov/general/terms-of-use",
  ghsa: "https://docs.github.com/en/rest/security-advisories/global-advisories",
  osv: "https://google.github.io/osv.dev/data/",
  epss: "https://www.first.org/about/policies/terms",
  cloudflare_radar: "https://developers.cloudflare.com/radar/",
  abusech: "https://urlhaus.abuse.ch/api/",
};

const FAILURE_VISIBLE_MS = 7 * 24 * 60 * 60 * 1000;

function hasRecentFailure(source: SourceHealthItem, now: number): boolean {
  if (!source.last_failure_at) return false;
  const failureTime = Date.parse(source.last_failure_at);
  return Number.isFinite(failureTime) && now >= failureTime && now - failureTime <= FAILURE_VISIBLE_MS;
}

function stateMarker(source: SourceHealthItem): string {
  if (source.state_label === "Not checked yet") return "— Not checked yet";
  if (source.state === "live") return "● Live";
  if (source.state === "delayed") return "◐ Delayed";
  return "○ Offline";
}

export default function SourcesPage() {
  const [sources, setSources] = useState<SourceHealthItem[]>([]);
  const [error, setError] = useState<string | null>(null);
  const [loading, setLoading] = useState(true);
  const [retry, setRetry] = useState(0);

  useEffect(() => {
    let active = true;
    void getSources()
      .then(({ items }) => { if (active) setSources(items); })
      .catch((loadError: unknown) => {
        if (active) setError(loadError instanceof Error ? loadError.message : "Couldn't load source status.");
      })
      .finally(() => { if (active) setLoading(false); });
    return () => { active = false; };
  }, [retry]);

  return (
    <main className="page-shell directory-page">
      <header className="directory-heading">
        <h1>Sources and their status</h1>
        <p>See when each source was checked, when its data was published, and how it may be reused.</p>
      </header>
      {error ? (
        <div className="feed-message" role="alert">
          <h2>Couldn&apos;t load source status</h2><p>{error} Try again in a few minutes.</p>
          <button className="button-primary" type="button" onClick={() => { setError(null); setLoading(true); setRetry((value) => value + 1); }}>Try again</button>
        </div>
      ) : loading ? (
        <p className="directory-message" role="status">Loading source status.</p>
      ) : sources.length ? (
        <section className="source-directory" aria-label="Configured source health records">
          {sources.map((source) => (
            <article className="source-entry" key={source.source}>
              <div className="source-entry-heading">
                <div><h2>{source.name}</h2><p className="source-meta">{source.family} <small>{source.source}</small></p></div>
                <span className="source-state">
                  <span>{stateMarker(source)}</span>
                  {formatUtcTime(source.data_published_at) && (
                    <small>Data up to {formatUtcTime(source.data_published_at)} UTC</small>
                  )}
                </span>
              </div>
              <dl className="source-times">
                <div><dt>Last checked</dt><dd>{formatUtcDate(source.last_attempt_at)}</dd></div>
                <div><dt>Last successful fetch</dt><dd>{formatUtcDate(source.last_success_at)}</dd></div>
                <div><dt>Data published</dt><dd>{formatUtcDate(source.data_published_at)}</dd></div>
              </dl>
              {source.last_error && <p className="source-error">Latest check: {source.last_error}</p>}
              {hasRecentFailure(source, Date.now()) && (
                <p className="source-error">
                  Last failure: {source.last_failure_reason} · {formatUtcDate(source.last_failure_at)}
                </p>
              )}
              {source.attribution && <p className="source-attribution">{source.attribution}</p>}
              {source.licence && <p className="source-licence">Licence: {source.licence}</p>}
              {SOURCE_TERMS[source.source] && <a href={SOURCE_TERMS[source.source]} rel="noreferrer" target="_blank">Official terms and source documentation</a>}
            </article>
          ))}
        </section>
      ) : (
        <div className="feed-message empty-state"><h2>No sources are configured yet.</h2></div>
      )}
    </main>
  );
}
