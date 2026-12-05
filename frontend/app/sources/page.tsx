"use client";

import { useEffect, useState } from "react";
import { getSources } from "@/lib/api";
import type { SourceHealthItem } from "@/lib/api";

function formatDate(value: string | null): string {
  return value ? new Date(value).toLocaleString() : "Not available";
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
        <section className="source-directory" aria-label="Data sources">
          {sources.map((source) => (
            <article className="source-entry" key={source.source}>
              <div className="source-entry-heading">
                <div><h2>{source.name}</h2><p>{source.family} · {source.source}</p></div>
                <span className="source-state">{stateMarker(source)}</span>
              </div>
              <dl className="source-times">
                <div><dt>Last checked</dt><dd>{formatDate(source.last_attempt_at)}</dd></div>
                <div><dt>Last successful fetch</dt><dd>{formatDate(source.last_success_at)}</dd></div>
                <div><dt>Data published</dt><dd>{formatDate(source.data_published_at)}</dd></div>
              </dl>
              {source.last_error && <p className="source-error">Latest check: {source.last_error}</p>}
              {source.attribution && <p className="source-attribution">{source.attribution}</p>}
              {source.licence && <p className="source-licence">Licence: {source.licence}</p>}
            </article>
          ))}
        </section>
      ) : (
        <div className="feed-message empty-state"><h2>No sources are configured yet.</h2></div>
      )}
    </main>
  );
}
