"use client";

import { useCallback, useEffect, useMemo, useState } from "react";
import type { CveFeedItem, CveListResponse } from "@/lib/api";
import { getCves } from "@/lib/api";
import FeedRow from "@/components/FeedRow";
import Filters from "@/components/Filters";
import SearchBox from "@/components/SearchBox";
import { type VerificationStatus } from "@/lib/tokens";

export default function FeedPage() {
  const [query, setQuery] = useState("");
  const [selectedStatuses, setSelectedStatuses] = useState<VerificationStatus[]>([]);
  const [severity, setSeverity] = useState("");
  const [kev, setKev] = useState(false);
  const [minEpss, setMinEpss] = useState("");
  const [includePending, setIncludePending] = useState(false);
  const [items, setItems] = useState<CveFeedItem[]>([]);
  const [nextCursor, setNextCursor] = useState<string | null>(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);
  const filterKey = useMemo(
    () => JSON.stringify([query, selectedStatuses, severity, kev, minEpss, includePending]),
    [query, selectedStatuses, severity, kev, minEpss, includePending],
  );

  const load = useCallback(async (append: boolean, pageCursor?: string) => {
    setLoading(true);
    setError(null);
    const params = new URLSearchParams({ limit: "25", sort: "updated" });
    if (query.trim()) params.set("q", query.trim());
    selectedStatuses.forEach((status) => params.append("status", status));
    if (severity) params.set("severity", severity);
    if (kev) params.set("kev", "true");
    if (minEpss) params.set("min_epss", minEpss);
    if (includePending) params.set("include_pending", "true");
    if (append && pageCursor) params.set("cursor", pageCursor);
    try {
      const response: CveListResponse = await getCves(params);
      setItems((current) => append ? [...current, ...response.items] : response.items);
      setNextCursor(response.next_cursor);
    } catch (loadError) {
      setError(loadError instanceof Error ? loadError.message : "Couldn't load advisories. Try again in a few minutes.");
      if (!append) setItems([]);
    } finally {
      setLoading(false);
    }
  }, [query, selectedStatuses, severity, kev, minEpss, includePending]);

  useEffect(() => {
    const timer = window.setTimeout(() => { void load(false); }, 180);
    return () => window.clearTimeout(timer);
  }, [filterKey, load]);

  const toggleStatus = (status: VerificationStatus) => {
    setSelectedStatuses((current) => current.includes(status)
      ? current.filter((item) => item !== status)
      : [...current, status]);
  };

  const loadMore = () => {
    if (!nextCursor || loading) return;
    void load(true, nextCursor);
  };

  return (
    <main className="page-shell feed-page">
      <section className="feed-intro">
        <h1>Vulnerabilities, with their proof</h1>
        <p>Find a CVE or product, then inspect the sources behind its status.</p>
        <SearchBox value={query} onChange={setQuery} />
        <div className="category-tabs" role="group" aria-label="Quick feed filters">
          <button className={`category-tab${!kev && !selectedStatuses.length ? " active" : ""}`} type="button" aria-pressed={!kev && !selectedStatuses.length} onClick={() => { setKev(false); setSelectedStatuses([]); }}>All</button>
          <button className={`category-tab${kev ? " active" : ""}`} type="button" aria-pressed={kev} onClick={() => setKev((value) => !value)}>Exploited</button>
          <button className={`category-tab${selectedStatuses.length === 1 && selectedStatuses[0] === "patched" ? " active" : ""}`} type="button" aria-pressed={selectedStatuses.length === 1 && selectedStatuses[0] === "patched"} onClick={() => setSelectedStatuses(["patched"])}>Newly patched</button>
          <button className={`category-tab${selectedStatuses.length === 1 && selectedStatuses[0] === "disputed" ? " active" : ""}`} type="button" aria-pressed={selectedStatuses.length === 1 && selectedStatuses[0] === "disputed"} onClick={() => setSelectedStatuses(["disputed"])}>Disputed</button>
        </div>
      </section>
      <div className="feed-layout">
        <Filters
          selected={selectedStatuses}
          onToggle={toggleStatus}
          severity={severity}
          onSeverity={setSeverity}
          kev={kev}
          onKev={setKev}
          minEpss={minEpss}
          onMinEpss={setMinEpss}
          includePending={includePending}
          onIncludePending={setIncludePending}
        />
        <section className="feed-results" aria-label="Vulnerability feed" aria-busy={loading}>
          <div className="feed-columns" aria-hidden="true">
            <span>Vulnerability</span><span>Verification</span><span>Severity</span><span>EPSS</span>
          </div>
          {error && !items.length ? (
            <div className="feed-message" role="alert">
              <h2>Couldn&apos;t load advisories</h2><p>{error} Try again in a few minutes.</p>
              <button className="button-primary" type="button" onClick={() => void load(false)}>Try again</button>
            </div>
          ) : items.length ? (
            <>
              {error && <div className="directory-error" role="alert">
                <p>{error}</p>
                {nextCursor && <button className="text-button" type="button" onClick={() => void load(true, nextCursor)}>Try loading more again</button>}
              </div>}
              <div className="feed-list">{items.map((item) => <FeedRow key={item.id} item={item} />)}</div>
              {nextCursor && <button className="button-secondary load-more" onClick={loadMore} type="button">Load more vulnerabilities</button>}
            </>
          ) : loading ? (
            <div className="feed-message" role="status" aria-live="polite"><h2>Loading vulnerabilities</h2><p>Checking the latest source records.</p></div>
          ) : (
            <div className="feed-message empty-state">
              <h2>No results{query.trim() ? ` for “${query.trim()}”` : " yet"}.</h2>
              <p>{query.trim() ? "Check the spelling, or search by CVE ID such as CVE-2026-1234." : "Try broadening your filters or search by a CVE ID, product or vendor."}</p>
              <button
                className="text-button"
                type="button"
                onClick={() => { setQuery(""); setSelectedStatuses([]); setSeverity(""); setKev(false); setMinEpss(""); setIncludePending(false); }}
              >Clear filters</button>
            </div>
          )}
        </section>
      </div>
      <section className="stage-note" aria-label="Stage 1 scope">
        <h2>Evidence before conclusions</h2>
        <p>Every verification status follows a deterministic rule. Open a CVE to inspect its source records and status history.</p>
        <span>Sources: CISA KEV and NVD</span>
      </section>
    </main>
  );
}
