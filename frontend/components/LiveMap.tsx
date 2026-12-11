"use client";

import Link from "next/link";
import { useCallback, useEffect, useMemo, useState } from "react";
import {
  getLiveBundle,
  getLiveCountry,
  getLiveStreamUrl,
  type LiveBundle,
  type LiveCountryDetail,
  type LiveHotspot,
  type LiveSource,
} from "@/lib/api";
import { COUNTRY_CENTROIDS } from "@/lib/countryCentroids";
import { buildLandPath } from "@/lib/landMask";
import { formatUtcDate } from "@/lib/dates";

type Props = { initialData: LiveBundle };

function ageLabel(seconds: number | null): string {
  if (seconds === null) return "Not checked yet";
  if (seconds < 60) return `${seconds}s ago`;
  if (seconds < 3600) return `${Math.floor(seconds / 60)}m ago`;
  return `${Math.floor(seconds / 3600)}h ago`;
}

function sourceStatus(source: LiveSource): string {
  if (!source.last_attempt_at) return "Not checked yet";
  const label = source.state[0].toUpperCase() + source.state.slice(1);
  const dataUpTo = source.data_published_at
    ? ` · Data up to ${formatUtcDate(source.data_published_at)}`
    : "";
  return `${label} · ${ageLabel(source.age_seconds)}${dataUpTo}`;
}

function sourceSymbol(state: string, label: string): string {
  if (label === "Not checked yet") return "○";
  if (state === "live") return "●";
  if (state === "delayed") return "◐";
  return "○";
}

function countryLabel(code: string): string {
  return COUNTRY_CENTROIDS[code]?.name ?? code;
}

function sourceHome(source: string): string | null {
  if (source.includes("radar")) return "https://radar.cloudflare.com/";
  if (source.includes("abusech")) {
    return "https://abuse.ch/";
  }
  return null;
}

export default function LiveMap({ initialData }: Props) {
  const [data, setData] = useState(initialData);
  const [signalSource, setSignalSource] = useState<"all" | "cloudflare_radar" | "abusech">("all");
  const visibleSources = data.demo_data
    ? data.sources
    : data.sources.filter((source) => !source.source.startsWith("demo_"));
  const [selected, setSelected] = useState<string | null>(null);
  const [detail, setDetail] = useState<LiveCountryDetail | null>(null);
  const [loadingDetail, setLoadingDetail] = useState(false);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [now, setNow] = useState(Date.now());
  const [timeWindow, setTimeWindow] = useState("1h");

  const refresh = useCallback(async () => {
    try {
      const next = await getLiveBundle(
        timeWindow,
        signalSource === "all" ? null : signalSource,
      );
      setData(next);
      setError(null);
      setNow(Date.now());
    } catch (reason) {
      setError(reason instanceof Error ? reason.message : "Live observations could not be refreshed.");
    }
  }, [timeWindow, signalSource]);

  useEffect(() => {
    let active = true;
    setLoading(true);
    void getLiveBundle(timeWindow, signalSource === "all" ? null : signalSource)
      .then((next) => {
        if (!active) return;
        setData(next);
        setNow(Date.now());
        setError(null);
      })
      .catch((reason: unknown) => {
        if (active) setError(reason instanceof Error ? reason.message : "Live observations could not be loaded.");
      })
      .finally(() => { if (active) setLoading(false); });

    let source: EventSource | null = null;
    let fallback = false;
    try {
      source = new EventSource(getLiveStreamUrl());
      source.addEventListener("signal", () => { void refresh(); });
      source.addEventListener("source_state", () => { void refresh(); });
      source.onerror = () => {
        source?.close();
        source = null;
        fallback = true;
      };
    } catch {
      fallback = true;
    }
    const timer = globalThis.window.setInterval(() => {
      if (fallback || !source) void refresh();
    }, 30_000);
    return () => {
      active = false;
      source?.close();
      globalThis.window.clearInterval(timer);
    };
  }, [timeWindow, refresh, signalSource]);

  useEffect(() => {
    if (!selected) {
      setDetail(null);
      return;
    }
    let active = true;
    setLoadingDetail(true);
    void getLiveCountry(selected, timeWindow)
      .then((next) => { if (active) setDetail(next); })
      .catch((reason: unknown) => {
        if (active) setError(reason instanceof Error ? reason.message : "Country details could not be loaded.");
      })
      .finally(() => { if (active) setLoadingDetail(false); });
    return () => { active = false; };
  }, [selected, timeWindow, data]);

  useEffect(() => {
    const timer = globalThis.window.setInterval(() => setNow(Date.now()), 1000);
    const onKeyDown = (event: KeyboardEvent) => {
      if (event.key === "Escape") setSelected(null);
    };
    document.addEventListener("keydown", onKeyDown);
    return () => {
      globalThis.window.clearInterval(timer);
      document.removeEventListener("keydown", onKeyDown);
    };
  }, []);

  const maxValue = useMemo(
    () => Math.max(1, ...data.hotspots.map((item) => item.value)),
    [data.hotspots],
  );
  const latestAge = data.hotspots.length
    ? Math.min(...data.hotspots.map((item) => Math.max(0, Math.floor((now - Date.parse(item.latest_at)) / 1000))))
    : null;
  const latestObservation = data.hotspots.map((item) => item.latest_at).sort().at(-1) ?? null;
  const targets = [...data.hotspots].sort((a, b) => b.value - a.value).slice(0, 5);
  const unmappedCountries = data.hotspots.filter(
    (hotspot) => !COUNTRY_CENTROIDS[hotspot.country],
  );

  const selectCountry = (country: string) => {
    setSelected((current) => current === country ? null : country);
  };

  return (
    <main className="page-shell live-page">
      <header className="live-heading">
        <h1>Live threats</h1>
        <p>Attacks observed by public sensor networks, with the source and age of each signal.</p>
        <p className="live-caveat">These observations are incomplete. Country labels show where traffic was targeted or observed, never who sent it.</p>
      </header>
      {data.demo_data && <p className="demo-ribbon" role="status">Demo data · Simulated observations and signals</p>}
      <div className="live-grid">
        <section className="live-map-panel" aria-labelledby="map-heading">
          <div className="live-map-heading">
            <div className="live-map-heading-copy">
              <h2 id="map-heading">Observed attacks</h2>
              <span className="live-chip"><span aria-hidden="true">●</span> Live{latestObservation ? ` · Updated ${formatUtcDate(latestObservation)}` : ` · ${ageLabel(latestAge)}`}</span>
            </div>
            <label className="window-control live-window-control">
              Observation window
              <select value={timeWindow} onChange={(event) => setTimeWindow(event.target.value)}>
                <option value="15m">Last 15 minutes</option>
                <option value="1h">Last hour</option>
                <option value="24h">Last 24 hours</option>
              </select>
            </label>
          </div>
          <svg
            className="world-map"
            viewBox="0 0 720 280"
            role="group"
            aria-label="World map of target countries. Use Tab to focus a country point, then Enter or Space to open its details."
          >
            <path className="land-mask" d={buildLandPath()} aria-hidden="true" />
            <g>
              {data.hotspots.map((hotspot: LiveHotspot) => {
                const centroid = COUNTRY_CENTROIDS[hotspot.country];
                if (!centroid) return null;
                const x = (centroid.longitude + 180) * 2;
                const y = (82 - centroid.latitude) * 2;
                const age = Math.max(0, (now - Date.parse(hotspot.latest_at)) / 1000);
                const radius = 5 + Math.min(10, (hotspot.value / maxValue) * 10);
                const opacity = Math.max(0.35, 1 - age / 1200);
                const name = countryLabel(hotspot.country);
                const spokenValue = hotspot.unit === "share_percent"
                  ? `${hotspot.value.toFixed(1)} percent of observed attack traffic`
                  : `${hotspot.value.toFixed(1)} ${hotspot.unit}`;
                return (
                  <g
                    key={hotspot.country}
                    className="map-point"
                    transform={`translate(${x} ${y})`}
                    role="button"
                    tabIndex={0}
                    aria-label={`${name}, ${spokenValue}. Open details.`}
                    aria-pressed={selected === hotspot.country}
                    onClick={() => selectCountry(hotspot.country)}
                    onKeyDown={(event) => {
                      if (event.key === "Enter" || event.key === " ") {
                        event.preventDefault();
                        selectCountry(hotspot.country);
                      }
                    }}
                  >
                    <circle className="point-hit" r={30} />
                    <circle className="point-ring" r={15} opacity={selected === hotspot.country ? 1 : 0} />
                    <circle className="point-dot" r={radius} opacity={opacity} />
                    <title>{`${name}: ${spokenValue}`}</title>
                  </g>
                );
              })}
            </g>
          </svg>
          {unmappedCountries.length > 0 && (
            <p className="geo-note" role="status">
              Map coordinates are unavailable for: {unmappedCountries.map((item) => item.country).join(", ")}.
              Their source values remain in the API and signal list.
            </p>
          )}
          <p className="map-legend">Point size shows the highest share reported for one layer. Each percentage uses that layer&apos;s observed traffic as its denominator; layer shares are not added. Brighter points were observed more recently. Radar reports its top target locations only, so the map shows those countries rather than every country.</p>
          <section className="map-details" aria-live="polite" aria-label="Selected country details">
            {!selected ? (
              <p className="map-hint">Select a point on the map to see its observations and signals.</p>
            ) : loadingDetail ? (
              <p className="map-hint" role="status">Loading country details.</p>
            ) : detail ? (
              <>
                <div className="detail-title-row">
                  <h3>{countryLabel(selected)}</h3>
                  <button className="map-close" type="button" onClick={() => setSelected(null)}>Close</button>
                </div>
                <p className="detail-summary">
                  {detail.value.toFixed(1)}% of observed {detail.top_type?.replaceAll("_", " ") ?? "layer"} traffic
                </p>
                {detail.by_type.length > 0 && (
                  <ul className="type-breakdown">
                    {detail.by_type.map((item) => (
                      <li key={item.type}>
                        <span>{item.type.replaceAll("_", " ")} share</span>
                        <span>{item.value.toFixed(1)}% of observed {item.type.replaceAll("_", " ")} traffic</span>
                        <span className="type-bar"><i style={{ width: `${Math.min(100, item.value)}%` }} /></span>
                      </li>
                    ))}
                  </ul>
                )}
                {detail.signals.length ? (
                  <ul className="country-signals">
                    {detail.signals.map((signal) => (
                      <li key={signal.id}>
                        <span>{signal.title}</span>
                        <span className="country-signal-meta"><time dateTime={signal.observed_at}>{formatUtcDate(signal.observed_at)}</time> · {signal.source_name}</span>
                        {signal.cve_id && <Link href={`/cve/${encodeURIComponent(signal.cve_id)}`}>{signal.cve_id}</Link>}
                      </li>
                    ))}
                  </ul>
                ) : <p className="map-hint">No signals are linked to this country in the selected window.</p>}
                <p className="geo-note">Geolocation can be wrong. This is where traffic was observed, not who sent it.</p>
              </>
            ) : <p className="map-hint">No data for this window.</p>}
          </section>
        </section>
        <div className="live-aside">
          <section className="live-card" aria-labelledby="source-heading">
            <h2 id="source-heading">Feed status</h2>
            {visibleSources.length ? (
              <ul className="live-source-list">
                {visibleSources.map((source) => (
                  <li key={source.source}>
                    <span className={`source-marker source-${source.state}`} aria-hidden="true">{sourceSymbol(source.state, source.state_label)}</span>
                    <span className="source-name">{source.name}</span>
                    <span className="source-age">{sourceStatus(source)}</span>
                    {source.attribution && (
                      <span className="source-credit">
                        {source.source.startsWith("demo_") ? source.attribution : sourceHome(source.source)
                          ? <a href={sourceHome(source.source) ?? undefined} target="_blank" rel="noreferrer">{source.attribution}</a>
                          : source.attribution}
                      </span>
                    )}
                  </li>
                ))}
              </ul>
            ) : <p>No live sources are configured yet.</p>}
          </section>
          {targets.length > 0 && <section className="live-card" aria-labelledby="targets-heading">
            <h2 id="targets-heading">Most observed targets</h2>
            <ol className="target-list">
              {targets.map((target) => (
                <li key={target.country}>
                  <button type="button" onClick={() => selectCountry(target.country)}>
                    <span>{countryLabel(target.country)}</span><span>{target.value.toFixed(1)}%</span>
                  </button>
                  <span className="target-layer">{target.top_type.replaceAll("_", " ")} share of that layer&apos;s observed traffic</span>
                  <span className="target-bar"><i style={{ width: `${(target.value / maxValue) * 100}%` }} /></span>
                </li>
              ))}
            </ol>
          </section>}
        </div>
      </div>
      <section className="latest-signals" aria-labelledby="signals-heading">
        <div className="signals-heading-row">
          <h2 id="signals-heading">Latest signals</h2>
          {loading && <span role="status">Refreshing observations</span>}
        </div>
        <div className="signal-filters" role="group" aria-label="Filter signals by source">
          <button type="button" aria-pressed={signalSource === "all"} onClick={() => setSignalSource("all")}>All</button>
          <button type="button" aria-pressed={signalSource === "cloudflare_radar"} onClick={() => setSignalSource("cloudflare_radar")}>Cloudflare Radar</button>
          <button type="button" aria-pressed={signalSource === "abusech"} onClick={() => setSignalSource("abusech")}>abuse.ch</button>
        </div>
        {error && <p className="live-error" role="alert">{error} The page will try again in 30 seconds.</p>}
        {data.signals.length ? (
          <ul className="signal-list">
            {data.signals.map((signal) => (
              <li key={signal.id}>
                <div className="signal-description">
                  <span>{signal.title}</span>
                  {signal.cve_id && <Link href={`/cve/${encodeURIComponent(signal.cve_id)}`}>{signal.cve_id}</Link>}
                </div>
                <div className="signal-meta">
                  <time dateTime={signal.observed_at} title={formatUtcDate(signal.observed_at)}>{formatUtcDate(signal.observed_at)}</time>
                  <span aria-hidden="true"> · </span>
                  <span>{signal.source_name}</span>
                </div>
                {(signal.attribution || signal.reference_url) && (
                  <div className="signal-credit">
                    {signal.source.startsWith("demo_") ? (
                      <span>{signal.attribution || "Simulated data for demonstration"}{signal.reference_url ? " · Simulated reference" : ""}</span>
                    ) : (
                      <>
                        {signal.attribution && (sourceHome(signal.source)
                          ? <a href={sourceHome(signal.source) ?? undefined} target="_blank" rel="noreferrer">{signal.attribution}</a>
                          : <span>{signal.attribution}</span>)}
                        {signal.reference_url && <a href={signal.reference_url} target="_blank" rel="noreferrer">Source entry</a>}
                      </>
                    )}
                  </div>
                )}
              </li>
            ))}
          </ul>
        ) : error ? null : (
          <div className="live-empty">
            <p>{loading ? "Loading live observations." : data.hotspots.length ? "No recent signals are available." : "No data for this window."}</p>
          </div>
        )}
        <p className="live-disclaimer">Public sensor data is partial and does not represent all attacks. Radar values are percentages of observed traffic, not attack counts.</p>
      </section>
    </main>
  );
}
