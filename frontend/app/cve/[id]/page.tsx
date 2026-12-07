"use client";

import Link from "next/link";
import { useEffect, useState } from "react";
import type { CveDetail, VerificationEvent } from "@/lib/api";
import { getCve, getCveEvents } from "@/lib/api";
import EvidencePanel from "@/components/EvidencePanel";
import KevChip from "@/components/KevChip";
import SeverityScore from "@/components/SeverityScore";
import VerificationBadge from "@/components/VerificationBadge";
import { formatUtcDate } from "@/lib/dates";

function field(value: unknown): string {
  return typeof value === "string" ? value : "Not specified";
}

function displayRecord(record: Record<string, unknown>): string {
  const vendor = field(record.vendor);
  const product = field(record.product ?? record.package);
  const ecosystem = typeof record.ecosystem === "string" ? ` (${record.ecosystem})` : "";
  return `${vendor === "Not specified" ? "" : `${vendor} · `}${product}${ecosystem}`;
}

export function fixedVersionLabel(item: Record<string, unknown>): { label: string; url: string | null } {
  const version = field(item.version ?? item.commit ?? item.identifier);
  const packageName = field(item.package ?? item.product);
  const source = typeof item.source === "string" ? item.source.toUpperCase() : "ADVISORY";
  const url = typeof item.url === "string" ? item.url : null;
  if (/^[0-9a-f]{40}$/i.test(version)) {
    return { label: `Fixed in commit ${version.slice(0, 7)} (${source})`, url };
  }
  return { label: packageName === "Not specified" ? version : `${packageName}, ${version}`, url };
}

export default function CvePage({ params }: { params: Promise<{ id: string }> }) {
  const [id, setId] = useState("");
  const [cve, setCve] = useState<CveDetail | null>(null);
  const [events, setEvents] = useState<VerificationEvent[]>([]);
  const [error, setError] = useState<string | null>(null);
  const [loading, setLoading] = useState(true);
  const [retry, setRetry] = useState(0);

  useEffect(() => { void params.then(({ id: routeId }) => setId(routeId)); }, [params]);
  useEffect(() => {
    if (!id) return;
    let active = true;
    void Promise.all([getCve(id), getCveEvents(id)])
      .then(([detail, history]) => { if (active) { setCve(detail); setEvents(history); } })
      .catch((loadError: unknown) => {
        if (active) setError(loadError instanceof Error ? loadError.message : "Couldn't load this CVE.");
      })
      .finally(() => { if (active) setLoading(false); });
    return () => { active = false; };
  }, [id, retry]);

  if (error) return <main className="page-shell detail-error" role="alert"><h1>Couldn&apos;t load this CVE</h1><p>{error}</p><button className="button-secondary" type="button" onClick={() => { setError(null); setLoading(true); setRetry((value) => value + 1); }}>Try again</button><p><Link href="/">Return to the vulnerability feed</Link></p></main>;
  if (!cve || loading) return <main className="page-shell detail-error" role="status" aria-live="polite"><p>Loading CVE evidence.</p></main>;

  return (
    <main className="page-shell cve-page">
      <Link className="back-link" href="/">← Vulnerability feed</Link>
      <header className="cve-heading">
        <div className="cve-idline"><span className="identifier">{cve.id}</span>{cve.kev && <KevChip />}</div>
        <h1>{cve.title ?? `${cve.id} (details pending)`}</h1>
        <div className="cve-statusline">
          <VerificationBadge status={cve.status} />
          <span>Confidence {cve.confidence}</span>
          <SeverityScore cvss={cve.cvss} />
        </div>
      </header>
      <div className="cve-layout">
        <div className="cve-content">
          <section className="detail-section">
            <h2>Summary</h2>
            <p className="cve-summary">{cve.summary ?? "Details are still being fetched from NVD."}</p>
          </section>
          <section className="detail-section">
            <h2>Affected products</h2>
            {cve.affected.length ? (
              <ul className="detail-list">{(cve.affected.some((item) => [item.vendor, item.product, item.package].some((value) => typeof value === "string" && value !== "Not specified")) ? cve.affected.filter((item) => ![item.vendor, item.product, item.package].every((value) => value === undefined || value === null || value === "Not specified")) : cve.affected).map((product, index) => (
                <li key={`${displayRecord(product)}-${index}`}>
                  <strong>{displayRecord(product)}</strong>
                  <span>Versions: {Array.isArray(product.versions) ? product.versions.join(", ") || "Not specified" : typeof product.version === "string" ? product.version : "Not specified"}</span>
                </li>
              ))}</ul>
            ) : <p>No affected product versions are listed by NVD.</p>}
          </section>
          <section className="detail-section">
            <h2>Fixed versions</h2>
            {cve.fixed_versions.length ? (
              <ul className="detail-list">{Array.from(new Map(cve.fixed_versions.map((version) => {
                const display = fixedVersionLabel(version);
                return [display.label, display];
              })).values()).map((version) => <li key={version.label}>{version.url ? <a href={version.url} rel="noreferrer" target="_blank">{version.label}</a> : version.label}</li>)}</ul>
            ) : <p>No fixed version is recorded by current advisories.</p>}
          </section>
          <section className="detail-section">
            <h2>Advisories</h2>
            {cve.advisories.length ? (
              <ul className="source-list">{cve.advisories.map((advisory) => (
                <li key={`${advisory.family}-${advisory.external_id}`}>
                  <div><strong>{advisory.summary || advisory.external_id}</strong><span>{advisory.source} · {advisory.external_id}</span></div>
                  {advisory.attribution && <p>{advisory.attribution}</p>}
                  {advisory.licence && <p>Licence: {advisory.licence}</p>}
                  {advisory.url && <a href={advisory.url} rel="noreferrer" target="_blank">View advisory</a>}
                </li>
              ))}</ul>
            ) : <p>No active normalized advisories are attached to this CVE.</p>}
          </section>
          <section className="detail-section">
            <h2>Sources</h2>
            {cve.sources.length ? (
              <ul className="source-list">{cve.sources.map((source) => (
                <li key={`${source.name}-${source.family}`}>
                  <div><strong>{source.name}</strong><span>{source.family} · fetched {formatUtcDate(source.fetched_at)}</span></div>
                  {source.attribution && <p>{source.attribution}</p>}
                  {source.link && <a href={source.link} rel="noreferrer" target="_blank">View source record</a>}
                </li>
              ))}</ul>
            ) : <p>No current source records are attached to this CVE.</p>}
          </section>
          <section className="detail-section">
            <h2>References</h2>
            {cve.links.length ? <ul className="reference-list">{cve.links.map((link) => <li key={link.url}><a href={link.url} rel="noreferrer" target="_blank">{link.label || link.url}</a></li>)}</ul> : <p>No references supplied.</p>}
          </section>
        </div>
        <EvidencePanel rule={cve.rule} events={events} sources={cve.sources} />
      </div>
    </main>
  );
}
