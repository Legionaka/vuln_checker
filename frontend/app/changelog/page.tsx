"use client";

import Link from "next/link";
import { useEffect, useState } from "react";
import type { ChangelogEvent, RuleReevaluationGroup } from "@/lib/api";
import { getChangelog, getRuleReevaluations } from "@/lib/api";
import { formatUtcDate } from "@/lib/dates";

const STATUS_LABELS: Record<string, string> = {
  unverified: "Unverified",
  corroborated: "Corroborated",
  vendor_confirmed: "Vendor-confirmed",
  patched: "Patched",
  disputed: "Disputed / Rejected",
};

function eventSentence(event: ChangelogEvent): string {
  if (!event.old_status) return `Initial verification recorded as ${STATUS_LABELS[event.new_status]}.`;
  const transition = `${STATUS_LABELS[event.old_status]} changed to ${STATUS_LABELS[event.new_status]}`;
  switch (event.reason) {
    case "evidence_withdrawn": return `${transition}: an advisory was withdrawn.`;
    case "dispute_withdrawn": return `${transition}: a dispute was withdrawn.`;
    case "evidence_changed": return `${transition}: source evidence was updated.`;
    case "evidence_added": return `${transition}: new evidence was added.`;
    case "rule_change": return `${transition}: verification rules changed.`;
    default: return `${transition}.`;
  }
}

export default function ChangelogPage() {
  const [events, setEvents] = useState<ChangelogEvent[]>([]);
  const [nextCursor, setNextCursor] = useState<string | null>(null);
  const [loading, setLoading] = useState(true);
  const [loadingMore, setLoadingMore] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [retry, setRetry] = useState(0);
  const [showRuleChanges, setShowRuleChanges] = useState(false);
  const [ruleGroups, setRuleGroups] = useState<RuleReevaluationGroup[]>([]);
  const [ruleGroupsLoading, setRuleGroupsLoading] = useState(false);

  useEffect(() => {
    let active = true;
    void getChangelog()
      .then((response) => {
        if (active) { setEvents(response.items); setNextCursor(response.next_cursor); }
      })
      .catch((loadError: unknown) => {
        if (active) setError(loadError instanceof Error ? loadError.message : "Couldn't load status changes.");
      })
      .finally(() => { if (active) setLoading(false); });
    return () => { active = false; };
  }, [retry]);

  async function loadMore() {
    if (!nextCursor || loadingMore) return;
    setLoadingMore(true);
    setError(null);
    try {
      const response = await getChangelog(nextCursor);
      setEvents((current) => [...current, ...response.items]);
      setNextCursor(response.next_cursor);
    } catch (loadError) {
      setError(loadError instanceof Error ? loadError.message : "Couldn't load more status changes.");
    } finally {
      setLoadingMore(false);
    }
  }

  async function toggleRuleChanges() {
    const next = !showRuleChanges;
    setShowRuleChanges(next);
    if (next && !ruleGroups.length) {
      setRuleGroupsLoading(true);
      try {
        const response = await getRuleReevaluations();
        setRuleGroups(response.items);
      } catch (loadError) {
        setError(loadError instanceof Error ? loadError.message : "Couldn't load rule re-evaluations.");
      } finally {
        setRuleGroupsLoading(false);
      }
    }
  }

  const entries = [
    ...events.map((event) => ({ kind: "event" as const, event, created_at: event.created_at, id: event.id })),
    ...(showRuleChanges ? ruleGroups.map((group) => ({ kind: "rule_group" as const, group, created_at: group.created_at, id: group.id })) : []),
  ].sort((a, b) => b.created_at.localeCompare(a.created_at) || b.id - a.id);

  return (
    <main className="page-shell directory-page changelog-page">
      <header className="directory-heading">
        <h1>Verification changelog</h1>
        <p>Every status change is recorded with its rule, evidence snapshot and reason.</p>
      </header>
      {error && <div className="directory-error" role="alert">
        <p>{error}</p>
        {!events.length && <button className="button-secondary" type="button" onClick={() => { setError(null); setLoading(true); setRetry((value) => value + 1); }}>Try again</button>}
        {events.length > 0 && nextCursor && <button className="text-button" type="button" onClick={() => void loadMore()}>Try loading more again</button>}
      </div>}
      <button aria-pressed={showRuleChanges} className="button-secondary changelog-rule-toggle" onClick={() => void toggleRuleChanges()} type="button">
        {showRuleChanges ? "Hide rule re-evaluations" : "Show rule re-evaluations"}
      </button>
      {ruleGroupsLoading && <p role="status">Loading rule re-evaluations.</p>}
      {loading ? (
        <p className="directory-message" role="status">Loading status changes.</p>
      ) : entries.length ? (
        <>
          <ol className="changelog-list" aria-label="Status changes">
            {entries.map((entry) => entry.kind === "rule_group" ? (
              <li className="changelog-entry" key={`rule-${entry.group.rule_version}-${entry.group.day}`}>
                <time dateTime={entry.group.created_at}>{formatUtcDate(entry.group.created_at)}</time>
                <div>
                  <p className="changelog-sentence">Verification rules updated. {new Intl.NumberFormat("en-US").format(entry.group.count)} CVEs re-evaluated.</p>
                  <details className="changelog-details">
                    <summary>Rule-set details</summary>
                    <p>Rule set version {entry.group.rule_version}; rules evaluated: {entry.group.rule_ids.join(", ")}.</p>
                  </details>
                </div>
              </li>
            ) : (
              <li className="changelog-entry" key={entry.event.id}>
                <time dateTime={entry.event.created_at}>{formatUtcDate(entry.event.created_at)}</time>
                <div>
                  <p className="changelog-sentence">{eventSentence(entry.event)}</p>
                  <p className="changelog-meta"><Link href={`/cve/${encodeURIComponent(entry.event.cve_id)}`}>{entry.event.cve_id}</Link></p>
                  <details className="changelog-details">
                    <summary>Event details</summary>
                    <p>Rule {entry.event.rule_id} · {entry.event.reason ?? "reason not recorded"} · confidence {entry.event.confidence}.</p>
                  </details>
                </div>
              </li>
            ))}
          </ol>
          {nextCursor && <button className="button-secondary load-more" type="button" onClick={() => void loadMore()} disabled={loadingMore}>
            {loadingMore ? "Loading changes" : "Load older changes"}
          </button>}
        </>
      ) : error ? null : (
        <div className="feed-message empty-state"><h2>No status changes have been recorded.</h2><p>New verification events will appear here.</p></div>
      )}
    </main>
  );
}
