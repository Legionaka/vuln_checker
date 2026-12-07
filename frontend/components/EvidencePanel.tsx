import type { VerificationEvent } from "@/lib/api";
import type { CveDetail } from "@/lib/api";
import { formatUtcDate } from "@/lib/dates";

function statusLabel(status: string): string {
  if (status === "vendor_confirmed") return "Vendor-confirmed";
  if (status === "disputed") return "Disputed / Rejected";
  return status[0].toUpperCase() + status.slice(1);
}

function eventSentence(event: VerificationEvent): string {
  if (!event.old_status) return "Initial verification recorded.";
  const transition = `${statusLabel(event.old_status)} changed to ${statusLabel(event.new_status)}`;
  switch (event.reason) {
    case "evidence_withdrawn":
      return `${transition}: an advisory was withdrawn.`;
    case "dispute_withdrawn":
      return `${transition}: a dispute was withdrawn.`;
    case "evidence_changed":
      return `${transition}: source evidence was updated.`;
    case "evidence_added":
      return `${transition}: new evidence was added.`;
    case "rule_change":
      return `${transition}: verification rules changed.`;
    default:
      return `${transition}.`;
  }
}

export default function EvidencePanel({
  rule,
  events,
  sources,
}: {
  rule: { rule_id: string; explanation: string } | null;
  events: VerificationEvent[];
  sources: CveDetail["sources"];
}) {
  const evidenceSources = (events[0]?.evidence ?? []).map((reference) => {
    const sourceId = Number(reference.match(/^source_record:(\d+)$/)?.[1]);
    return sources.find((source) => source.source_record_id === sourceId);
  }).filter((source): source is CveDetail["sources"][number] => source !== undefined);
  return (
    <aside className="evidence-panel">
      <h2>Why this status</h2>
      <p className="evidence-rule">
        {rule?.explanation ?? "No verification rule has matched the available evidence."}
      </p>
      <p className="evidence-rule-id">Rule: {rule?.rule_id ?? "no_match"}</p>
      <div className="evidence-code">
        <p>Evidence references</p>
        {events[0]?.evidence.length ? (
          <ul>{evidenceSources.length ? evidenceSources.map((source) => (
            <li key={source.source_record_id}>
              <strong>{source.name}</strong>
              <span>Fetched {formatUtcDate(source.fetched_at)}</span>
              {source.link && <a href={source.link} rel="noreferrer" target="_blank">Open source entry</a>}
            </li>
          )) : <li>Source records are no longer available.</li>}</ul>
        ) : <span>No source records in the current evidence snapshot.</span>}
      </div>
      <h3>Status history</h3>
      {events.length ? (
        <ol className="event-timeline">
          {events.map((event, index) => (
            <li key={`${event.created_at}-${index}`}>
              <time dateTime={event.created_at}>{formatUtcDate(event.created_at)}</time>
              <strong>{eventSentence(event)}</strong>
              <span>
                Rule {event.rule_id} · {event.reason ?? "prior event"} · confidence {event.confidence}
              </span>
            </li>
          ))}
        </ol>
      ) : <p className="evidence-muted">No status changes have been recorded.</p>}
    </aside>
  );
}
