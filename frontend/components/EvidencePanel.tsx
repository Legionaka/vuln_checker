import type { VerificationEvent } from "@/lib/api";

export default function EvidencePanel({
  rule,
  events,
}: {
  rule: { rule_id: string; explanation: string } | null;
  events: VerificationEvent[];
}) {
  return (
    <aside className="evidence-panel">
      <h2>Why this status</h2>
      <p className="evidence-rule">{rule?.explanation ?? "No verification rule has matched the available evidence."}</p>
      <p className="evidence-rule-id">Rule: {rule?.rule_id ?? "no_match"}</p>
      <div className="evidence-code">
        <p>Evidence references</p>
        {events[0]?.evidence.length ? (
          <ul>{events[0].evidence.map((item) => <li key={item}>{item}</li>)}</ul>
        ) : <span>No source records in the current evidence snapshot.</span>}
      </div>
      <h3>Status history</h3>
      {events.length ? (
        <ol className="event-timeline">
          {events.map((event, index) => (
            <li key={`${event.created_at}-${index}`}>
              <time dateTime={event.created_at}>{new Date(event.created_at).toLocaleString()}</time>
              <strong>{event.old_status ? `${event.old_status.replaceAll("_", " ")} → ` : "First evaluation → "}{event.new_status.replaceAll("_", " ")}</strong>
              <span>{event.rule_id} · confidence {event.confidence}</span>
            </li>
          ))}
        </ol>
      ) : <p className="evidence-muted">No status changes have been recorded.</p>}
    </aside>
  );
}
