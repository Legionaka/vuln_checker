import React from "react";
import type { CSSProperties } from "react";
import type { CvssSummary } from "@/lib/api";

export default function SeverityScore({ cvss }: { cvss: CvssSummary }) {
  const score = cvss.score;
  const severity = cvss.severity;
  return (
    <span className="severity-score">
      <span className="severity-label">
        {score === null ? "No score yet" : score.toFixed(1)}
        {severity && <span>{severity[0].toUpperCase() + severity.slice(1)}</span>}
      </span>
      <span className="severity-track" aria-hidden="true">
        <span
          className="severity-fill"
          style={{ "--score-width": `${Math.max(0, Math.min(10, score ?? 0)) * 10}%` } as CSSProperties}
        />
      </span>
    </span>
  );
}
