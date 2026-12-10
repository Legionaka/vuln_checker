import Link from "next/link";
import type { CveFeedItem } from "@/lib/api";
import KevChip from "@/components/KevChip";
import SeverityScore from "@/components/SeverityScore";
import VerificationBadge from "@/components/VerificationBadge";
import React from "react";
import { formatUtcDate } from "@/lib/dates";

export default function FeedRow({ item }: { item: CveFeedItem }) {
  const title = item.title ?? `${item.id} (details pending)`;
  const summary = item.summary?.trim();
  const excerpt = summary && summary.toLocaleLowerCase() !== title.toLocaleLowerCase()
    ? summary
    : !summary ? "Details are still being fetched from NVD." : null;
  return (
    <Link className="feed-row" href={`/cve/${encodeURIComponent(item.id)}`}>
      <span className="feed-vulnerability">
        <span className="feed-id">{item.id}</span>
        <span className="feed-title">{title}</span>
        {excerpt && <span className="feed-summary" title={excerpt}>{excerpt}</span>}
        <span className="feed-meta">
          <span>Updated {formatUtcDate(item.updated_at)}</span>
          <span>{item.source_family_count === 1 ? "Reported by one source so far." : `${item.source_count} source records across ${item.source_family_count} families`}</span>
        </span>
      </span>
      <span className="feed-verification">
        {item.kev && <KevChip />}
        <VerificationBadge status={item.status} />
      </span>
      <span className="feed-severity"><SeverityScore cvss={item.cvss} /></span>
      <span className="feed-epss" title="EPSS estimates the probability of exploitation in the next 30 days.">
        EPSS {item.epss === null ? "—" : `${Math.round(item.epss * 100)}%`}
      </span>
    </Link>
  );
}
