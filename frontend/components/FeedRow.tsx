import Link from "next/link";
import type { CveFeedItem } from "@/lib/api";
import KevChip from "@/components/KevChip";
import SeverityScore from "@/components/SeverityScore";
import VerificationBadge from "@/components/VerificationBadge";
import React from "react";

function formatDate(value: string): string {
  return new Intl.DateTimeFormat("en", { dateStyle: "medium", timeStyle: "short" }).format(new Date(value));
}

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
          Updated {formatDate(item.updated_at)} · {item.source_family_count === 1 ? "Reported by one source so far." : `${item.source_count} sources`}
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
