export type CvssSummary = { score: number | null; severity: string | null };
export type CveFeedItem = {
  id: string;
  title: string | null;
  summary: string | null;
  status: import("./tokens").VerificationStatus;
  confidence: number;
  cvss: CvssSummary;
  epss: number | null;
  kev: boolean;
  source_count: number;
  source_family_count: number;
  updated_at: string;
};
export type CveListResponse = { items: CveFeedItem[]; next_cursor: string | null };
export type CveDetail = CveFeedItem & {
  summary: string | null;
  affected: Array<Record<string, unknown>>;
  fixed_versions: Array<Record<string, unknown>>;
  advisories: Array<{
    source: string;
    family: string;
    external_id: string;
    aliases: string[];
    summary: string | null;
    url: string | null;
    affected: Array<Record<string, unknown>>;
    fixed_versions: Array<Record<string, unknown>>;
    published_at: string | null;
    modified_at: string | null;
    attribution: string | null;
    licence: string | null;
  }>;
  sources: Array<{
    name: string;
    family: string;
    fetched_at: string;
    link: string | null;
    attribution: string | null;
  }>;
  rule: { rule_id: string; explanation: string } | null;
  links: Array<{ url: string; label: string }>;
};
export type VerificationEvent = {
  old_status: CveFeedItem["status"] | null;
  new_status: CveFeedItem["status"];
  rule_id: string;
  reason: "initial" | "evidence_added" | "evidence_changed" | "evidence_withdrawn" | "dispute_withdrawn" | "rule_change" | null;
  evidence: string[];
  confidence: number;
  created_at: string;
};

export type ChangelogEvent = VerificationEvent & { id: number; cve_id: string };

export type SourceHealthItem = {
  source: string;
  name: string;
  family: string;
  state: "live" | "delayed" | "offline";
  state_label: string;
  last_attempt_at: string | null;
  last_success_at: string | null;
  data_published_at: string | null;
  poll_interval_seconds: number;
  attribution: string | null;
  licence: string | null;
  last_error: string | null;
  age_seconds: number | null;
};

export type ChangelogResponse = { items: ChangelogEvent[]; next_cursor: string | null };

const API_BASE = process.env.NEXT_PUBLIC_API_BASE_URL ?? "http://localhost:8000/api/v1";

async function request<T>(path: string): Promise<T> {
  const response = await fetch(`${API_BASE}${path}`, { cache: "no-store" });
  if (!response.ok) {
    const body = await response.json().catch(() => null);
    const message = body?.error?.message ?? "Couldn't load advisories. Try again in a few minutes.";
    throw new Error(message);
  }
  return (await response.json()) as T;
}

export async function getCves(params: URLSearchParams): Promise<CveListResponse> {
  const suffix = params.size ? `?${params.toString()}` : "";
  return request<CveListResponse>(`/cves${suffix}`);
}

export function searchCves(query: string): Promise<CveListResponse> {
  return request<CveListResponse>(`/search?q=${encodeURIComponent(query)}`);
}

export function getCve(id: string): Promise<CveDetail> {
  return request<CveDetail>(`/cves/${encodeURIComponent(id)}`);
}

export async function getCveEvents(id: string): Promise<VerificationEvent[]> {
  const response = await request<{ items: VerificationEvent[] }>(
    `/cves/${encodeURIComponent(id)}/events`,
  );
  return response.items;
}

export function getSources(): Promise<{ items: SourceHealthItem[] }> {
  return request<{ items: SourceHealthItem[] }>("/meta/sources");
}

export function getChangelog(cursor?: string): Promise<ChangelogResponse> {
  const params = new URLSearchParams({ limit: "50" });
  if (cursor) params.set("cursor", cursor);
  return request<ChangelogResponse>(`/changelog?${params.toString()}`);
}
