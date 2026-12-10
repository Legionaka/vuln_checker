export type CvssSummary = { score: number | null; severity: string | null };
export type CveFeedItem = {
  id: string;
  title: string | null;
  summary: string | null;
  details_source: string | null;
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
    source_record_id: number;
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
  rule_version: string;
  reason: "initial" | "evidence_added" | "evidence_changed" | "evidence_withdrawn" | "dispute_withdrawn" | "rule_change" | null;
  evidence: string[];
  confidence: number;
  created_at: string;
};

export type ChangelogEvent = VerificationEvent & { id: number; cve_id: string };
export type RuleReevaluationGroup = {
  kind: "rule_re_evaluation";
  id: number;
  rule_version: string;
  day: string;
  count: number;
  created_at: string;
  rule_ids: string[];
};

export type SourceHealthItem = {
  source: string;
  name: string;
  family: string;
  state: "live" | "delayed" | "offline";
  state_label: string;
  last_attempt_at: string | null;
  last_success_at: string | null;
  last_failure_at: string | null;
  last_failure_reason: string | null;
  data_published_at: string | null;
  poll_interval_seconds: number;
  attribution: string | null;
  licence: string | null;
  last_error: string | null;
  age_seconds: number | null;
};

export type ChangelogResponse = { items: ChangelogEvent[]; next_cursor: string | null };

export type LiveSource = {
  source: string;
  name: string;
  state: "live" | "delayed" | "offline";
  state_label: string;
  last_attempt_at: string | null;
  last_updated: string | null;
  data_published_at: string | null;
  age_seconds: number | null;
  attribution: string | null;
  licence: string | null;
};
export type LiveSignal = {
  id: number;
  title: string;
  signal_type: string;
  target_country: string | null;
  cve_id: string | null;
  reference_url: string | null;
  source: string;
  source_name: string;
  attribution: string | null;
  observed_at: string;
  age_seconds: number;
};
export type LiveHotspot = {
  country: string;
  value: number;
  unit: string;
  latest_at: string;
  top_type: string;
};
export type LiveBundle = {
  sources: LiveSource[];
  hotspots: LiveHotspot[];
  signals: LiveSignal[];
  window: string;
  unit: string;
  legend: string;
  demo_data: boolean;
};
export type LiveCountryDetail = {
  country: string;
  value: number;
  unit: string;
  latest_at: string | null;
  top_type: string | null;
  by_type: Array<{ type: string; value: number; unit: string }>;
  signals: LiveSignal[];
  demo_data: boolean;
};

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

export function getRuleReevaluations(): Promise<{ items: RuleReevaluationGroup[] }> {
  return request<{ items: RuleReevaluationGroup[] }>("/changelog/rule-re-evaluations");
}

export async function getLiveBundle(
  window = "1h",
  source: "cloudflare_radar" | "abusech" | null = null,
): Promise<LiveBundle> {
  const [sources, hotspots, signals] = await Promise.all([
    request<{ items: LiveSource[]; demo_data: boolean }>("/live/sources"),
    request<{ items: LiveHotspot[]; window: string; unit: string; legend: string; demo_data: boolean }>(
      `/live/hotspots?window=${encodeURIComponent(window)}`,
    ),
    getLiveSignals(source),
  ]);
  return {
    sources: sources.items,
    hotspots: hotspots.items,
    signals: signals.items,
    window: hotspots.window,
    unit: hotspots.unit,
    legend: hotspots.legend,
    demo_data: sources.demo_data || hotspots.demo_data || signals.demo_data,
  };
}

export function getLiveSignals(source: "cloudflare_radar" | "abusech" | null = null): Promise<{ items: LiveSignal[]; demo_data: boolean }> {
  const params = new URLSearchParams({ limit: "10" });
  if (source) params.set("source", source);
  return request<{ items: LiveSignal[]; demo_data: boolean }>(`/live/signals?${params.toString()}`);
}

export function getLiveCountry(country: string, window = "1h"): Promise<LiveCountryDetail> {
  return request<LiveCountryDetail>(
    `/live/hotspots/${encodeURIComponent(country)}?window=${encodeURIComponent(window)}`,
  );
}

export function getLiveStreamUrl(): string {
  return `${API_BASE}/live/stream`;
}
