function valueOrFallback(value: unknown): string {
  return typeof value === "string" ? value : "Not specified";
}

export function fixedVersionLabel(item: Record<string, unknown>): { label: string; url: string | null } {
  const version = valueOrFallback(item.version ?? item.commit ?? item.identifier);
  const packageName = valueOrFallback(item.package ?? item.product);
  const source = typeof item.source === "string" ? item.source.toUpperCase() : "ADVISORY";
  const url = typeof item.url === "string" ? item.url : null;
  if (/^[0-9a-f]{40}$/i.test(version)) {
    return { label: `Fixed in commit ${version.slice(0, 7)} (${source})`, url };
  }
  return { label: packageName === "Not specified" ? version : `${packageName}, ${version}`, url };
}
