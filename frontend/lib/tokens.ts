export const statuses = [
  "unverified",
  "corroborated",
  "vendor_confirmed",
  "patched",
  "disputed",
] as const;

export type VerificationStatus = (typeof statuses)[number];

export const statusLabels: Record<VerificationStatus, string> = {
  unverified: "Unverified",
  corroborated: "Corroborated",
  vendor_confirmed: "Vendor-confirmed",
  patched: "Patched",
  disputed: "Disputed / rejected",
};

export const statusShapes: Record<VerificationStatus, string> = {
  unverified: "○",
  corroborated: "◐",
  vendor_confirmed: "●",
  patched: "✓",
  disputed: "×",
};
