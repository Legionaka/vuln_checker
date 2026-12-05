import React from "react";
import { statusLabels, statusShapes, type VerificationStatus } from "@/lib/tokens";

export default function VerificationBadge({ status }: { status: VerificationStatus }) {
  return (
    <span className={`verification-badge status-${status}`}>
      <span className="status-shape" aria-hidden="true">{statusShapes[status]}</span>
      <span>{statusLabels[status]}</span>
    </span>
  );
}
