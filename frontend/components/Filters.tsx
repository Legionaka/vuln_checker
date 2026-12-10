import { useEffect, useRef } from "react";
import { statuses, type VerificationStatus } from "@/lib/tokens";
import VerificationBadge from "@/components/VerificationBadge";

type Props = {
  selected: VerificationStatus[];
  onToggle: (status: VerificationStatus) => void;
  severity: string;
  onSeverity: (value: string) => void;
  kev: boolean;
  onKev: (value: boolean) => void;
  minEpss: string;
  onMinEpss: (value: string) => void;
  includePending: boolean;
  onIncludePending: (value: boolean) => void;
};

export default function Filters({ selected, onToggle, severity, onSeverity, kev, onKev, minEpss, onMinEpss, includePending, onIncludePending }: Props) {
  const activeCount = selected.length + Number(Boolean(severity)) + Number(kev) + Number(Boolean(minEpss)) + Number(includePending);
  const disclosure = useRef<HTMLDetailsElement>(null);
  useEffect(() => {
    const syncDisclosure = () => {
      if (disclosure.current) disclosure.current.open = window.innerWidth >= 768;
    };
    syncDisclosure();
    window.addEventListener("resize", syncDisclosure);
    return () => window.removeEventListener("resize", syncDisclosure);
  }, []);
  return (
    <details className="filters-disclosure" ref={disclosure}>
      <summary>Filters ({activeCount})</summary>
      <aside className="filter-panel" aria-label="Filter vulnerabilities">
      <fieldset>
        <legend>Verification ({selected.length})</legend>
        <div className="status-filters">
          {statuses.map((status) => (
            <button aria-pressed={selected.includes(status)} className={`status-filter${selected.includes(status) ? " selected" : ""}`} key={status} onClick={() => onToggle(status)} type="button">
              <span aria-hidden="true" className="status-check">✓</span>
              <VerificationBadge status={status} />
            </button>
          ))}
        </div>
      </fieldset>
      <label className="filter-field">
        <span>Severity</span>
        <select value={severity} onChange={(event) => onSeverity(event.target.value)}>
          <option value="">Any severity</option>
          {(["critical", "high", "medium", "low"] as const).map((item) => (
            <option key={item} value={item}>{item[0].toUpperCase() + item.slice(1)}</option>
          ))}
        </select>
      </label>
      <label className="kev-filter">
        <input checked={kev} onChange={(event) => onKev(event.target.checked)} type="checkbox" />
        <span>Exploited in the wild (CISA KEV)</span>
      </label>
      <label className="filter-field">
        <span>Minimum EPSS</span>
        <select value={minEpss} onChange={(event) => onMinEpss(event.target.value)}>
          <option value="">Any score</option>
          <option value="0.1">0.10 or higher</option>
          <option value="0.5">0.50 or higher</option>
          <option value="0.9">0.90 or higher</option>
        </select>
      </label>
      <label className="kev-filter">
        <input checked={includePending} onChange={(event) => onIncludePending(event.target.checked)} type="checkbox" />
        <span>Include CVEs awaiting NVD details</span>
      </label>
      </aside>
    </details>
  );
}
