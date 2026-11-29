import { statuses, type VerificationStatus } from "@/lib/tokens";
import VerificationBadge from "@/components/VerificationBadge";

type Props = {
  selected: VerificationStatus[];
  onToggle: (status: VerificationStatus) => void;
  severity: string;
  onSeverity: (value: string) => void;
  kev: boolean;
  onKev: (value: boolean) => void;
};

export default function Filters({ selected, onToggle, severity, onSeverity, kev, onKev }: Props) {
  return (
    <aside className="filter-panel" aria-label="Filter vulnerabilities">
      <fieldset>
        <legend>Verification</legend>
        <div className="status-filters">
          {statuses.map((status) => (
            <label className="status-filter" key={status}>
              <input checked={selected.includes(status)} onChange={() => onToggle(status)} type="checkbox" />
              <VerificationBadge status={status} />
            </label>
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
    </aside>
  );
}
