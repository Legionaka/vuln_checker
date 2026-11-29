export default function SearchBox({ value, onChange }: { value: string; onChange: (value: string) => void }) {
  return (
    <label className="search-box">
      <span className="search-icon" aria-hidden="true">⌕</span>
      <span className="sr-only">Search CVE ID, product or vendor</span>
      <input
        value={value}
        onChange={(event) => onChange(event.target.value)}
        placeholder="CVE ID, product or vendor"
        type="search"
      />
    </label>
  );
}
