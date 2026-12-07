import Link from "next/link";

const apiBaseUrl = process.env.NEXT_PUBLIC_API_BASE_URL ?? "http://localhost:8000/api/v1";
const apiDocsUrl = new URL("/docs", apiBaseUrl).toString();

export default function MobileMenu() {
  return (
    <details className="mobile-menu">
      <summary>Menu</summary>
      <nav aria-label="Mobile main navigation">
        <Link href="/">Feed</Link>
        <Link href="/live">Live threats</Link>
        <Link href="/sources">Sources</Link>
        <Link href="/changelog">Changelog</Link>
        <a href={apiDocsUrl}>API</a>
      </nav>
    </details>
  );
}
