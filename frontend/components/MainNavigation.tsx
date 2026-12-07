"use client";

import Link from "next/link";
import { usePathname } from "next/navigation";

const destinations = [
  { href: "/", label: "Feed", match: (path: string) => path === "/" || path.startsWith("/cve/") },
  { href: "/live", label: "Live threats", match: (path: string) => path.startsWith("/live") },
  { href: "/sources", label: "Sources", match: (path: string) => path.startsWith("/sources") },
  { href: "/changelog", label: "Changelog", match: (path: string) => path.startsWith("/changelog") },
];

const apiBaseUrl = process.env.NEXT_PUBLIC_API_BASE_URL ?? "http://localhost:8000/api/v1";

export default function MainNavigation() {
  const pathname = usePathname() ?? "/";
  return (
    <nav className="desktop-nav" aria-label="Main navigation">
      {destinations.map(({ href, label, match }) => {
        const current = match(pathname);
        return <Link aria-current={current ? "page" : undefined} className={current ? "nav-link-current" : undefined} href={href} key={href}>{label}</Link>;
      })}
      <a href={`${apiBaseUrl}/cves`} target="_blank" rel="noreferrer">API</a>
    </nav>
  );
}
