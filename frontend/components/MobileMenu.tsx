"use client";

import Link from "next/link";
import { usePathname } from "next/navigation";
import { useEffect, useRef } from "react";

const apiBaseUrl = process.env.NEXT_PUBLIC_API_BASE_URL ?? "http://localhost:8000/api/v1";
const apiDocsUrl = new URL("/docs", apiBaseUrl).toString();

export default function MobileMenu() {
  const pathname = usePathname() ?? "/";
  const menu = useRef<HTMLDetailsElement>(null);
  useEffect(() => { if (menu.current) menu.current.open = false; }, [pathname]);
  const link = (href: string, label: string, matches: boolean) => (
    <Link aria-current={matches ? "page" : undefined} className={matches ? "nav-link-current" : undefined} href={href} onClick={() => { if (menu.current) menu.current.open = false; }}>{label}</Link>
  );
  return (
    <details className="mobile-menu" ref={menu}>
      <summary>Menu</summary>
      <nav aria-label="Mobile main navigation">
        {link("/", "Feed", pathname === "/" || pathname.startsWith("/cve/"))}
        {link("/live", "Live threats", pathname.startsWith("/live"))}
        {link("/sources", "Sources", pathname.startsWith("/sources"))}
        {link("/changelog", "Changelog", pathname.startsWith("/changelog"))}
        <a href={apiDocsUrl}>API</a>
      </nav>
    </details>
  );
}
