import type { Metadata } from "next";
import Link from "next/link";
import MobileMenu from "@/components/MobileMenu";
import MainNavigation from "@/components/MainNavigation";
import localFont from "next/font/local";
import "./globals.css";

const cormorant = localFont({
  src: "../public/fonts/cormorant-garamond-latin.woff2",
  weight: "500",
  variable: "--font-display",
  display: "swap",
});
const inter = localFont({
  src: "../public/fonts/inter-latin.woff2",
  weight: "100 900",
  variable: "--font-ui",
  display: "swap",
});
const jetbrains = localFont({
  src: "../public/fonts/jetbrains-mono-latin.woff2",
  weight: "100 800",
  variable: "--font-mono",
  display: "swap",
});
const apiBaseUrl = process.env.NEXT_PUBLIC_API_BASE_URL ?? "http://localhost:8000/api/v1";
const apiDocsUrl = new URL("/docs", apiBaseUrl).toString();

export const metadata: Metadata = {
  title: "VulnWatch — Vulnerabilities, with their proof",
  description: "A public vulnerability feed with deterministic verification and source evidence.",
};

export default function RootLayout({ children }: Readonly<{ children: React.ReactNode }>) {
  return (
    <html lang="en" className={`${cormorant.variable} ${inter.variable} ${jetbrains.variable}`}>
      <body>
        <header className="top-nav">
          <Link className="wordmark" href="/" aria-label="VulnWatch home">
            <span className="wordmark-mark" aria-hidden="true">✳</span>
            <span>VulnWatch</span>
          </Link>
          <MainNavigation />
          <MobileMenu />
          <span className="nav-note">Public intelligence</span>
        </header>
        {children}
        <footer className="site-footer">
          <div className="footer-inner">
            <section className="footer-column footer-brand-column" aria-label="VulnWatch">
              <span className="footer-brand">VulnWatch</span>
              <p>Public vulnerability intelligence with cited evidence.</p>
            </section>
            <section className="footer-column" aria-labelledby="footer-product">
              <h2 id="footer-product">Product</h2>
              <Link href="/">Vulnerability feed</Link>
              <Link href="/live">Live threats</Link>
              <Link href="/sources">Source status</Link>
              <Link href="/changelog">Verification changelog</Link>
            </section>
            <section className="footer-column" aria-labelledby="footer-sources">
              <h2 id="footer-sources">Data sources</h2>
              <Link href="/sources">Source terms and status</Link>
              <a href="https://www.cisa.gov/known-exploited-vulnerabilities-catalog">CISA KEV · CC0 1.0</a>
              <a href="https://nvd.nist.gov/">NVD · U.S. Government data</a>
              <a href="https://github.com/advisories">GitHub Advisories · CC BY 4.0</a>
              <a href="https://osv.dev/">OSV.dev · upstream licences vary</a>
              <a href="https://www.first.org/epss/">FIRST EPSS · attribution requested</a>
              <a href="https://radar.cloudflare.com/">Cloudflare Radar · CC BY-NC 4.0</a>
              <a href="https://urlhaus.abuse.ch/">abuse.ch · community API fair use</a>
            </section>
            <section className="footer-column" aria-labelledby="footer-developers">
              <h2 id="footer-developers">Developers</h2>
              <a href={`${apiBaseUrl}/cves`}>Public CVE API</a>
              <a href={apiDocsUrl}>API documentation</a>
            </section>
            <section className="footer-column" aria-labelledby="footer-method">
              <h2 id="footer-method">Method</h2>
              <Link href="/changelog">Verification changes</Link>
              <p>Statuses follow current evidence and documented rules.</p>
            </section>
            <section className="footer-column" aria-labelledby="footer-legal">
              <h2 id="footer-legal">Legal</h2>
              <p>VulnWatch presents source data with its original links and terms.</p>
              <Link href="/sources">Review reuse terms before redistribution.</Link>
            </section>
          </div>
        </footer>
      </body>
    </html>
  );
}
