import type { Metadata } from "next";
import Link from "next/link";
import { Cormorant_Garamond, Inter, JetBrains_Mono } from "next/font/google";
import "./globals.css";

const cormorant = Cormorant_Garamond({
  subsets: ["latin"],
  weight: ["500"],
  variable: "--font-display",
  display: "swap",
});
const inter = Inter({
  subsets: ["latin"],
  weight: ["400", "500"],
  variable: "--font-ui",
  display: "swap",
});
const jetbrains = JetBrains_Mono({
  subsets: ["latin"],
  weight: ["400", "500"],
  variable: "--font-mono",
  display: "swap",
});
const apiBaseUrl = process.env.NEXT_PUBLIC_API_BASE_URL ?? "http://localhost:8000/api/v1";

export const metadata: Metadata = {
  title: "VulnWatch — Vulnerabilities, with their proof",
  description: "A public vulnerability feed with deterministic verification and source evidence.",
};

export default function RootLayout({ children }: Readonly<{ children: React.ReactNode }>) {
  return (
    <html lang="en">
      <body className={`${cormorant.variable} ${inter.variable} ${jetbrains.variable}`}>
        <header className="top-nav">
          <Link className="wordmark" href="/" aria-label="VulnWatch home">
            <span className="wordmark-mark" aria-hidden="true">✳</span>
            <span>VulnWatch</span>
          </Link>
          <nav aria-label="Main navigation">
            <Link href="/">Feed</Link>
            <Link href="/sources">Sources</Link>
            <Link href="/changelog">Changelog</Link>
            <a href={`${apiBaseUrl}/cves`} target="_blank" rel="noreferrer">API</a>
          </nav>
          <span className="nav-note">Public intelligence</span>
        </header>
        {children}
        <footer className="site-footer">
          <div className="footer-inner">
            <span className="footer-brand">VulnWatch</span>
            <span>Public vulnerability intelligence, with its sources in view.</span>
            <a href="https://www.cisa.gov/known-exploited-vulnerabilities-catalog">CISA KEV · CC0</a>
            <a href="https://nvd.nist.gov/">NVD · U.S. Government data</a>
          </div>
        </footer>
      </body>
    </html>
  );
}
