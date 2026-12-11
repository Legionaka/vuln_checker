---
version: alpha
name: VulnWatch-design
description: A monochrome, editorial interface for a public vulnerability intelligence platform, using the Ink wash palette (four neutral greys on a near-white canvas) with a serif display face. Adapted from the Claude DESIGN.md layout language and re-cut for a dense, search-first product app. The memorable element is the dark verification trail panel that explains why every item has its status. A second dark surface, the live observation map, shows observed attacks with the source and age of every signal.

colors:
  primary: "#252525"
  primary-active: "#545454"
  primary-disabled: "#cfcfcf"
  ink: "#252525"
  body: "#545454"
  body-strong: "#252525"
  muted: "#545454"
  muted-soft: "#7d7d7d"
  hairline: "#cfcfcf"
  hairline-soft: "#e2e2e2"
  canvas: "#fafafa"
  surface-soft: "#f2f2f2"
  surface-card: "#e6e6e6"
  surface-dark: "#252525"
  surface-dark-soft: "#2f2f2f"
  surface-dark-elevated: "#3d3d3d"
  on-primary: "#fafafa"
  on-dark: "#fafafa"
  on-dark-soft: "#cfcfcf"
  # Verification status: shape and word carry the meaning, the greys only add weight
  status-unverified: "#7d7d7d"
  status-unverified-bg: "#f2f2f2"
  status-corroborated: "#545454"
  status-corroborated-bg: "#e6e6e6"
  status-vendor: "#252525"
  status-vendor-bg: "#dadada"
  status-patched: "#252525"
  status-patched-bg: "#cfcfcf"
  status-disputed: "#545454"
  status-disputed-bg: "#fafafa"
  focus-ring: "#252525"

typography:
  display-lg:
    fontFamily: "Cormorant Garamond, EB Garamond, Georgia, serif"
    fontSize: 48px
    fontWeight: 500
    lineHeight: 1.1
    letterSpacing: -0.02em
  display-md:
    fontFamily: "Cormorant Garamond, EB Garamond, Georgia, serif"
    fontSize: 36px
    fontWeight: 500
    lineHeight: 1.15
    letterSpacing: -0.02em
  display-sm:
    fontFamily: "Cormorant Garamond, EB Garamond, Georgia, serif"
    fontSize: 28px
    fontWeight: 500
    lineHeight: 1.2
    letterSpacing: -0.01em
  title-md:
    fontFamily: "Inter, -apple-system, BlinkMacSystemFont, Segoe UI, Roboto, sans-serif"
    fontSize: 18px
    fontWeight: 500
    lineHeight: 1.4
  title-sm:
    fontFamily: "Inter, sans-serif"
    fontSize: 16px
    fontWeight: 500
    lineHeight: 1.4
  body-md:
    fontFamily: "Inter, sans-serif"
    fontSize: 16px
    fontWeight: 400
    lineHeight: 1.55
  body-sm:
    fontFamily: "Inter, sans-serif"
    fontSize: 14px
    fontWeight: 400
    lineHeight: 1.55
  caption:
    fontFamily: "Inter, sans-serif"
    fontSize: 13px
    fontWeight: 500
    lineHeight: 1.4
  identifier:
    fontFamily: "JetBrains Mono, ui-monospace, monospace"
    fontSize: 14px
    fontWeight: 500
    lineHeight: 1.4
  code:
    fontFamily: "JetBrains Mono, ui-monospace, monospace"
    fontSize: 13px
    fontWeight: 400
    lineHeight: 1.6
  button:
    fontFamily: "Inter, sans-serif"
    fontSize: 14px
    fontWeight: 500
    lineHeight: 1

rounded:
  sm: 6px
  md: 8px
  lg: 12px
  xl: 16px
  pill: 9999px

spacing:
  xxs: 4px
  xs: 8px
  sm: 12px
  md: 16px
  lg: 24px
  xl: 32px
  xxl: 48px
  section: 64px

components:
  top-nav:
    backgroundColor: "{colors.canvas}"
    textColor: "{colors.ink}"
    height: 64px
  button-primary:
    backgroundColor: "{colors.primary}"
    textColor: "{colors.on-primary}"
    rounded: "{rounded.md}"
    height: 40px
    padding: 12px 20px
  button-primary-active:
    backgroundColor: "{colors.primary-active}"
  button-secondary:
    backgroundColor: "{colors.canvas}"
    textColor: "{colors.ink}"
    rounded: "{rounded.md}"
    height: 40px
  button-secondary-on-dark:
    backgroundColor: "{colors.surface-dark-elevated}"
    textColor: "{colors.on-dark}"
  search-input:
    backgroundColor: "{colors.canvas}"
    textColor: "{colors.ink}"
    rounded: "{rounded.md}"
    height: 48px
    padding: 12px 16px
  feed-list:
    backgroundColor: "{colors.canvas}"
    rounded: "{rounded.lg}"
  feed-row:
    backgroundColor: "{colors.canvas}"
    textColor: "{colors.ink}"
    padding: 16px 20px
  verification-badge:
    textColor: "{colors.ink}"
    typography: "{typography.caption}"
    rounded: "{rounded.pill}"
    padding: 4px 10px
  kev-chip:
    backgroundColor: "{colors.surface-dark}"
    textColor: "{colors.on-dark}"
    typography: "{typography.caption}"
    rounded: "{rounded.pill}"
    padding: 4px 10px
  filter-panel:
    backgroundColor: "{colors.surface-soft}"
    rounded: "{rounded.lg}"
    padding: 20px
  category-tab:
    textColor: "{colors.muted}"
    rounded: "{rounded.md}"
    padding: 8px 14px
  category-tab-active:
    backgroundColor: "{colors.surface-card}"
    textColor: "{colors.ink}"
  evidence-panel:
    backgroundColor: "{colors.surface-dark}"
    textColor: "{colors.on-dark}"
    rounded: "{rounded.lg}"
    padding: 24px
  evidence-code-block:
    backgroundColor: "{colors.surface-dark-soft}"
    textColor: "{colors.on-dark}"
    typography: "{typography.code}"
    rounded: "{rounded.md}"
    padding: 16px
  map-panel:
    backgroundColor: "{colors.surface-dark}"
    textColor: "{colors.on-dark}"
    rounded: "{rounded.lg}"
    padding: 24px
  signal-row:
    backgroundColor: "{colors.canvas}"
    textColor: "{colors.ink}"
    padding: 12px 20px
  callout-card:
    backgroundColor: "{colors.primary-active}"
    textColor: "{colors.on-primary}"
    rounded: "{rounded.lg}"
    padding: 48px
  footer:
    backgroundColor: "{colors.surface-dark}"
    textColor: "{colors.on-dark-soft}"
---

# VulnWatch Design System

## Overview

VulnWatch tells people whether a vulnerability is real, exploited and patched, and shows its working. The interface keeps the Claude design language for layout, type and restraint, but uses the Ink wash palette: four neutral greys and no accent colour. It reads as printed and calm, a deliberate contrast with the neon dashboards of most security tools. Trust here comes from clarity, not from alarm.

**Audience:** developers, sysadmins and small security teams who check this between other tasks.
**Primary job:** find a CVE or product, understand its verification status in seconds, and see why it has that status.

**The one memorable element** is the dark verification-trail panel on the CVE page. Everything else (feed, filters, forms) stays flat, light and quiet so that panel carries the product's promise: statuses come from deterministic rules, and you can inspect them.

### Where this departs from the Claude marketing guide

The source guide describes a marketing site. VulnWatch is a working app, so these things change:

- **Rows, not a card grid.** The feed is one list with hairline dividers. Identical rounded cards would hide the information hierarchy.
- **Section spacing is 64px**, not 96px. App pages are denser.
- **Status is shape-led.** With no accent colours, each status gets a distinct shape, a word and a grey weight.
- **No uppercase tracked labels** and no decorative eyebrows. Badges use sentence case.
- **Keyboard focus and a minimal row hover are specified**, because the source guide documents neither and an app needs both.
- **Dark surface = evidence.** Dark panels appear only where raw proof or raw observation is shown (verification trail, payloads, API examples, the live map) plus the footer.

## Colors

- **Canvas `#fafafa`**: page floor, a near-white neutral (a tint of the palette). Never pure white.
- **Surface soft / card** (`#f2f2f2`, `#e6e6e6`): filter panel, tab track, badge backgrounds. These are tints of the palette.
- **Ink `#252525`, body and muted `#545454`**: the text ladder. Hairlines use `#cfcfcf`. `#7d7d7d` is for icons, dots and map land only, never for text, because it falls below AA contrast on light surfaces.
- **Action colour is ink**: primary buttons `#252525` (pressed `#545454`), text links (always underlined, since there is no accent to set them apart) and the focus ring.
- **Dark `#252525`**: evidence panel, map panel, KEV chip, code blocks, footer. Text on dark uses `#fafafa` and `#cfcfcf`.

### Verification status

Each status has a colour *and* a distinct shape, so it never relies on colour alone.

| Status | Shape | Dot colour | Pill background | Meaning |
|---|---|---|---|---|
| Unverified | hollow ring | `status-unverified` | `status-unverified-bg` | Community mentions only |
| Corroborated | half-filled circle | `status-corroborated` | `status-corroborated-bg` | Multiple independent sources agree |
| Vendor-confirmed | filled circle | `status-vendor` | `status-vendor-bg` | Vendor, GHSA or OSV advisory exists |
| Patched | check mark | `status-patched` | `status-patched-bg` | A fixed version is published |
| Disputed / Rejected | cross | `status-disputed` | `status-disputed-bg` | Marked disputed or rejected |

Badge text is always `{colors.ink}` for contrast. With a monochrome palette, the shape and the status word carry the meaning, and the greys only add weight. Disputed also gets a dashed outline.

### Severity and exploitation

- **Severity** is the CVSS score as a number in `{typography.title-sm}` with the word beside it ("9.8 Critical"), plus a 4px bar under it filled in proportion to the score. The bar is ink on a hairline track, so it never competes with status colours.
- **Exploited in the wild (CISA KEV)** uses `kev-chip`: a dark pill with a small flame glyph. It is the only high-contrast chip in the feed, so it reads first.
- **EPSS** shows as a plain percentage in muted text with a tooltip explaining it.

### Feed status and live observations

| State | Marker | Meaning |
|---|---|---|
| Live | filled ink dot | Updated within the last 5 minutes |
| Delayed | light-grey dot with an outline | Source is late; show the last-updated time |
| Offline | hollow ring | No data; show how long ago it last answered |

The state word always appears beside the dot. Observation points on the map are light grey (`#cfcfcf`) and fade with age. There are no arcs between countries, because that would imply a known attacker.

## Typography

- **Display:** Cormorant Garamond 500 (substitute for Copernicus / Tiempos Headline), negative tracking. Used only for page titles and the CVE page headline.
- **UI and body:** Inter 400/500.
- **Identifiers:** JetBrains Mono for CVE IDs, versions, hashes and code only. Not for generic small labels.

Rules:
- Serif body copy gets slightly more line-height than sans (1.6 versus 1.55).
- Keep reading lines under 80 characters. The summary on the CVE page is capped at 68ch.
- Emphasis comes from size before weight. Do not bold the serif.
- Do not accent a single word in a headline with colour or italics.

| Token | Use |
|---|---|
| `display-lg` 48 | Home and search page title |
| `display-md` 36 | CVE page headline |
| `display-sm` 28 | Section titles, empty states |
| `title-md` / `title-sm` | Feed row titles, panel headings |
| `body-md` / `body-sm` | Summaries, metadata |
| `caption` | Badges, chips, timestamps |
| `identifier` | CVE IDs |

## Layout

- Max content width 1200px, centred. 4px base unit.
- **Feed page:** left-aligned throughout. Search sits directly under the page title. Filter panel on the left (260px), feed on the right.
- **CVE page:** two columns. Left (about 62%) holds summary, affected products, sources and linked community posts. Right (about 38%, sticky) holds the dark evidence panel.
- Alignment is left everywhere. Nothing is centred except the empty state.

### Feed page

```
┌ top-nav: [spike] VulnWatch   Feed  Search  Watchlists  API        Sign in  [Create watchlist] ┐
│                                                                                                │
│  Vulnerabilities, with their proof                              (display-lg, left)            │
│  [ Search CVE ID, product or vendor ........................................ ] [Search]      │
│  ( All ) Exploited   Newly patched   Disputed                   (category-tab row)            │
│                                                                                                │
│  ┌ filter-panel ──┐   ┌ feed-list ───────────────────────────────────────────────────────┐    │
│  │ Verification   │   │ CVE-2026-1234  [KEV]          ◐ Corroborated   9.8 Critical      │    │
│  │ ○ ◐ ● ✓ ✕      │   │ Remote code execution in ExampleLib 2.x        EPSS 71%          │    │
│  │ Severity       │   │ Updated 2 hours ago · 3 sources                                  │    │
│  │ Product        │   ├──────────────────────────────────────────────────────────────────┤    │
│  │ Date range     │   │ next row ...                                                     │    │
│  └────────────────┘   └──────────────────────────────────────────────────────────────────┘    │
└────────────────────────────────────────────────────────────────────────────────────────────────┘
```

### CVE page

```
┌ top-nav ───────────────────────────────────────────────────────────────────────────────────────┐
│  CVE-2026-1234  [KEV]                                                                          │
│  Remote code execution in ExampleLib 2.x                        (display-md)                   │
│  ◐ Corroborated · confidence 72 [▮▮▮▮▮▮▮░░░]                                                   │
│                                                                                                │
│  Summary                  (body, 68ch)          ┌ evidence-panel (dark, sticky) ────────────┐   │
│  Affected products                              │ Why this status                           │   │
│  Fixed versions                                 │ Rule: 2+ independent sources reference    │   │
│  Sources (list, each with link + fetched time)  │ Evidence: NVD, GHSA                       │   │
│  Community discussion (linked posts)            │ ┌ code block: source records ──────────┐  │   │
│                                                 │ Timeline of status changes (dated)       │   │
│                                                 └───────────────────────────────────────────┘   │
└────────────────────────────────────────────────────────────────────────────────────────────────┘
```

The timeline inside the evidence panel is a true sequence (events in time order), so it is the one place a vertical line with dated nodes is justified.

### Live threats page

```
┌ top-nav (Live threats is a nav link) ──────────────────────────────────────────────────────────┐
│  Live threats                                                   (display-lg, left)            │
│  Attacks observed by public sensor networks, with the source and age of every signal.         │
│  ┌ map-panel (dark, dot-matrix) ──────────────────────┐  ┌ feed status (surface-soft) ──────┐ │
│  │ Observed attacks       Observation window [1h]   │  │ ● Cloudflare Radar  Live, 12s    │ │
│  │  light points sized by volume, fading with age     │  │ ● abuse.ch          Delayed, 14m │ │
│  └────────────────────────────────────────────────────┘  │ Most observed targets (bars)     │ │
│  Latest signals [All] [Cloudflare Radar] [abuse.ch]      └──────────────────────────────────┘ │
│  description | target country · source · age                                                     │
└────────────────────────────────────────────────────────────────────────────────────────────────┘
```

Signals that mention a CVE link to that CVE page, so the live view and the verification view stay connected.

### Map behaviour

Radar reports its top target locations only. The map therefore displays those reported countries rather than implying coverage of every country. The source status may show “Data up to” using the source's published/update time separately from when VulnWatch last fetched it.

- **Geometry:** land is a dot-matrix mask generated once from Natural Earth 110m land data on a 2 degree grid and drawn as a single SVG path in `#545454`. Regenerate it with the same script rather than redrawing by hand.
- **Points:** one per country, not one per event. Radius grows with the highest mean percentage share across the attack layers (capped). Opacity falls with the age of the latest observation (floor 35%). Points are light grey (`#cfcfcf`).
- **Selecting:** click, tap, or Enter or Space on a focused point opens the details panel under the map. The selected point gets a light ring. Selecting it again, the Close button, or Escape dismisses the panel.
- **Details panel:** country name, mean percentage share, most observed type, a per-type percentage breakdown, the five latest signals (time, type, source, optional linked CVE) and the location caveat. It updates in place without moving focus.
- **Empty state:** "Select a point on the map to see its signals."
- **Legend:** "Point size shows each country's share of observed attack traffic in the selected window. Brighter points were observed more recently." Values are relative shares, not attack counts.
- **Observation window:** the select sits in the map panel header beside its live timestamp.
- **Accessibility:** points are `role="button"` with labels such as "Germany, 18 percent of observed attack traffic. Open details." The transparent hit circle has a 30 SVG-unit radius; at the 375px layout width it remains at least 24 CSS pixels across. Focus shows the ring. Links inside the panel use `#fafafa` and are underlined.

## Components

- **top-nav**: 64px, canvas background with a hairline underline, spike-style mark plus wordmark at left, nav links in `button` type, "Sign in" as a text link, one ink primary button on the right. Collapses to a hamburger below 768px.
- **search-input**: 48px tall (larger than the 40px standard because search is the main action), muted magnifier icon at the left. Hairline border; on focus an ink border plus a 3px ring at 15% alpha. Placeholder: "CVE ID, product or vendor".
- **feed-row**: a table-like grid on desktop with a muted column header (Vulnerability, Verification, Severity, EPSS), 16px/20px padding, hairline-soft dividers. First column: CVE ID in `identifier`, title in `title-sm`, one-line meta in muted `body-sm`. Then badge, severity number and bar, EPSS. The whole row is one link. Below 768px the header hides and the cells wrap under the title.
- **category-tab group**: a segmented control (card-coloured track, radius 10, 4px padding). The active tab sits on a canvas-coloured pill.
- **verification-badge**: pill with the status shape and name. Always shows the label, never an icon alone.
- **kev-chip**: see above. One per item at most.
- **filter-panel**: `surface-soft`, radius 12. Verification filters are the five badges themselves, used as toggles, so the legend and the control are the same thing. Collapses into a bottom sheet on mobile.
- **evidence-panel**: dark surface, radius 12, padding 24. Contains "Why this status", the rule that fired in plain words, the evidence links, a `code-window`-style block of raw source records, and the status timeline. Secondary buttons inside use `button-secondary-on-dark`.
- **callout-card**: used once, at the foot of the feed page, to prompt creating a watchlist. Mid-grey (`primary-active`) surface, heading in `display-sm`, a light button.
- **footer**: dark, four columns (Product, Data sources, Developers, Legal). Data sources and their licences are listed, since attribution is a compliance requirement.
- **map-panel**: dark surface, radius 12. Dot-matrix land in mid-grey, light-grey hotspot points, a legend line and the details-panel beneath. Header shows the title and a live-chip (light pulsing dot, "Live, updated 3s ago"). The pulse is the only looping motion in the product and stops under reduced motion.
- **feed-status**: a list in a surface-soft panel. Each row is a status dot, the source name, then the state and age.
- **details-panel**: sits inside the map-panel under a hairline. Title in `display-sm`, a Close button (`surface-dark-elevated`, 40px high), percentage-share type bars (light fill on a `#3d3d3d` track), up to five signal rows, and a small location caveat line in `on-dark-soft`.
- **signal-row**: age in mono, attack type, target country, source, linked CVE. Wraps to two columns on mobile.

### States

- **Default and pressed** are documented per component. Primary darkens to `primary-active` on press.
- **Keyboard focus:** 2px ink outline (light on dark surfaces) with 2px offset on every interactive element. Never removed.
- **Row hover:** background steps to `surface-soft`. No other hover effects, no shadows, no lifting.
- **Disabled:** `primary-disabled` background, muted text.

## Elevation

Flat first. Depth comes from light versus dark greys, not shadow. Allowed shadow: `0 1px 3px rgba(37,37,37,0.08)` on dropdown menus and tooltips only.

## Shapes

| Token | Use |
|---|---|
| 8px | Buttons, inputs, tabs |
| 12px | Feed list container, filter panel, evidence panel, callout |
| 16px | Reserved for the home-page hero container if one is added |
| pill | Badges and chips |

Different elements get different radii by role. Do not apply one radius to everything.

## Motion

Almost none.
- One orchestrated moment: on first load of the feed, rows fade in once as a group.
- Motion that answers an action is fine: filter panel opening, status timeline expanding, copy-to-clipboard confirmation.
- No scroll-triggered section reveals, no card hover lifts.
- Everything respects `prefers-reduced-motion`.

## Writing

Plain language, sentence case, active voice. Name things by what the person understands.

- **Buttons say what happens:** "Create watchlist", "Copy API key", "Clear filters". Never "Submit".
- **Consistent vocabulary:** the action "Follow" produces the toast "Following CVE-2026-1234". Do not mix "watch", "follow" and "track".
- **Status explanations are one sentence:** "Corroborated: at least two independent sources report this CVE." Do not use jargon like "multi-source consensus".
- **Empty states give direction:** "No results for 'exampleib'. Check the spelling, or search by CVE ID such as CVE-2026-1234."
- **Errors say what happened and how to fix it** and never apologise: "Couldn't load advisories. Source data is delayed. Try again in a few minutes."
- **Disclaimers where needed:** AI-generated summaries of community posts carry the label "Summary generated by AI" next to them. Verification statuses never do, because they are rule-based.
- **Say "observed", not "attacked by".** "Traffic observed from Brazil" is accurate. Locations come from IP geolocation and can be wrong.
- **Always show a signal's age and source**, as "just now", "40s ago" or "14m ago".

## Do

- Anchor every page on the near-white canvas.
- Keep serif for headings and Inter for everything people read and operate.
- Use ink for actions, underlined links and focus; keep every colour inside the four Ink wash greys and their tints.
- Show status as shape plus colour plus word.
- Put raw proof on dark surfaces, and only proof.
- Keep the feed dense and scannable. One row, one item.

## Don't

- Don't introduce hues. No blue, red, green or amber, even for severity.
- Don't add an accent colour. Status and severity are carried by shape, label and grey weight.
- Don't use uppercase tracked labels, numbered markers for non-sequences, or eyebrows above headings.
- Don't add a trailing arrow to links and buttons.
- Don't wrap every item in an identical rounded card with a shadow.
- Don't add gradient washes, stat-banner heroes, or decorative illustration.
- Don't use motion to decorate.
- Don't draw arcs or lines from an "attacker" country to a target.
- Don't list victim IPs, targets or exploit details on the live page.

## Responsive

| Width | Changes |
|---|---|
| < 768px | Hamburger nav. Filters move to a bottom sheet. Feed row stacks: title and summary first, badge, severity and EPSS on a second line. CVE page becomes one column with the evidence panel below the summary (no longer sticky). Display type scales 48 to 32. |
| 768 to 1024px | Filter panel collapses to a horizontal chip row above the feed. CVE page stays two columns. |
| 1024px and up | Full layout as drawn. Content capped at 1200px. |

- Minimum touch target 40px; icon buttons 40px on touch devices.
- Code blocks scroll horizontally rather than wrapping.
- Body text meets WCAG AA contrast on canvas, card and dark surfaces. Muted text is used only for non-essential metadata.

## Implementation notes

- Define all colours, type and spacing as CSS custom properties on `:root` from the tokens above. Never inline hex.
- Load Cormorant Garamond (500), Inter (400, 500) and JetBrains Mono (400, 500) from Google Fonts with `font-display: swap`.
- Create the status colours, shapes and labels in a single `VerificationBadge` component so the five states stay consistent everywhere.
- One component at a time: build `VerificationBadge`, `FeedRow`, `EvidencePanel`, then the pages.

## Known gaps

- Copernicus and StyreneB are licensed Anthropic typefaces; Cormorant Garamond and Inter are the open substitutes used here.
- The VulnWatch logo and mark are still to be designed. A simple radial or crosshair-style glyph beside the wordmark would echo the source language without copying it.
- Dark mode for the whole app is out of scope. Only evidence surfaces are dark.
- Data tables for the public API docs and dashboard charts are not specified yet.
- The prototype's signals are simulated per-event records. Real feeds are aggregated (Cloudflare Radar gives country-level time series) or indicator-based (abuse.ch). abuse.ch display signals summarize each source and signal type per 15-minute bucket, with a separate daily signal for each known tagged CVE; the page filters by source. Raw indicators stay internal in `source_record.payload`. Every live source also needs a licence check; see docs/DATA_SOURCES.md.
