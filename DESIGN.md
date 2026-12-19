---
name: Penta
description: Daylight Packet Ledger (Cobalt) visual system for the Penta web presence.
colors:
  accent: "oklch(52% 0.19 258)"
  accent-deep: "oklch(43% 0.2 262)"
  accent-edge: "oklch(39% 0.16 260)"
  accent-2: "oklch(76% 0.13 254)"
  accent-wash: "oklch(95% 0.028 256)"
  accent-ink: "oklch(98.6% 0.005 250)"
  focus: "oklch(52% 0.19 258)"
  success: "oklch(50% 0.12 150)"
  error: "oklch(52% 0.19 27)"
  graphite-ok: "oklch(78% 0.13 152)"
  graphite-err: "oklch(76% 0.16 25)"
  key-face: "oklch(99.4% 0.003 250)"
  paper: "oklch(98.6% 0.005 250)"
  paper-2: "oklch(96.2% 0.008 252)"
  paper-3: "oklch(93% 0.011 252)"
  rule: "oklch(90% 0.009 252)"
  rule-2: "oklch(83% 0.012 252)"
  key-edge: "oklch(80% 0.016 254)"
  muted: "oklch(50% 0.018 258)"
  ink-2: "oklch(36% 0.022 260)"
  ink: "oklch(21% 0.028 262)"
  graphite: "oklch(21% 0.024 262)"
  graphite-2: "oklch(26.5% 0.026 262)"
  graphite-rule: "oklch(34% 0.025 262)"
  graphite-select: "oklch(30% 0.065 258)"
  graphite-muted: "oklch(72% 0.022 256)"
  graphite-ink: "oklch(93% 0.010 250)"
  glyph-1: "oklch(89% 0.025 254)"
  glyph-2: "oklch(81% 0.045 255)"
  glyph-3: "oklch(70% 0.085 256)"
  glyph-4: "oklch(60% 0.13 257)"
typography:
  display:
    fontFamily: "\"Familjen Grotesk\", system-ui, sans-serif"
    fontSize: "clamp(2.25rem, 4vw + 0.5rem, 3.75rem)"
    fontWeight: 600
    lineHeight: 1.02
    letterSpacing: "-0.028em"
  headline:
    fontFamily: "\"Familjen Grotesk\", system-ui, sans-serif"
    fontSize: "clamp(2rem, 2.5vw + 1rem, 3.5rem)"
    fontWeight: 600
    lineHeight: 1.02
    letterSpacing: "-0.028em"
  title:
    fontFamily: "\"Familjen Grotesk\", system-ui, sans-serif"
    fontSize: "clamp(1.25rem, 0.75vw + 0.875rem, 1.625rem)"
    fontWeight: 500
    lineHeight: 1.2
    letterSpacing: "-0.028em"
  lead:
    fontFamily: "\"IBM Plex Sans\", system-ui, sans-serif"
    fontSize: "clamp(1.125rem, 0.35vw + 1rem, 1.375rem)"
    fontWeight: 400
    lineHeight: 1.45
  body:
    fontFamily: "\"IBM Plex Sans\", system-ui, sans-serif"
    fontSize: "1rem"
    fontWeight: 400
    lineHeight: 1.55
  label:
    fontFamily: "\"Familjen Grotesk\", system-ui, sans-serif"
    fontSize: "0.875rem"
    fontWeight: 500
    lineHeight: 1
  mono:
    fontFamily: "\"JetBrains Mono\", ui-monospace, monospace"
    fontSize: "0.875rem"
    fontWeight: 400
    lineHeight: 1.6
rounded:
  input: "6px"
  card: "8px"
  cut-sm: "4px"
  cut-lg: "16px"
spacing:
  3xs: "2px"
  2xs: "4px"
  xs: "8px"
  sm: "12px"
  md: "16px"
  lg: "24px"
  xl: "40px"
  2xl: "64px"
  3xl: "96px"
  4xl: "144px"
  gap-columns: "32px"
  gutter: "64px"
  section-s: "120px"
  section: "144px"
  section-l: "176px"
components:
  keycap-primary:
    backgroundColor: "{colors.accent}"
    textColor: "{colors.accent-ink}"
    typography: "{typography.label}"
    rounded: "{rounded.input}"
    padding: "0 24px"
    height: "48px"
  keycap-primary-hover:
    backgroundColor: "{colors.accent-deep}"
    textColor: "{colors.accent-ink}"
  keycap-quiet:
    backgroundColor: "{colors.key-face}"
    textColor: "{colors.ink}"
    typography: "{typography.label}"
    rounded: "{rounded.input}"
    padding: "0 24px"
    height: "48px"
  keycap-quiet-hover:
    backgroundColor: "{colors.paper}"
    textColor: "{colors.ink}"
  keycap-compact:
    backgroundColor: "{colors.key-face}"
    textColor: "{colors.ink}"
    typography: "{typography.label}"
    rounded: "{rounded.input}"
    padding: "0 16px"
    height: "44px"
  tray:
    backgroundColor: "{colors.paper-3}"
    rounded: "{rounded.card}"
    padding: "8px"
  tray-key:
    backgroundColor: "{colors.key-face}"
    textColor: "{colors.ink-2}"
    typography: "{typography.label}"
    rounded: "{rounded.input}"
    padding: "0 16px"
    height: "44px"
  tray-key-pressed:
    backgroundColor: "{colors.paper}"
    textColor: "{colors.ink}"
  nav-bar:
    backgroundColor: "{colors.key-face}"
    textColor: "{colors.ink}"
    rounded: "{rounded.card}"
    padding: "8px 16px"
    height: "60px"
  cut-panel:
    backgroundColor: "{colors.paper}"
    textColor: "{colors.ink}"
    rounded: "{rounded.card}"
    padding: "40px"
  graphite-console:
    backgroundColor: "{colors.graphite}"
    textColor: "{colors.graphite-ink}"
    rounded: "{rounded.card}"
    padding: "24px"
  input-field:
    backgroundColor: "{colors.key-face}"
    textColor: "{colors.ink}"
    typography: "{typography.body}"
    rounded: "{rounded.input}"
    padding: "0 16px"
    height: "48px"
  cli-chip:
    backgroundColor: "{colors.key-face}"
    textColor: "{colors.ink}"
    typography: "{typography.mono}"
    rounded: "{rounded.card}"
    padding: "8px 8px 8px 16px"
  data-table:
    backgroundColor: "{colors.paper}"
    textColor: "{colors.ink}"
    typography: "{typography.body}"
    padding: "16px"
---

# Design System: Penta

## Overview

**Creative North Star: "Daylight Packet Ledger"**

Penta's web design system treats a security workbench like an open daylight technical specification and live packet ledger rather than a dark-mode hacker terminal. Cool drafting paper, crisp blue-grey hairlines, and balanced grotesk typography establish calm editorial clarity across the page, while deep graphite console bays hold live HTTP traffic, policy verdicts, and CLI output in sharp material contrast.

Every physical affordance is restrained and mechanical. Panels wear asymmetric chamfered corners, primary and secondary actions behave like tactile keycaps with 3px bottom lips that depress on click, and a single electric cobalt signal carries focus and primary intent without competing neon accents. Dark-mode cyberpunk clichés, glowing terminal tropes, and generic icon-card SaaS grids are explicitly rejected in favor of real interactive instruments and tabular engineering evidence.

**Key Characteristics:**
- Cool daylight paper surfaces paired with deep graphite console bays for live technical artifacts
- Single electric cobalt accent family (plus sky-cobalt highlights inside dark consoles)
- Asymmetric cut-corner geometry (`16px` bevels paired with `4px` rounded corners where supported, `8px` fallback)
- Mechanical 3px-edge keycap buttons and sunken keycap trays with `120ms` physical detent motion
- Strict three-font hierarchy: Familjen Grotesk for display and labels, IBM Plex Sans for prose, JetBrains Mono strictly for HTTP, CLI, and policy data
- Subtle `8px × 16px` ASCII traffic field in the hero with explicit user pause and reduced-motion freezing

## Colors

A cool blue-tinted OKLCH daylight palette anchored by drafting paper and deep blueprint ink, punctured by one electric cobalt signal and dark graphite instrument bays.

### Primary
- **Electric Cobalt** (`accent`): Primary keycap fill, text caret, active borders, CLI prompt `$`, and hover link underlines. Used sparingly so primary actions stand out immediately.
- **Deep Cobalt** (`accent-deep`): Hover state fill for primary keycaps and peak intensity step in the hero ASCII traffic field.
- **Cobalt Keycap Edge** (`accent-edge`): Border stroke and 3px bottom mechanical lip on primary cobalt keycaps.
- **Sky Cobalt** (`accent-2`): High-legibility accent reserved for dark graphite surfaces—syntax tokens (`POST`, `PATCH`, `$ cmd`), active workbench tab borders, outlined console accent buttons, and policy gate connector elbows.
- **Cobalt Wash** (`accent-wash`): Subtle daylight selection tint for the active workflow step, highlighted registry table rows, and checked OS segments.
- **Paper White on Cobalt** (`accent-ink`): Foreground text on primary cobalt keycaps and interior strokes of the Penta wordmark mark.
- **Cobalt Focus Ring** (`focus`): Normative `2px` solid `:focus-visible` indicator across all interactive controls.

### Neutral
- **Porcelain Key Face** (`key-face`): Brightest elevated surface for the floating navigation bar, keycap tops, CLI copy chip, and form inputs.
- **Daylight Drafting Paper** (`paper`): Default page canvas, cut-corner containers, whitelist form surface, and mast footer.
- **Drafting Sheet** (`paper-2`): Secondary daylight rung for the workflow preview frame, hover rows, and the full-width whitelist section band.
- **Sunken Tray** (`paper-3`): Recessed backdrop for keycap switcher trays and placeholder media slot gradients.
- **Blue-Grey Hairline** (`rule`): Default `1px` structural divider for cut-corner containers, table rows, section rules, and workflow lists.
- **Drafting Rule Strong** (`rule-2`): Higher-contrast `1px` outline for the floating nav bar, quiet keycaps, CLI chip, form shell, and table top rules.
- **Porcelain Key Edge** (`key-edge`): `3px` bottom physical edge beneath quiet keycaps.
- **Slate Muted** (`muted`): Column headers, definition terms, legal/meta notes, input resting borders, and placeholders on daylight paper.
- **Drafting Ink Secondary** (`ink-2`): Lead paragraphs, navigation links, Q&A answers, workflow descriptions, and figure captions.
- **Deep Blueprint Ink** (`ink`): Primary headings, body copy, keycap text, and active states on daylight surfaces.
- **Deep Graphite Bay** (`graphite`): Primary dark surface for the interactive workbench, policy mapping diagram, and dark repeater diff panel.
- **Raised Graphite Chrome** (`graphite-2`): Secondary dark surface for console top/bottom toolbars, inline edit rows, JSON/CLI code wells, and mapping column headers.
- **Graphite Hairline** (`graphite-rule`): `1px` structural border, pane divider, row rule, and default console button outline on dark bays.
- **Graphite Cobalt Selection** (`graphite-select`): Active tab background inside graphite console bars.
- **Graphite Secondary Ink** (`graphite-muted`): Console pane labels, inactive tabs, header keys, and footer hints.
- **Graphite Primary Ink** (`graphite-ink`): Primary readable text for raw HTTP requests, CLI output, policy sources, and console buttons.
- **ASCII Field Glyph Ramp** (`glyph-1` through `glyph-4`): Four stepped cool blue-grey intensities driving the hero dot grid (`glyph-1`) and the `8px × 16px` ASCII traffic canvas (`glyph-1` to `glyph-4`, peaking at `accent-deep`).

### Status
- **Ledger Green** (`success`): Pass verdicts in offline posture tables and whitelist submission confirmation on daylight paper.
- **Ledger Vermilion** (`error`): Fail verdicts, `aria-invalid="true"` input borders, and form validation errors on daylight paper.
- **Console Mint** (`graphite-ok`): `ALLOW` policy verdicts and `200 OK` replay responses inside graphite console bays.
- **Console Coral** (`graphite-err`): `REFUSE` policy verdicts, `403` blocks, and dropped requests inside graphite console bays.

### Named Rules
**The One Cobalt Signal Rule.** Electric cobalt (`accent`) marks at most one solid primary keycap per viewport plus focused controls; buttons inside dark graphite bays step down to outlined sky-cobalt (`accent-2`) so the page's primary call to action stays unambiguous.

**The Split-Temperature Surface Rule.** Editorial prose, navigation, tables, and forms live on daylight paper (`paper`, `paper-2`, `key-face`); deep graphite (`graphite`, `graphite-2`) is reserved strictly for machine artifacts such as raw HTTP traffic, CLI sessions, and policy gate mappings.

## Typography

**Display Font:** Familjen Grotesk (fallback: `system-ui, sans-serif`; loaded weights `500`, `600`)
**Body Font:** IBM Plex Sans (fallback: `system-ui, sans-serif`; loaded weights `400`, `500`)
**Label/Mono Font:** Familjen Grotesk (`500`) for UI labels and controls; JetBrains Mono (fallback: `ui-monospace, monospace`; loaded weights `400`, `500`) strictly for machine data.

**Character:** Compact, slightly tight geometric-grotesk display headlines sit above calm humanist technical prose, while a crisp monospace register separates live protocol traffic and CLI commands from human language.

### Hierarchy
- **Display** (`600`, `clamp(2.25rem, 4vw + 0.5rem, 3.75rem)` hero/mast and up to `clamp(2.75rem, 5vw + 1rem, 5.25rem)` base `h1`, line-height `1.02`, tracking `-0.028em`): Hero display statement (`max-width: 15ch`) and mast footer wordmark.
- **Headline** (`600`, `clamp(2rem, 2.5vw + 1rem, 3.5rem)`, line-height `1.02`, tracking `-0.028em`): Section headings (`max-width: 30ch`).
- **Title** (`500`, `clamp(1.25rem, 0.75vw + 0.875rem, 1.625rem)`, line-height `1.2`, tracking `-0.028em`): Workflow step titles, Q&A questions, and `h3` headings (`max-width: 40ch`).
- **Lead** (`400`, `clamp(1.125rem, 0.35vw + 1rem, 1.375rem)`, line-height `1.45`): Section introductions and hero lead copy in `ink-2` (`max-width: 40ch–52ch`).
- **Body** (`400`, `1rem`, line-height `1.55`): Standard narrative text, table descriptions, and form inputs (`max-width: 65ch` on unclassed paragraphs).
- **Label** (`500`, `0.875rem` with `0.8125rem` for compact metadata/mobile labels, line-height `1`): Keycaps, nav links, tray tabs, workbench tabs, form labels, and table headers in Familjen Grotesk.
- **Mono** (`400`, `0.875rem` with `0.8125rem` in JSON payloads and narrow CLI chips, line-height `1.6`–`1.7`): HTTP requests/responses, CLI commands, policy targets, BLAKE3 receipts, crate names, and standards codes in JetBrains Mono. Numeric tables and figures apply `font-variant-numeric: tabular-nums`.

### Named Rules
**The Strict Monospace Boundary Rule.** JetBrains Mono is reserved exclusively for protocol payloads, CLI commands, hostnames, hashes, crate names, and standards codes—never for marketing headlines, navigation links, or body copy.

**The Balanced Measure Rule.** Headings disable synthetic bolding (`font-synthesis: none`) and use `text-wrap: balance` with `-0.028em` tracking; body copy uses `text-wrap: pretty` and never exceeds `65ch`.

## Layout

The page runs inside a `1440px` centered container with responsive horizontal gutters (`64px` desktop, `24px` at `<= 60rem`, `16px` at `<= 40rem`) and a `32px` column gap (`16px` at `<= 40rem`). All multi-column compositions favor asymmetric editorial splits over equal grids: `5fr / 7fr` for the hero stage, split section headers, pinned workflow, and whitelist band, and `4fr / 8fr` for Q&A rows.

Vertical rhythm varies deliberately across bands so sections feel paced rather than stamped: compact (`120px`), standard (`144px`), and generous (`176px`), compressing proportionally to `80px / 96px / 120px` below `60rem` and `56px / 72px / 96px` below `40rem`. The hero stage fills `calc(100dvh - 76px)` on desktop and releases to natural height below `60rem` to keep mobile fold height tight.

Sticky layering uses a disciplined z-index ladder (`base: 1`, `raised: 10`, `dropdown: 100`, `sticky: 200`, `sticky-nav: 300`, `modal: 400`, `toast: 500`, `tooltip: 600`), with `scroll-padding-top: 96px` so anchor jumps clear the sticky top bar. Below `60rem`, multi-column grids collapse to a single column, the sticky workflow frame becomes static, navigation shifts into a dropdown drawer, and below `40rem` data tables transform into stacked labeled rows via `data-label` headers.

## Elevation & Depth

Surfaces are flat by default and establish hierarchy through `1px` hairline borders and stepped cool-paper tones (`key-face` -> `paper` -> `paper-2` -> `paper-3`) rather than diffuse drop shadows. Only tactile hardware controls carry physical depth, modeled as crisp bottom edges that compress downward when pressed.

### Shadow Vocabulary
- **Card Hairline Lift** (`box-shadow: 0 1px 2px oklch(21% 0.028 262 / 0.06)`): Barely perceptible separation for the floating top navigation bar and unpressed tray keys.
- **Quiet Keycap Lip** (`box-shadow: 0 3px 0 0 var(--color-key-edge), 0 6px 8px -4px oklch(21% 0.028 262 / 0.28), inset 0 1px 0 oklch(100% 0 0 / 0.9)`): `3px` porcelain bottom edge, grounded drop, and crisp top specular highlight on resting secondary keycaps.
- **Primary Keycap Lip** (`box-shadow: 0 3px 0 0 var(--color-accent-edge), 0 6px 8px -4px oklch(30% 0.12 260 / 0.45), inset 0 1px 0 oklch(100% 0 0 / 0.22)`): `3px` cobalt bottom edge and subtle top sheen on primary cobalt keycaps.
- **Depressed Detent** (`box-shadow: inset 0 1px 2px oklch(21% 0.028 262 / 0.14)`): Recessed inner shadow when a keycap is pressed (`translateY(3px)`) or a tray key is latched (`translateY(1px)`).

### Named Rules
**The Mechanical Detent Rule.** Never add ambient blur shadows or glowing halos to cards, tables, or graphite bays; depth belongs to `1px` hairlines, paper tonal steps, and `3px` keycap edges that physically depress on interaction.

## Shapes

The signature container silhouette is the asymmetric **cut-corner frame**: `1px` solid hairline border with an `8px` rounded fallback that upgrades under `@supports (corner-shape: bevel)` to `border-radius: 16px 4px 16px 4px` with `corner-shape: bevel round bevel round`, chamfering opposite top-left and bottom-right corners while keeping top-right and bottom-left softly rounded. The wordmark glyph repeats this chamfered polygon motif.

All interactive controls, inputs, tabs, segmented options, and recessed code wells use a tight `6px` radius so hardware controls read as precision keys rather than soft pills. In the hero stage, an `8px × 16px` cell module governs both the subtle `1px` radial dot grid and the live ASCII traffic canvas, echoing monospace terminal cell proportions.

When photographic or raster product screenshots occupy a media slot, they are isolated into a duotone graphite-paper treatment: grayscale at `contrast(1.08)` multiplied onto `paper`, lifted with a `graphite` lighten veil, and edged by a `1px` inset `ink` outline at `8%` opacity.

## Components

Interactive controls share one crisp micro-motion curve (`120ms cubic-bezier(0.16, 1, 0.3, 1)`), a `44px`–`48px` minimum touch target, and a `2px` solid cobalt `:focus-visible` ring (`2px` offset, or `-3px` inset on daylight inputs). Under `prefers-reduced-motion: reduce`, all non-exempt transitions and animations collapse to `0.01ms`, smooth scrolling disables, and the hero ASCII canvas freezes to a static frame.

### Buttons
Tactile mechanical keycaps on daylight paper; quiet outlined controls inside graphite consoles.
- **Shape:** Precision `6px` corners (`48px` min-height standard, `44px` min-height compact).
- **Primary Keycap:** Solid `accent` fill, `accent-ink` label, `accent-edge` border, `0 24px` horizontal padding, and the `3px` cobalt lip shadow. Hover shifts to `accent-deep` and lifts `-1px`; active depresses `+3px` into the inset detent shadow.
- **Quiet Keycap:** `key-face` fill, `ink` label, `rule-2` border, `0 24px` padding (`0 16px` compact), and the `3px` porcelain lip shadow. Hover lifts `-1px` to `paper`; active depresses `+3px`.
- **Disabled / Busy:** `opacity: 0.55` with `cursor: not-allowed` and disabled transform; `aria-busy="true"` sets `cursor: progress`.
- **Console Outlined Control:** Inside graphite bays, buttons drop the 3px lip and use transparent fill, `1px` `graphite-rule` border, `graphite-ink` text, `44px` min-height, and `0 16px` padding; accent console actions switch border and text to `accent-2` rather than solid cobalt fill.

### Keycap Trays (Segmented Switchers)
Recessed mechanical mode switchers for toggling policy modes and architecture registry tables.
- **Style:** Inline flex tray (`paper-3` fill, `1px` `rule` border, `8px` radius, `8px` padding and gap) holding `44px`-tall `key-face` keys (`6px` radius, `rule-2` border, `ink-2` label, hairline card shadow).
- **State:** Selected keys latch downward `1px` onto `paper` with an `accent` border, `ink` text, and the depressed detent inset shadow. Tablists support roving `tabIndex` and Left/Right arrow navigation.

### Cards / Containers
Hairline-framed drafting panels and high-contrast dark instrument bays.
- **Daylight Cut Panels:** `paper` or `paper-2` background, `1px` `rule` or `rule-2` border, asymmetric cut corners, zero drop shadow, `24px`–`40px` internal padding (`24px` mobile form padding).
- **Graphite Console Bays:** `graphite` background, `graphite-ink` foreground, `graphite-rule` border, cut corners, paired with `graphite-2` top/bottom chrome bars and `1px` internal split dividers.

### Inputs / Fields
Crisp, high-contrast drafting inputs built for fast keyboard completion and clear validation feedback.
- **Daylight Text & Select Fields:** Full width, `48px` min-height, `0 16px` horizontal padding, `6px` radius, `key-face` background, `1px` `muted` border, `ink` text, and `muted` placeholder.
- **Segmented OS Selector:** 3-column radio grid (`8px` gap) styled as `48px` `key-face` tiles (`6px` radius, `muted` border); checked state shifts to `accent-wash` fill with an `accent` border.
- **Focus & Validation:** Focus applies an inset `2px` `focus` outline (`outline-offset: -3px` on inputs/selects; `2px` external offset on segmented radios). Invalid inputs (`aria-invalid="true"`) turn their border to `error`; live validation messages announce via an `aria-live="polite"` status line colored `error` or `success`.
- **Dark Inline Inputs:** Inside the graphite workbench, inline header/host fields use `36px` min-height, `graphite` fill, `graphite-rule` border, `6px` radius, and `JetBrains Mono`.

### Navigation
A single-row floating cut bar anchored over the daylight canvas, paired with an open mast footer.
- **Top Bar:** Sticky container (`16px` top breathing room, `z-index: 300`) housing a `60px` `key-face` cut-corner bar with `rule-2` border and hairline shadow. Left holds the `18px` cobalt chamfered wordmark SVG and `Familjen Grotesk` brand title; center holds `0.875rem` `ink-2` links that underline in `accent` on hover; right holds a compact quiet keycap CTA. Below `60rem`, links collapse behind a compact `Menu` / `Close` keycap toggle into an absolute `key-face` panel.
- **Mast Footer:** Full-width `paper` band with a display-scale `Penta` wordmark, inline section/external links, a `1px` `rule` divider, and `muted` Apache-2.0 authorized-use legal metadata.

### Data Tables & Ledger Rows
Uncluttered horizontal-rule tables without vertical cell lines or zebra stripes.
- **Structure:** `1px` `rule-2` top border, `1px` `rule` row dividers, `16px` cell padding, `muted` Familjen Grotesk headers, `ink` row names, and `JetBrains Mono` for technical columns. Highlighted rows take a single `accent-wash` tint.
- **Responsive Collapse:** Below `40rem`, `thead` hides and each row renders as a stacked block where `td::before` surfaces `attr(data-label)` in `0.8125rem` `muted` Familjen Grotesk.

### Signature Components
- **CLI Copy Chip:** Cut-corner `key-face` container (`rule-2` border) pairing a scrollable single-line JetBrains Mono command (prefixed by an `accent` `$` prompt) with a `44px` compact quiet `Copy` keycap.
- **Interactive Graphite Workbench:** Split-pane dark bay (`1.15fr / 0.85fr`, collapsing to stacked panes below `60rem`) with `graphite-2` tab bar (`Intercept`, `Repeater`, `CLI` using `graphite-select` + `accent-2` active tab styling), editable synthetic `127.0.0.1` traffic fields, `Cmd+Enter` keyboard replay, and outlined console footer actions.
- **Policy Mapping Diagram:** Controlled by a daylight keycap tray (`Allowlist active` / `Passive-only`), displaying a 3-column graphite ledger (`1.1fr / 120px / 1fr`) where caller/target rows connect across a `120px × 24px` sky-cobalt SVG elbow gate (`penta-policy`) to mint `ALLOW` or coral `REFUSE` decisions.
- **ASCII Traffic Field:** Full-bleed hero background canvas drawn on the `8px × 16px` cell grid in `11px` JetBrains Mono (`glyph-1`..`glyph-4`, `accent-deep`), damped on the left copy side (`0.26`) and livelier behind the right workbench (`0.62`), throttled to ~30fps (`33ms`), halted off-screen via `IntersectionObserver`, and paired with a bottom-right `44px` `Pause field` / `Resume field` toggle.

## Do's and Don'ts

### Do:
- **Do** keep editorial sections on daylight paper (`paper`, `paper-2`, `key-face`) and isolate deep graphite (`graphite`, `graphite-2`) strictly to live machine surfaces such as HTTP traffic, CLI output, and policy mappings.
- **Do** limit solid electric cobalt (`accent`) to one primary keycap per viewport and active/focus indicators, using sky-cobalt (`accent-2`) outlines for secondary actions inside dark graphite bays.
- **Do** use JetBrains Mono strictly for machine artifacts (HTTP headers, paths, hostnames, CLI commands, hashes, crate names, standards) and Familjen Grotesk / IBM Plex Sans for all human UI and prose.
- **Do** give every interactive button, tab, toggle, and input at least a `44px`–`48px` target height, keyboard navigation for tablists, and the `2px` cobalt `:focus-visible` ring.
- **Do** respect `prefers-reduced-motion: reduce` by collapsing transitions to `0.01ms` and freezing ambient canvas motion, while keeping the manual `Pause field` toggle available.
- **Do** label all interactive network demonstrations explicitly as synthetic loopback traffic (`127.0.0.1`) and maintain authorized-use framing.

### Don't:
- **Don't** turn the page into a dark-mode cyberpunk terminal or introduce neon glows, drop-shadowed cards, or decorative gradient blobs.
- **Don't** use JetBrains Mono for marketing headlines, section titles, button labels, or prose paragraphs.
- **Don't** place multiple solid cobalt primary keycaps inside the same viewport or put solid `accent` fills inside graphite console toolbars.
- **Don't** replace asymmetric cut-corner frames or hairline ledger tables with generic rounded icon-card SaaS grids or vertical table borders.
- **Don't** fabricate metrics, user counts, seat caps, release dates, customer logos, or testimonials anywhere in UI copy or component previews.
