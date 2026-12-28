---
version: 1
slug: "apps-web-src-app-page-tsx"
primary_target: "apps/web/src/app/page.tsx"
related_targets: ["apps/web/src/app/globals.css"]
---

# Surface Brief: Penta Marketing & Wave 1 Whitelist

- **Scope:** `apps/web/src/app/page.tsx` and supporting styles/components (`apps/web/src/app/globals.css`, `apps/web/src/app/tokens.css`, `apps/web/src/app/base.css`)
- **Visitor mode:** Persuade
- **Audience:** Solo security researchers, penetration testers, and bug bounty hunters across macOS, Windows, and Linux
- **Job & primary action:** Understand Penta's pure-Rust, fail-closed security workbench and request a Wave 1 early-access whitelist invite (`POST /api/whitelist`)
- **Proof on hand:** Live interactive HTML demonstrations (MITM Intercept, Repeater, CLI, Policy Boundary) using labeled synthetic loopback targets (`127.0.0.1:3000`), verified repo architecture (10 Rust crates, 36 JIT plugins across 6 suites, `unsafe_code = "forbid"`, Apache-2.0), plus an optional replacement slot for real `apps/desktop` PNG captures.
- **Constraints:** No invented metrics, seat caps, release dates, testimonials, or logos; strictly authorized-use framing; localhost-first with clean deployment path to `oursnerver.com`.

## Direction contract

THESIS: Treat Penta's marketing page as a daylight technical specification and live packet ledger where a researcher edits and replays synthetic raw HTTP traffic right in the first viewport, refusing dark-mode cyberpunk terminals and generic SaaS icon-card grids.

OWN-WORLD: Hallmark Cobalt daylight drafting paper (`oklch(98.6% 0.005 250)`), blue-grey hairlines, deep graphite console bays (`oklch(21% 0.024 262)`), cut-corner panels, tactile keycap buttons with 3px bottom edges, Familjen Grotesk display over IBM Plex Sans body with JetBrains Mono strictly for HTTP/CLI data, one electric cobalt signal (`oklch(52% 0.19 258)`), and a subtle 8x16 cell ASCII traffic canvas behind the hero.

STORY: Within seconds the visitor sees a pure-Rust cross-OS security workbench that intercepts and replays traffic behind one fail-closed `penta-policy` gate, tests the live Intercept/Repeater/CLI console, inspects the policy choke point and 36-plugin / 10-crate architecture, and submits their email, OS, and workflow to join the Wave 1 whitelist.

FIRST VIEWPORT: Stage hero filling the viewport beneath a crisp floating top bar. Columns 1 to 5 hold the 6-word Familjen Grotesk display headline ("Scoped traffic in. Zero bloat out."), one 12-word lead sentence, one primary cobalt keycap ("Join Wave 1 whitelist") beside a quiet keycap ("Try live intercept"), and a cut-corner copyable CLI command chip. Columns 6 to 12 hold the full-fidelity interactive graphite Penta Workbench (`Intercept` / `Repeater` / `CLI`) centered vertically over the subtle cobalt ASCII traffic field.

FORM: Daylight Packet Ledger (Cobalt), position 1 of 7 (Impeccable's Pick, selected by user) · seed:800201d7bc780d48 · Hallmark theme Cobalt (1/3), draw c7d215 (Map / Diagram, Stage hero, floating bar in Cobalt cut-corner material, mast footer; pricing swapped for Suites/Crates table).

FINISH: unreviewed and undocumented is unfinished; this build ends with the finish review, the verdict, DESIGN.md, and every shipping raster carrying its provenance.
