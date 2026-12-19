# Product

<!-- impeccable:product-schema 1 -->

## Platform

web

## Stack

Next.js (App Router, React) with a built-in API route (`/api/whitelist`) for local Wave 1 whitelist capture, structured for clean deployment to `oursnerver.com` later.

## Users

Solo security researchers, penetration testers, and bug bounty hunters working across macOS, Windows, and Linux who test web apps, APIs, binaries, and targets on localhost or remote scopes and need a fast, zero-bloat workbench without heavy Java/Electron stacks or risky unbounded tooling.

## Product Purpose

Penta is a cross-OS security workbench and CLI built in pure Rust (`unsafe_code = "forbid"`) with the Weft GPU UI engine. It brings scoped HTTP/HTTPS/WS/SOCKS5 traffic capture, raw request interception and replay, offline posture review, encrypted secret vaulting, built-in zero-Docker practice labs, stdio MCP server support, and 36 JIT security plugins into one native binary.

The marketing page (`apps/web`) introduces Penta to early technical adopters and opens the **Wave 1 whitelist** for small-batch early access before wider public release, hosted on localhost first and later published on `oursnerver.com`.

## Positioning

A native, memory-safe Rust + GPU-rendered security workbench where every network, filesystem, and shell call passes through a single fail-closed policy choke point (`penta-policy`) — replacing fragmented proxies, bloated JVMs, and Docker-heavy labs with one scope-enforced workspace and CLI.

## Operating Context

- Localhost-first proxy (`127.0.0.1:8788`) that launches an isolated Chrome, Chromium, Edge, or Brave profile pre-wired to trust Penta's persistent CA certificate (`~/.penta/proxy-ca/`), leaving the user's normal browser untouched.
- Core daily loop: launch scoped browser -> capture live traffic (including `localhost`) in HTTP History -> toggle Intercept to edit raw HTTP method, path, headers, or body (Forward / Drop / Send to Repeater) -> replay requests with Cmd+Enter -> run scoped workflows or 36 JIT plugins -> review offline posture snapshots.
- Portable engagement workspaces backed by SQLite WAL + BLAKE3 blobs, dual graphs (`petgraph`), and Markdown/SARIF/HAR/HTML reporting.
- Intended strictly for authorized security testing, research, and educational use (Apache-2.0).

## Capabilities and Constraints

- **Verified architecture:** 10 Rust crates (`penta-core`, `penta-policy`, `penta-protect`, `penta-workflow`, `penta-proxy`, `penta-pty`, `penta-plugins`, `penta-agent`, `penta-lab`, `penta-cli`) plus `apps/desktop` (`penta-weft`).
- **Safety guarantees:** Workspace-level `unsafe_code = "forbid"`; fail-closed scope policy (denylist and asset rules refused; out-of-scope traffic never sent by automated tools; optional hard NIST SP 800-82 `--passive-only` lock).
- **Plugins & suites:** 36 JIT plugins across 6 suites (App & Web, AppSec & Supply Chain, Infra/AD & Cloud, Client & Binary, Frontier Specialists, DFIR & Purple Team), each shipping `plugin.yaml` and a beginner `GUIDE.md`.
- **Current version:** `0.1.0-alpha.1` (Apache-2.0).
- **Wave 1 whitelist fields:** email, target OS (macOS / Windows / Linux), and primary workflow.
- **Explicitly undecided:** Exact Wave 1 seat count, release date, pricing (open-source Apache-2.0 core), and final production webhook/database target on `oursnerver.com`. Do not invent seat counts, release dates, user counts, or testimonials.

## Brand Commitments

- Name: **Penta** (hosted under **oursnerver.com** lab).
- License & authorization notice: Apache-2.0; strictly for authorized security testing, research, and educational use.
- Existing desktop reference accent: Amber default (`#E8A33D` dark / `#B45309` light) in `apps/desktop/src/theme.rs` (informative context, not a binding web lock).

## Evidence on Hand

- Verified repository code, CLI subcommands (`crates/penta-cli/src/main.rs`), desktop panes (`apps/desktop/src/panes/`), and 36 plugins in `registry/registry.json` and `examples/plugins/`.
- Interactive HTML demonstrations (MITM Intercept, Repeater, CLI) will be built at full fidelity with clearly labeled synthetic target traffic (`127.0.0.1` / example targets), plus an optional slot ready for real `apps/desktop` screenshots.
- **Absences (never fabricate):** customer logos, user counts, benchmark speedups, testimonials, quotes, or Wave 1 seat counters.

## Product Principles

1. **Scope before action:** Every demo and claim reflects Penta's fail-closed `penta-policy` boundary and authorized-use discipline.
2. **Show the workbench, not slogans:** Let researchers inspect and operate raw HTTP interception, replay, and CLI flows directly on the page.
3. **Zero bloat, zero hype:** Concise technical precision matching a Rust + GPU native tool; no inflated security marketing clichés.
4. **Honest alpha readiness:** Position Wave 1 transparently as an early small-batch wave for hands-on practitioners.
