# Penta v0.1 — MVP Specification

**Goal:** Ship a fast, lightweight, cross-OS (**macOS · Windows · Linux**) **Desktop + CLI Red-Team Workspace** built on a **100% pure-Rust core** + **Tauri v2 / React (WebGL)** UI that lets a beginner legally practice and run real pentests within 5 minutes—starting with **zero pre-installed scanners**, installing plugins on demand, and learning from every action in parallel.

---

## 1. Target User & Core Loop

### Primary Persona
A **beginner-to-intermediate security learner, student, CTF player, or AppSec developer** who:
- Is overwhelmed by Kali Linux's 150+ pre-installed tools and wants to install only what they need.
- Learns nothing from black-box autonomous scanners that hide their reasoning.
- Wants to **run real tools manually in a terminal**, **read concise guides & take notes in a split pane**, **visualize assets & traffic clearly**, and **let an AI guide or automate steps** safely.

### The Core Loop (`Observe → Explain → Try → Verify`)
1. **Observe:** A lightweight built-in Tier-0 probe (or your manual terminal command) hits a scoped target through `penta-proxy`.
2. **Explain:** The **Mentor Lens** summarizes what happened in 2–3 plain sentences and flags any missing capability.
3. **Try:** Click **"Install Plugin"** (or run ephemerally) and click either **"Send to my terminal"** (learn by running annotated flags yourself) or **"Run for me"**.
4. **Verify:** Confirmed issues are saved as Markdown findings bound to captured HTTP traffic and a replayable PoC script.

---

## 2. Workspace Layout (Split-Pane Desktop UI)

Every engagement maps to a portable local folder (e.g., `~/penta-workspaces/lab-01/`):

```text
+-----------------------------------------------------------------------------+
| [Penta]  Workspace: lab-01   Scope: 127.0.0.1:3000   Mode: [Guided v]  [*]  |
+---------------------------+---------------------------------+---------------+
| LEFT: Explorer & Plugins  | CENTER: Resizable Split Panes   | RIGHT: Mentor |
|                           | +-----------------------------+ | & Agent / ACP |
| - Assets (Interactive Map)| | Pane A: Built-in Terminal   | |               |
| - Traffic (MITM Proxy)    | | $ curl -i http://127.0.0.1  | | [Step 3]      |
| - Findings (Verified)     | |   ...                       | | Detected JWT  |
| - Notes (notes.md)        | +-----------------------------+ | without alg   |
|                           | | Pane B: Docs / Notes / HTTP | | pin.          |
| Installed Plugins (2)     | | # Plugin Guide: httpx       | |               |
|  - builtin-http  [Tier 0] | | When to use: ...            | | [Send to Term]|
|  - httpx         [Tier 1] | | Common flags: -status-code  | | [Run for Me]  |
|                           | +-----------------------------+ | [Why? (30s)]  |
| Suggested for Target      |                                 |               |
|  + jwt-inspect   [+ Add]  |                                 |               |
+---------------------------+---------------------------------+---------------+
```

---

## 3. What IS in MVP (v0.1)

| Area | Included in v0.1 |
|---|---|
| **Desktop & CLI** | Tauri v2 desktop app (macOS, Windows, Linux — private native IPC via `tauri-specta`, zero localhost port) + pure-Rust `penta` CLI (`init`, `run`, `plugin`, `lab`, `mcp serve`). |
| **Built-in Terminal** | Real cross-OS PTY (`portable-pty` + `xterm.js` WebGL) inheriting workspace proxy env (`HTTP_PROXY`/`HTTPS_PROXY`) and publishing command events onto the Event Bus. |
| **Visualization** | Interactive pan/zoom **Asset & Exploration Graph** (`@xyflow/react`), virtualized **MITM Proxy Traffic Inspector** with raw HTTP diff view, and split Markdown **Notes & Plugin `GUIDE.md`** panes. |
| **Workspace Storage** | Local folder per engagement: `workspace.sqlite` (bundled SQLite WAL), `blobs/` (`blake3` content-addressed raw bodies), and git-friendly Markdown (`notes.md`, `findings/*.md`). |
| **Built-in Tools (Tier 0)** | Native Rust HTTP/WS client, MITM HTTPS proxy (`hudsucker` + `rustls`), DNS/TLS inspector, and PoC script verifier. Zero external binaries required to boot. |
| **Unified Policy Gate** | Fail-closed target scope allowlist, dial-time DNS pinning (`hickory-resolver`), pure-Rust Bash AST guard (`brush-parser`), `cap-std` workspace confinement, nonce prompt-injection framing, and human approval modals. |
| **Zero-Bloat Plugins** | `plugin.yaml` + `GUIDE.md` loader, signed registry of **6 starter plugins** (`httpx`, `ffuf`, `nuclei`, `jwt-tool`, `opengrep`, `sqlmap`), Tier 1 (SHA-256 binary + `rmcp` MCP `stdio`), Tier 2 (thin container or optional SSH/`iroh` remote runner), **Ephemeral mode**, and sandboxed **`mlua` (Luau)** output parsers. |
| **LLM, ACP & Mentor** | Provider-agnostic (Anthropic, OpenAI-compatible, Ollama) + **ACP Agent Blocks** (Claude Code / Codex / Copilot), **3 Autonomy Modes** (*Manual+Copilot*, *Guided Learn*, *Auto*), JIT capability recommender, multi-role Credential Vault, and inline Mentor cards. |
| **1-Click Practice Lab** | Bundled tiny vulnerable HTTP server (`penta-lab`, compiled right into Penta — **zero Docker required**) with 4 beginner labs (IDOR, SQLi, Auth Bypass, Reflected XSS). |

---

## 4. Explicitly OUT of MVP (v0.1 Non-Goals)

- Multi-user team RBAC, PostgreSQL server mode, and cloud SaaS hosting.
- Binary reverse-engineering suites (Ghidra), Active Directory / Kerberos suites, or raw UDP proxy interception.
- Browser extension / live Chromium takeover (deferred to v0.2).
- Autonomous self-modifying prompt loops (RSI Loop C).
- Pure-Rust GPU UI shell (`Rune` / `Iced`) — `crates/penta-core` is kept 100% UI-agnostic so a native GPU shell can be added cleanly in v0.2+.

---

## 5. v0.1 Milestone Plan (6 Weeks)

| Week | Milestone | Core Crates / Exit Criteria |
|---|---|---|
| **Week 1** | **Core Runtime, Storage & Policy** | `penta-core` (Event Bus, SQLite WAL, `blake3` blobs, `petgraph` Dual Graphs) + `penta-policy` (scope gate, dial-time DNS pin, `brush-parser` AST, `cap-std`, nonce framing) + `penta init` CLI. |
| **Week 2** | **Proxy, PTY & Practice Lab** | `penta-proxy` (`hudsucker`/`rustls` MITM proxy recording to SQLite+blobs) + `penta-pty` (`portable-pty` cross-OS shell) + `penta-lab` (bundled 4-vuln practice lab, zero Docker). |
| **Week 3** | **Zero-Bloat Plugin Host & Luau** | `penta-plugins` (`plugin.yaml` + `GUIDE.md` loader, SHA-256 verification, Tier 1 OS sandbox + `rmcp` MCP `stdio`, Tier 2 `bollard`/SSH runner, Ephemeral prune, `mlua` Luau parser VM). |
| **Week 4** | **Tauri v2 Split-Pane Desktop UI** | `apps/desktop` (Tauri v2 + `tauri-specta`, `xterm.js` WebGL terminal, virtualized Traffic Inspector, `@xyflow/react` Asset & Exploration Graph, split Markdown Notes & Guide viewer, Plugin sidebar). |
| **Week 5** | **LLM Orchestration, ACP & Mentor Lens** | `penta-agent` (2-phase Planner/Worker, model-tier routing, Credential Vault, PoC Verifier Gate, inline Mentor cards + "Send to Terminal", and ACP client for Claude Code / Codex). |
| **Week 6** | **Hardening, Cross-OS CI & v0.1 Release** | Adversarial security tests (SSRF, AST bypass, prompt injection, `cap-std` escape), end-to-end lab benchmark, cross-OS installers (macOS `.dmg`, Windows `.msi`, Linux `.AppImage`/`.deb`) + `penta` CLI binaries. |
