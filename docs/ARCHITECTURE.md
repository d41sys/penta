# Penta — Technical Architecture Specification (Option A: Rust Core + Tauri v2)

This document defines the code-level architecture, trust boundaries, storage model, and event contracts for **Penta v0.1**.

> Visual companions:
> - [System Architecture Diagram](diagrams/architecture.html)
> - [JIT Plugin & Learn-While-Testing Sequence](diagrams/jit-plugin-flow.html)
> - [Plugin Tiers & Security Boundary Stack](diagrams/plugin-security-stack.html)

---

## 1. Architectural Thesis: Workspace Runtime First, Pure Rust Core

Penta deliberately **does not** put LLM orchestration at the center of the application, and **does not** run a separate localhost HTTP sidecar daemon for the desktop app.

Instead, the entire core lives in a modular **Rust Cargo Workspace (`crates/penta-*`)** linked directly into both the **Tauri v2 Desktop App** (over private native IPC) and the **`penta` CLI**:

1. **Zero localhost attack surface:** Tauri v2 invokes `penta-core` directly in-process via private native IPC (`tauri-specta` auto-generates TypeScript types). There is **no open localhost API port, no JWT in `localStorage`, and no CORS surface**.
2. **Manual + Auto share one brain:** Manual terminal runs, plugins, built-in AI workers, and **ACP** agents all publish to the same typed **Event Bus** and **SQLite WAL Ledger**.
3. **Cross-OS reliability (including VMs & RDP):** Pure-Rust core guarantees identical behavior on macOS, Windows, and Linux; Tauri v2 + React with WebGL/Canvas fallback ensures crisp interactive graphs and terminal emulation even inside VMware/VirtualBox/RDP environments where GPU-only frameworks fail.
4. **UI-agnostic core:** `crates/penta-*` has zero dependency on Tauri or web technologies, allowing an optional native GPU shell (e.g., Rune or Iced) in v0.2+ without rewriting a single line of backend code.

---

## 2. Tech Stack (Best-in-Class Cross-OS Selection)

| Layer | Technology / Crates | Rationale |
|---|---|---|
| **Core Workspace (`crates/penta-*`)** | **Rust** (`tokio`, `serde`, `thiserror`, `tracing`) | Memory safety, zero GC pauses during high-throughput proxying, single native binary per OS |
| **Desktop Shell (`apps/desktop`)** | **Tauri v2 + `tauri-specta`** | Links `penta-core` directly in-process; private native IPC; zero schema drift via auto-generated TS bindings; strict CSP |
| **Frontend Visualization** | **React 19 + TypeScript + Vite + Tailwind + `xterm.js` (WebGL) + `@xyflow/react` + `@tanstack/react-virtual`** | 60fps GPU terminal, pan/zoom Dual Graphs, virtualized 100k+ traffic table, split Markdown editor, React Error Boundaries on every pane |
| **CLI (`crates/penta-cli`)** | **Rust (`clap`)** | Sub-10ms cold start, headless automation, CI/CD & terminal-first workflows |
| **MITM HTTP/HTTPS Proxy** | **`hudsucker` + `hyper` + `rustls` + `rcgen`** | 100% pure-Rust TLS (no OpenSSL cross-compile breakage), ephemeral per-workspace CA cert |
| **Cross-OS Terminal PTY** | **`portable-pty`** (WezTerm lineage) | Native Unix PTY (macOS/Linux) + native **ConPTY** (Windows) |
| **Storage & Blobs** | **`rusqlite` (bundled SQLite WAL) + `blake3` blobs + Markdown** | Zero external DB install; portable engagement folders; multi-GB/s blob hashing; git-friendly `notes.md` & `findings/*.md` |
| **Policy & Confinement** | **`hickory-resolver` (dial-time DNS pin) + `brush-parser` (Bash AST) + `cap-std` + `keyring` + `aes-gcm`** | Closes DNS rebinding/SSRF, shell obfuscation bypasses, symlink traversal, and plaintext secret leaks across all 3 OSes |
| **Graph Engine** | **`petgraph`** | Native Rust Asset & Exploration graph analysis, deduplication, and attack-chain pathfinding |
| **Plugins & Scripting** | **`rmcp` (official Rust MCP SDK) + `mlua` (Luau VM) + `bollard` (optional OCI) + SSH/`iroh` remote runner** | Zero-bloat JIT binaries, dual-direction MCP, hot-reload sandboxed Luau parsers/rules, optional thin containers or remote Linux runners |
| **Agent & Learning Layer** | **Built-in 2-phase LLM Planner + Mentor Lens + ACP (`Agent Client Protocol`)** | Native token-efficient recon→exploit loop + plug-in support for existing Claude Code / Codex / Copilot subscriptions |

---

## 3. Workspace Folder Structure (Portable Engagement Directory)

Every engagement is a self-contained directory that can be zipped, shared, or tracked in Git:

```text
my-engagement/
├── penta.yaml              # Workspace metadata, scope rules, active mode, enabled plugins
├── workspace.sqlite        # SQLite WAL: assets, exploration_nodes, findings, traffic_index, events
├── blobs/                  # BLAKE3 content-addressed HTTP request/response bodies & tool outputs
├── notes.md                # Operator scratchpad (edited live in split pane)
├── findings/               # Verified findings exported as clean Markdown + replayable PoC scripts
│   └── F-001-idor.md
└── plugins/                # Workspace-local ephemeral plugins, Luau scripts, or saved micro-probes
```

---

## 4. Modular Rust Crate Architecture (`crates/`)

Learning directly from monolithic backend pitfalls, Penta enforces strict crate boundaries from day one:

1. **`penta-core`:** Domain types, typed `EventBus` (`tokio::sync::broadcast`), `WorkspaceStore` (`rusqlite` WAL + `blake3` blob store + Markdown sync), and `petgraph` Dual-Graph engine (Asset Graph + Exploration Graph).
2. **`penta-policy`:** Single enforcement choke point (`PolicyGate::evaluate`):
   - **Fail-closed Scope Allowlist/Denylist** (`domain`, `host:port`, `CIDR`, path prefixes).
   - **Dial-Time DNS Pinning (`PinnedConnector`):** Re-resolves hostnames at connect time via `hickory-resolver`, rejects RFC1918 / loopback (unless explicitly scoped to Practice Lab) / link-local / cloud metadata (`169.254.169.254`) / IPv6-mapped (`::ffff:0:0/96`) / NAT64 (`64:ff9b::/96`) / 6to4 (`2002::/16`) / benchmark (`192.0.0.0/24`, `198.18.0.0/15`), and connects strictly to the validated IP. Redirect hops are re-validated.
   - **Pure-Rust Shell AST Guard (`brush-parser`):** Uniformly inspects *every* shell invocation (terminal agent commands, wrappers, plugin args) for pipelines, subshells, `env`/`xargs`/`sh -c` wrappers, and quote/backslash obfuscation.
   - **Filesystem Confinement (`cap-std`):** Anchors all workspace reads/writes inside the workspace root, blocking symlink escapes.
   - **Nonce Prompt-Injection Framing:** Wraps all untrusted target data and tool stdout with per-run cryptographic nonces (`<untrusted_data nonce="...">`).
   - **Risk & Human Approval Gate:** Classifies actions as `passive`, `active`, or `intrusive` (intrusive always pauses for explicit operator approval).
3. **`penta-proxy`:** Local MITM HTTP/HTTPS recording proxy (`hudsucker` + `hyper` + `rustls` + `rcgen`). Injects `HTTP_PROXY`/`HTTPS_PROXY`/`SSL_CERT_FILE` into the PTY terminal and all plugins so 100% of HTTP traffic is recorded, scoped, and bound as evidence.
4. **`penta-pty`:** Cross-OS interactive shell (`portable-pty`) bound to the workspace directory. Emits command lifecycle and exit events onto the Event Bus.
5. **`penta-plugins`:** Zero-bloat JIT Plugin Host:
   - Loads `plugin.yaml` + `GUIDE.md` from a signed registry or local path.
   - Verifies **SHA-256** (Tier 1 binaries) or **OCI image digest** (Tier 2 containers) before execution.
   - Runs **Tier 0** (native HTTP/DNS/TLS/PoC), **Tier 1** (OS-sandboxed binary or `rmcp` MCP `stdio`), and **Tier 2** (thin container via `bollard` **or** remote Linux VM/VPS over **SSH / `iroh` QUIC**).
   - Embeds **`mlua` (Luau VM)** for sandboxed, hot-reloadable output parsers, traffic rewrite rules, and custom Mentor/UI cards.
   - Supports **Ephemeral ("Run once & auto-prune")** mode.
6. **`penta-agent`:** Upper Intelligence Layer subscribed to the Event Bus:
   - **2-Phase Strategy:** Deterministic probes populate the Asset Graph first; LLM Planner wakes up on structured graph deltas.
   - **Model-Tier Routing:** Fast/cheap or local Ollama models handle Mentor explanations & summarization; frontier models handle exploit planning & attack chains.
   - **Multi-Role Credential Vault:** Stores credentials encrypted via `keyring` + `aes-gcm` (per-row AAD) to replay requests across `anon` / `user_a` / `user_b` / `admin` for IDOR/BOLA detection.
   - **PoC Verifier Gate:** Findings move from `candidate` → `verified` only after a standalone replay script (`curl`/Python) passes cleanly through `penta-proxy`.
   - **Minimal Mentor Lens:** Emits compact inline cards (*What / Why Now / "Send to Terminal"* with annotated flags).
   - **ACP Client (`Agent Client Protocol`):** Embeds existing **Claude Code / Codex / Copilot** sessions inside workspace blocks under Penta's policy gate and proxy.
7. **`penta-lab`:** Tiny bundled vulnerable HTTP practice server compiled directly into Penta (`127.0.0.1` loopback-only) with curated beginner labs (IDOR, SQLi, Auth Bypass, Reflected XSS) — **zero Docker required** on day one.
8. **`penta-cli`:** Pure-Rust CLI (`penta init`, `penta run`, `penta plugin`, `penta lab`, `penta proxy`, `penta mcp serve`).

---

## 5. Security Threat Model Summary

| Threat | Mitigation in Penta |
|---|---|
| Prompt injection inside target HTML/headers tricks agent into running destructive commands or reading `~/.ssh` | Per-run nonce framing + `brush-parser` Shell AST Guard + `cap-std` workspace confinement + OS sandbox + dial-time egress blocklist |
| Local host process or browser page tries to CSRF/sniff desktop backend | No localhost HTTP API exposed — Tauri v2 calls `penta-core` over private native IPC only |
| Untrusted HTTP response HTML causes XSS inside Desktop UI | Strict Tauri CSP (`default-src 'self'; object-src 'none'`), plain-text / sanitized rendering for all traffic bodies, React Error Boundaries per pane |
| Compromised or buggy plugin reaches internal network / cloud metadata | Mandatory `penta-proxy` + `PinnedConnector` IP validation; no host secrets passed to plugin env |
| Tampered binary downloaded via JIT plugin install | Signed `registry.json` + mandatory SHA-256 / OCI digest verification before execution |
| Beginner accidentally scans out-of-scope production host | Fail-closed scope gate; bundled `penta-lab` locks scope to `127.0.0.1` loopback |
| API keys accidentally committed with workspace folder | API keys & encryption keys stay in OS Keychain (`keyring`), never inside the engagement folder |
