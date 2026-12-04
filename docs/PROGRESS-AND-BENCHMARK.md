# Penta — Current Progress & Competitive Coverage Benchmark

> **Snapshot:** Commit `aa0fd84` (`main`) · **License:** Apache-2.0 · **Core Stack:** Pure Rust (`unsafe_code = "forbid"`) + Tauri v2 + React 19 / TypeScript  
> **Automated Verification:** 46/46 Rust tests (including 7 adversarial security tests) + 4/4 Desktop UI tests + 0 Clippy warnings across `ubuntu-latest`, `macos-latest`, and `windows-latest` + compiled 25 MB native macOS `Penta.app`.

---

## 1. Executive Summary

Penta is an open-source, cross-OS, **zero-bloat & learn-while-testing** AI red-team workspace. It ships a pure-Rust security runtime compiled directly into a standalone Tauri v2 desktop app (zero localhost API port, zero pre-installed external scanners) and a native `penta` CLI.

This document gives an **honest, evidence-backed inventory** of:
1. Everything implemented and verified in Penta today.
2. What is still partial or planned for v0.3+.
3. A feature-by-feature comparison against **ARTEX**, **Caido / Burp Suite**, **PentestGPT / HexStrike / OpenCode**, and **Kali Linux**.

---

## 2. Current Implementation Inventory (Verified in Repo)

| Crate / App | Purpose | Status | Key Implemented Capabilities | Tests |
| --- | --- | --- | --- | --- |
| `crates/penta-core` | Storage, Graphs, Events, HAR | **Production** | SQLite WAL + checksum-verified migrations (`0001`, `0002`), SQLite **FTS5** full-text traffic search, BLAKE3 content-addressed `BlobStore` + integrity verification, `petgraph` Dual Graphs (`AssetGraph` w/ `astar` + `ExplorationGraph`), async `EventBus`, W3C **HAR 1.2** export & import, Markdown export, `llm_sessions` & `websocket_frames` & `rewrite_rules` persistence | 4/4 |
| `crates/penta-policy` | Unified Security Choke Point | **Production** | Fail-closed `ScopePolicy`, IPv4/IPv6 SSRF guard (RFC1918, `169.254.169.254`, CGNAT, `::ffff:`, NAT64, 6to4, ULA), `hickory-resolver` dial-time DNS pinning + redirect check, pure-Rust `brush-parser` Bash AST guard, `cap-std` `WorkspaceRoot`, 128-bit cryptographic nonce framing, cross-OS process sandbox (macOS Seatbelt `sandbox-exec`, Linux `bwrap`, `env_clear()` secret stripping + timeout/output cap), per-host token-bucket `EgressPacer`, **Ed25519** signing & verification | 11/11 |
| `crates/penta-proxy` | Local MITM HTTP/HTTPS/WS Proxy | **Production** | Local HTTP + HTTPS `CONNECT` MITM (`hyper` + `tokio-rustls` + `rcgen` + `webpki-roots` upstream TLS), ephemeral per-workspace CA + cached host leaf certs, compiled regex **RewriteEngine** with traces, interactive **InterceptController** (pause/modify/forward/drop), DNS-pinned **Repeater** & **Auth Role Diff** (`diff_role_replay`), passive RFC 6455 **WebSocket** frame decoding, SQLite + FTS5 + BLAKE3 persistence | 6/6 |
| `crates/penta-pty` | Cross-OS Shell Terminal | **Production** | `portable-pty` Unix PTY + Windows ConPTY (DSR cursor handshake verified in Windows CI), automatic `HTTP_PROXY`/`HTTPS_PROXY`/`SSL_CERT_FILE` injection, review-before-execute `paste_command_for_review`, `EventBus` hooks | 2/2 |
| `crates/penta-lab` | Built-In Legal Practice Labs | **Production** | Bundled loopback-only (`127.0.0.1`) `axum` + in-memory SQLite vulnerable target (zero Docker): `lab-01-idor` (CWE-639), `lab-02-sqli` (CWE-89), `lab-03-jwt` (`alg=none`, CWE-347), `lab-04-xss` (CWE-79) | 2/2 |
| `crates/penta-plugins` | Zero-Bloat JIT Plugin Host | **Production** | `plugin.yaml` (`penta/v1`) validator + `GUIDE.md` loader, 6 starter plugins (`httpx`, `ffuf`, `nuclei`, `jwt-tool`, `opengrep`, `sqlmap`) + `registry/registry.json`, Ed25519 signed registry verification, HTTP(S) artifact downloader + mandatory SHA-256 verification before disk write, zip-slip & symlink-proof `.tar.gz`/`.zip` extraction, OS-sandboxed Tier-1 executor + vendored `mlua` **Luau** VM (8 MiB cap, 5,000-tick interrupt budget), dual-direction MCP JSON-RPC, Tier-2 hardened OCI (`--cap-drop=ALL`, `--read-only`, `@sha256:`) & SSH argv builders, RAII `EphemeralPluginDir` | 7/7 |
| `crates/penta-agent` | Autonomous Agent, Vault, Mentor, ACP | **Production** | Provider-agnostic `ModelRouter` (Anthropic, OpenAI-compatible, Ollama), **multi-turn tool-calling loop** (`http_request`, `diff_auth_roles`, `search_traffic`, `list_assets`, `verify_poc`) with nonce framing, token budgets, context compaction, SQLite turn recording + offline deterministic **`ReplayLlmBackend`**, AES-256-GCM per-row AAD `CredentialVault`, mandatory **PoC Verifier Gate**, 2-phase assessment (exploits all 4 labs live), cached ASVS/PTES `MentorLens`, live stdio JSON-RPC `AcpSession` with recursive secret redaction & policy gating | 6/6 |
| `crates/penta-cli` | Native Cross-OS CLI | **Production** | `penta init`, `lab list|start`, `run --lab|--target`, `proxy`, `search`, `replay`, `import-har`, `verify-integrity`, `agent` (live + `--replay-session`), `plugin list|search`, `mcp serve`, `export --format md|sarif|har`, `version` + **7 cross-crate adversarial security tests** | 8/8 |
| `apps/desktop` | Native Tauri v2 Desktop App | **Active Redesign** | 25 MB native macOS `.app` (`Penta.app`) with 36 private Tauri v2 IPC commands (zero localhost API port), strict CSP, live `pty://output` & `penta://event` streaming, Terminal + Docs/Guides, Dual Graph, MITM Proxy (History/FTS5, Intercept, Repeater/Diff, Rewrite, WebSockets), Findings, JIT Plugins, Settings/Scope/Vault, and Mentor/Agent/ACP assistant | 4/4 + Live QA |

---

## 3. Feature Coverage Matrix vs. Comparable Tools

Legend: **Yes** = Implemented & tested · **Partial** = Working baseline, deeper edge cases planned · **No** = Not in scope or planned for v0.3+

| Capability | Penta (Current) | ARTEX | Caido / Burp Suite | PentestGPT / HexStrike | Kali Linux |
| --- | --- | --- | --- | --- | --- |
| **Core Architecture & Footprint** | | | | | |
| Native cross-OS binary (macOS · Windows · Linux) | **Yes** (25 MB Tauri v2 + Rust) | Partial (Go server + Web UI) | **Yes** | Partial (Python/Node CLI) | Linux VM / ISO (~4–15 GB) |
| Zero pre-installed scanners (JIT install + ephemeral clean) | **Yes** | No | N/A | No | No (hundreds pre-installed) |
| Zero localhost HTTP API attack surface (private native IPC) | **Yes** (Tauri v2 IPC) | No (HTTP/WS server) | No (local HTTP/WS API) | Partial (CLI / local server) | N/A |
| Memory-safe core (`unsafe_code = "forbid"`) | **Yes** (100% Rust) | Go (memory-safe GC) | Rust (Caido) / Java (Burp) | Python / TS | Mixed C/Python/Go |
| **Proxy, Intercept & Traffic Analysis** | | | | | |
| Local MITM HTTP + HTTPS `CONNECT` recording proxy | **Yes** | **Yes** | **Yes** | No | External tools |
| Interactive request/response breakpoints (Intercept) | **Yes** (Forward / Modify / Drop) | **Yes** | **Yes** | No | External tools |
| Compiled match & rewrite rules with trace audit | **Yes** | **Yes** (deep multi-hook) | **Yes** | No | External tools |
| Request Repeater + Multi-Role Auth Differential | **Yes** | **Yes** | **Yes** | No | Manual |
| Full-text traffic search (FTS5) | **Yes** | **Yes** | **Yes** (HTTPQL) | No | No |
| WebSocket frame capture | **Yes** (RFC 6455 parser) | **Yes** | **Yes** | No | External tools |
| HAR 1.2 export & import | **Yes** | **Yes** | **Yes** | No | No |
| HTTP/2 & HTTP/3 MITM + SOCKS5 / Transparent proxy | **No** (v0.3) | **Yes** | **Yes** | No | External tools |
| Intruder / high-speed fuzzing matrix UI | **No** (v0.3, via `ffuf` plugin) | Partial | **Yes** | No | External (`ffuf`) |
| **Security & Sandboxing** | | | | | |
| Fail-closed Scope Allowlist + IPv4/IPv6 SSRF guard | **Yes** | **Yes** | **Yes** | Partial | No |
| Dial-time DNS pinning (anti-DNS-rebinding) | **Yes** (`hickory-resolver`) | **Yes** | Partial | No | No |
| Pure-Rust Bash AST command guard (anti-obfuscation) | **Yes** (`brush-parser`) | **Yes** | N/A | No | No |
| Capability filesystem confinement (`cap-std`) | **Yes** | OS sandbox | N/A | No | No |
| OS sandboxed plugin execution (Seatbelt / `bwrap` / `env_clear`) | **Yes** | **Yes** | N/A | Partial (Docker) | Manual |
| Ed25519 + SHA-256 verified plugins & zip-slip blocking | **Yes** | Partial | Partial (BApp Store) | No | APT packages |
| Sandboxed embedded scripting VM | **Yes** (`mlua` Luau, 8 MiB / 5k ticks) | Go / JS | JS / Workflows | Python | Unsandboxed |
| **AI, Learning & Collaboration** | | | | | |
| Multi-turn autonomous LLM tool-calling loop | **Yes** (Anthropic/OpenAI/Ollama) | **Yes** (multi-agent + pool) | Partial (AI add-ons) | **Yes** | No |
| Deterministic LLM session recording & offline replay | **Yes** (`llm_sessions` + `ReplayLlmBackend`) | **Yes** (`llmrec`) | No | No | No |
| Per-run 128-bit cryptographic nonce prompt-injection framing | **Yes** | **Yes** | No | No | No |
| Mandatory PoC Verifier Gate (`Candidate` → `Verified`) | **Yes** | **Yes** | Partial (active scanner) | No | No |
| External ACP Agents (Claude Code / Codex / Copilot) | **Yes** (stdio JSON-RPC + redaction) | Partial | No | Partial | No |
| Built-in Learn-While-Testing Mentor Lens + `GUIDE.md` cards | **Yes** | No | No | Partial (chat hints) | No |
| Built-in zero-Docker Practice Labs (IDOR, SQLi, JWT, XSS) | **Yes** (4 live labs) | No | External (PortSwigger Academy) | No | No |
| Dual Graphs (Asset Graph + Exploration Graph) | **Yes** (`petgraph` + ReactFlow) | Partial | Site Map only | No | No |
| **Enterprise / Extended Modules** | | | | | |
| Real-time browser automation / Chrome extension bridge | **No** (v0.4) | **Yes** (`extension`) | **Yes** (embedded Chromium) | Partial | Manual |
| Binary reversing bridge (Ghidra / Radare2) | **No** (v0.5) | **Yes** (`ghidra`) | No | No | Pre-installed |
| S3 archive store + Slack/Discord notifications (`chatbridge`) | **No** (v0.4) | **Yes** (`archivestore`, `chatbridge`) | Team Server (paid) | No | No |
| SARIF 2.1.0 + Markdown reporting | **Yes** | **Yes** | **Yes** (HTML/XML) | Partial | Manual |

---

## 4. Honest Assessment: Where Penta Leads vs. Where It Still Trails

### Where Penta Already Differentiates Strongly
1. **Tighter local security model by construction:** Pure Rust (`unsafe_code = "forbid"`), zero localhost HTTP API port on desktop (Tauri v2 native IPC), `cap-std` filesystem confinement, `brush-parser` Bash AST inspection, Ed25519 + SHA-256 plugin verification, and memory/tick-bounded Luau scripting.
2. **Only tool combining real MITM proxy + autonomous AI + beginner learning:** Zero-Docker 4-lab Practice Lab, inline `GUIDE.md` learning cards with review-before-execute terminal paste, and Mentor Lens explanations.
3. **Zero-bloat cross-OS footprint:** 25 MB native desktop binary with 0 pre-installed scanners vs. 4–15 GB Kali VMs or 250 MB+ Electron apps.

### Where ARTEX & Burp/Caido Are Still Ahead (Penta v0.3–v0.5 Roadmap)
1. **Proxy protocol depth (v0.3):** HTTP/2 & HTTP/3 MITM multiplexing, SOCKS5/UDP/transparent proxying, automatic chunked/gzip/brotli body decoding & binary hex viewer.
2. **Real-world plugin catalog & live downloads (v0.3):** Publishing signed real SHA-256 digests for `httpx`, `ffuf`, `nuclei`, `jwt-tool`, `opengrep`, and `sqlmap` releases with 1-click UI install progress & output ingestion directly into the Asset Graph.
3. **Browser & Extension Bridge (v0.4):** Headless Chromium/Playwright authenticated session capture and DOM-XSS / SPA route discovery (like ARTEX's `extension` module and Burp's embedded browser).
4. **LLM Pool, Multi-Agent Swarm & Streaming UI (v0.4):** Token-by-token streaming in the Assistant drawer, multi-provider failover/load-balancing (`llmpool`), and long-running background scan orchestration.
5. **Team & Cloud Sync (v0.5):** S3 encrypted workspace archive sync, Slack/Discord webhook alerts, and signed cross-OS `.dmg` / `.msi` / `.AppImage` releases.
