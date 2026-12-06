# Penta — Current Progress & Competitive Coverage Benchmark

> **License:** Apache-2.0 · **Core Stack:** Pure Rust (`unsafe_code = "forbid"`) + Tauri v2 + React 19 / TypeScript  
> **Verification Posture:** Cross-crate unit & integration tests, live compiled-binary CLI E2E pipeline tests, Plugin SDK conformance checks, and a 1,300-case unified parser & mutation fuzz gauntlet across the workspace with zero Clippy warnings (`-D warnings`).

---

## 1. Executive Summary

Penta is an open-source, cross-OS, **zero-bloat & learn-while-testing** AI security workbench. It compiles a pure-Rust runtime directly into a standalone Tauri v2 desktop app (zero localhost HTTP API port, zero pre-installed external scanners) alongside the native `penta` CLI.

This document maintains an **honest, evidence-backed inventory** of:
1. Verified capabilities implemented across the workspace crates and desktop app.
2. Genuinely unbuilt roadmap items kept explicitly marked as planned.
3. A feature-by-feature comparison against **ARTEX**, **Caido / Burp Suite**, **PentestGPT / HexStrike / OpenCode**, and **Kali Linux**.

---

## 2. Current Implementation Inventory (Verified in Workspace)

| Crate / App | Purpose | Status | Key Implemented Capabilities |
| --- | --- | --- | --- |
| `crates/penta-core` | Storage, Graphs, Events, Reporting, Archives | **Implemented** | SQLite WAL + checksum-verified migrations, SQLite **FTS5** full-text traffic search, HTTPQL query engine & site-map DSL, BLAKE3 content-addressed `BlobStore` + orphan GC + integrity verification, BLAKE3-verified `.tar.gz` archive export/verify/restore, Ed25519 signed evidence envelopes, cross-tool fingerprint deduplication, deterministic retest state machine (`reproduced`/`fixed`/`inconclusive`), finding staleness & compliance matrix export, `petgraph` Dual Graphs (`AssetGraph` + `ExplorationGraph`), async `EventBus`, W3C **HAR 1.2** export/import, redacted Markdown / SARIF 2.1.0 / HTML / JSON / CSV exports |
| `crates/penta-policy` | Unified Security Choke Point | **Implemented** | Fail-closed `ScopePolicy` + persistent NIST SP 800-82 `passive_only_lock`, IPv4/IPv6 SSRF guard (RFC1918, `169.254.169.254`, CGNAT, `::ffff:`, NAT64, 6to4, ULA), `hickory-resolver` dial-time DNS pinning + redirect check, pure-Rust `brush-parser` Bash AST guard, `cap-std` `WorkspaceRoot`, 128-bit cryptographic nonce framing, cross-OS process sandbox (macOS Seatbelt `sandbox-exec`, Linux `bwrap`, `env_clear()` + timeout/output cap), per-host token-bucket `EgressPacer`, **Ed25519** signing & verification |
| `crates/penta-protect` | Infisical-Class Protection Plane | **Implemented** | Hierarchical AES-256-GCM + `zeroize` `SecretVault` (OS Keychain + headless `EncryptedFileKeySealer`), versioning/rollback/revocation, **Zero-Leak Agent Vault Broker** with `AccessBundle` enforcement (`host`/`method`/`path`/`mcp_tool`/`ttl`/`max_uses`), **Lease Sweeper**, **Canary Correlator**, **Exposure Auditor**, 3-stage Secret & PII Scanner + Export Redaction Gate, Honeytokens wired to OAST, local Private PKI CA, KMS envelope helpers, JIT PAM leases, blast-radius topology mapping, BLAKE3 hash-chained tamper-evident audit log |
| `crates/penta-proxy` | Local MITM Proxy & Web Workbench | **Implemented** | Local HTTP + HTTPS `CONNECT` MITM (`hyper` + `tokio-rustls` + `rcgen` + `webpki-roots`), **SOCKS5** proxy, ephemeral per-workspace CA + cached host leaf certs, interactive **InterceptController**, regex **RewriteEngine**, DNS-pinned **Repeater** & multi-role **Auth Diff**, barrier-synchronized **Race Burst** runner, **4-mode Intruder** (Sniper / Battering Ram / Pitchfork / Cluster Bomb), **WebSocket Workbench** (RFC 6455 frame capture, replay, CSWSH auditor), **Open-Suite** Site Map / Crawler / Audit Strategy / Auth Macro refresh, **OWASP API Top 10 & GraphQL auditor**, passive scanner, OAST listener, Decoder/JWT, Comparer, Sequencer, OpenAPI/YAML importer, PoC CodeGen |
| `crates/penta-workflow` | Hybrid DAG + Static RE + Benchmarks | **Implemented** | 12 canonical YAML DAG workflows across 6 Domain Suites, SQLite-checkpointed resumable runner, `BaselineDiffEngine`, `ToolOutputDistiller`, white-box + black-box correlation, mandatory `cleanup_hook`, CycloneDX 1.6 PQC **CBOM** (source + live TLS probe), **Kraftwerk / Staticbench** offline static RE engine (ELF / PE / Mach-O / Wasm deep security analyzer / DEX / APK-AXML / JS deobfuscation & endpoint sinks / Binary Diff & corpus pivot / CVE backport triage / LLM analysis packets), deterministic `penta-bench` regression & performance budget harness |
| `crates/penta-plugins` | Zero-Bloat JIT Plugin Host & SDK Conformance | **Implemented** | Strict `plugin.yaml` (`penta/v1`) validator + `GUIDE.md` loader, 6 Domain Suites + starter & reversing plugin manifests (`httpx`, `ffuf`, `nuclei`, `jwt-tool`, `opengrep`, `sqlmap`, `nmap`, `trivy`, `jadx`, `yara-x`, `promptfoo`, `kraftwerk`, `floss`, `capa`), Ed25519 signed `registry.json` verification, SHA-256 artifact verification + zip-slip/symlink-proof extraction, OS-sandboxed Tier-1 runner + vendored `mlua` **Luau** VM (8 MiB / 5,000-tick budget), dual-direction **MCP** (`stdio`, `streamable-http`, `sse`), custom tool executor, Tier-2 hardened OCI (`--cap-drop=ALL`, `--read-only`, `@sha256:`), **Plugin SDK Conformance Harness** (`verify_plugin_bundle` / `verify_plugin_collection`) |
| `crates/penta-agent` | Autonomous Agent, LLM Pool, Mentor, ACP | **Implemented** | Multi-provider `ModelRouter` + failover **LLM Pool** (Anthropic, OpenAI-compatible, Ollama), multi-turn tool-calling loop with streaming, nonce framing, token budgets, context compaction, SQLite turn recording + offline **`ReplayLlmBackend`**, **Remote MCP** integration & **Attack-Path Chaining**, mandatory **PoC Verifier Gate**, scanner ingestion (`nmap`, `nuclei`, `httpx`, `ffuf`, `capa`, `floss`, `trivy`, SARIF), progressive `SKILL.md` playbooks, `/btw` side-question drawer, ASVS/PTES `MentorLens`, stdio JSON-RPC `AcpSession` |
| `crates/penta-pty` | Cross-OS Shell Terminal | **Implemented** | `portable-pty` Unix PTY + Windows ConPTY, automatic `HTTP_PROXY`/`HTTPS_PROXY`/`SSL_CERT_FILE` injection, review-before-execute `paste_command_for_review`, `EventBus` hooks |
| `crates/penta-lab` | Built-In Legal Practice Labs | **Implemented** | Bundled loopback-only (`127.0.0.1`) `axum` + in-memory SQLite vulnerable targets (zero Docker): IDOR (CWE-639), SQLi (CWE-89), JWT `alg=none` (CWE-347), XSS (CWE-79), plus API Top 10 / DNS-rebinding / DoS hardening labs |
| `crates/penta-cli` | Native Cross-OS CLI & E2E Security Suites | **Implemented** | `penta init` (`--passive-only`), `lab`, `run`, `proxy`, `search`, `replay`, `import-har`, `verify-integrity`, `agent`, `plugin`, `suite`, `mcp serve`, `export` (`md`/`sarif`/`html`/`json`/`csv`/`har` + `--fail-on`), `retest`, `protect` (`scan`/`redact`/`honeytoken`/`topology`/`pki-issue`/`vault`), `workflow` (`list`/`inspect`/`run`/`bench`/`cbom`/`cbom-tls`/`race`), `storage` (`purge`/`gc`), `archive` (`export`/`verify`/`restore`), `ingest`, `doctor` (offline read-only diagnostics), `gate` (CI severity gate), adversarial security suites, live compiled-binary E2E pipeline tests, and 1,300-case parser/mutation fuzz gauntlet |
| `apps/desktop` | Native Tauri v2 Desktop App | **Implemented** | Native Tauri v2 desktop shell with private IPC (zero localhost API port), strict CSP3, WCAG 2.1 AA keyboard shortcuts / accessible modals / Command Palette, Traffic/HTTPQL/Site Map/WebSocket Workbench, 4-mode Intruder, Comparer, Decoder/JWT, Findings & Retest, Protection Vault/Scanner, Workflows, Static RE Triage, Dual Graph, JIT Plugins, Mentor streaming & `/btw` drawer |

---

## 3. Feature Coverage Matrix vs. Comparable Tools

Legend: **Yes** = Implemented & tested · **Partial** = Working baseline, deeper edge cases planned · **Planned** = Not yet implemented (roadmap)

| Capability | Penta (Current) | ARTEX | Caido / Burp Suite | PentestGPT / HexStrike | Kali Linux |
| --- | --- | --- | --- | --- | --- |
| **Core Architecture & Footprint** | | | | | |
| Native cross-OS binary (macOS · Windows · Linux) | **Yes** (Tauri v2 + Rust) | Partial (Go server + Web UI) | **Yes** | Partial (Python/Node CLI) | Linux VM / ISO (~4–15 GB) |
| Zero pre-installed scanners (JIT install + ephemeral clean) | **Yes** | No | N/A | No | No (hundreds pre-installed) |
| Zero localhost HTTP API attack surface (private native IPC) | **Yes** (Tauri v2 IPC) | No (HTTP/WS server) | No (local HTTP/WS API) | Partial (CLI / local server) | N/A |
| Memory-safe core (`unsafe_code = "forbid"`) | **Yes** (100% Rust) | Go (memory-safe GC) | Rust (Caido) / Java (Burp) | Python / TS | Mixed C/Python/Go |
| **Proxy, Intercept & Web/API Workbench** | | | | | |
| Local MITM HTTP + HTTPS `CONNECT` + SOCKS5 proxy | **Yes** | **Yes** | **Yes** | No | External tools |
| Interactive request/response breakpoints (Intercept) | **Yes** (Forward / Modify / Drop) | **Yes** | **Yes** | No | External tools |
| Compiled match & rewrite rules with trace audit | **Yes** | **Yes** | **Yes** | No | External tools |
| Request Repeater, Multi-Role Auth Diff & Race Burst | **Yes** | **Yes** | **Yes** | No | Manual |
| 4-mode Intruder (Sniper / Battering Ram / Pitchfork / Cluster Bomb) | **Yes** | Partial | **Yes** | No | External (`ffuf`) |
| Full-text traffic search (FTS5) + HTTPQL query engine | **Yes** | **Yes** | **Yes** (HTTPQL) | No | No |
| Open-Suite Site Map, Crawler, Audit Strategy & Auth Macro refresh | **Yes** | **Yes** | **Yes** | No | External tools |
| OWASP API Top 10 & GraphQL auditor | **Yes** | Partial | **Yes** | Partial | External tools |
| WebSocket Workbench (frame capture, replay, CSWSH auditor) | **Yes** | **Yes** | **Yes** | No | External tools |
| HAR 1.2 export/import, Decoder/JWT, Comparer, Sequencer, OAST | **Yes** | **Yes** | **Yes** | No | External tools |
| HTTP/3 (QUIC) MITM multiplexing | **Planned** | Partial | Partial | No | External tools |
| **Security, Protection & Sandboxing** | | | | | |
| Fail-closed Scope Allowlist, `passive_only_lock` & IPv4/IPv6 SSRF guard | **Yes** | **Yes** | **Yes** | Partial | No |
| Dial-time DNS pinning (anti-DNS-rebinding) | **Yes** (`hickory-resolver`) | **Yes** | Partial | No | No |
| Pure-Rust Bash AST command guard (anti-obfuscation) | **Yes** (`brush-parser`) | **Yes** | N/A | No | No |
| Capability filesystem confinement (`cap-std`) + OS sandbox (Seatbelt / `bwrap`) | **Yes** | **Yes** | N/A | Partial (Docker) | Manual |
| Zero-Leak Secret Vault, Access Bundles, Lease Sweeper, Canary Correlator & Exposure Auditor | **Yes** (`penta-protect`) | No | No | No | No |
| Plugin SDK conformance harness (`O_NOFOLLOW`, shell checks, `bundle_sha256`, `registry.json` parity) | **Yes** (`penta-plugins`) | Partial | Partial (BApp Store) | No | APT packages |
| Sandboxed embedded scripting VM (`mlua` Luau, 8 MiB / 5k ticks) | **Yes** | Go / JS | JS / Workflows | Python | Unsandboxed |
| **AI, Static RE, CI/CD & Learning** | | | | | |
| Multi-turn autonomous LLM loop, failover Pool & deterministic offline replay | **Yes** | **Yes** | Partial (AI add-ons) | **Yes** | No |
| Remote MCP (`streamable-http` / `sse`) + Attack-Path Chaining | **Yes** | Partial | No | Partial | No |
| Mandatory PoC Verifier Gate (`Candidate` → `Verified`) & Retest state machine | **Yes** | **Yes** | Partial (active scanner) | No | No |
| Offline static binary/mobile/Wasm/JS RE (Kraftwerk/Staticbench: ELF/PE/Mach-O/Wasm/DEX/APK-AXML/JS/Diff/CVE/LLM packets) | **Yes** | **Yes** (`ghidra` bridge) | No | No | Pre-installed |
| Offline `penta doctor` diagnostics + CI `penta gate --fail-on` severity gate | **Yes** | No | Partial (Enterprise) | No | No |
| Redacted SARIF 2.1.0, Markdown, HTML, JSON, CSV & signed evidence archives | **Yes** | **Yes** | **Yes** | Partial | Manual |
| Built-in Learn-While-Testing Mentor Lens, `GUIDE.md` cards & zero-Docker Practice Labs | **Yes** | No | External (PortSwigger Academy) | Partial (chat hints) | No |
| Desktop WCAG 2.1 AA keyboard shortcuts, accessible modals & Command Palette | **Yes** | Partial | Partial | N/A | N/A |
| **Unbuilt Future Roadmap Items** | | | | | |
| Real-time Chromium extension bridge / embedded browser DOM hook | **Planned** | **Yes** (`extension`) | **Yes** (embedded Chromium) | Partial | Manual |
| Remote S3 encrypted workspace archive sync | **Planned** | **Yes** (`archivestore`) | Team Server (paid) | No | No |

---

## 4. Honest Assessment: Where Penta Leads vs. Remaining Roadmap

### Where Penta Already Differentiates Strongly
1. **Tighter local security model by construction:** Pure Rust (`unsafe_code = "forbid"`), zero localhost HTTP API port on desktop (Tauri v2 native IPC), `cap-std` filesystem confinement, `brush-parser` Bash AST inspection, persistent `passive_only_lock`, Plugin SDK conformance verification, and a 1,300-case parser/mutation fuzz gauntlet.
2. **Integrated Offensive + Protection + Static RE workbench:** Combines a MITM/SOCKS5/WebSocket/Intruder/Open-Suite web workbench, `penta-protect` Zero-Leak Secret Vault / Lease Sweeper / Canary Correlator / Exposure Auditor, offline Kraftwerk/Staticbench static RE (ELF/PE/Mach-O/Wasm/DEX/APK-AXML/JS/Binary Diff), and `penta doctor` + `penta gate` CI enforcement in one binary.
3. **Learn-while-testing by default:** Zero-Docker Practice Labs, inline `GUIDE.md` learning cards with review-before-execute terminal paste, and Mentor Lens explanations.

### Genuinely Unbuilt Items (Remaining Roadmap)
1. **HTTP/3 (QUIC) MITM:** Current proxy covers HTTP/1.1, HTTPS `CONNECT`, WebSockets, and SOCKS5; native HTTP/3 MITM multiplexing remains planned.
2. **Chromium Extension Bridge:** Live browser extension bridge / embedded Chromium DOM-XSS and authenticated SPA route capture remains planned.
3. **Remote S3 Archive Sync:** Local BLAKE3-verified `.tar.gz` archive export/verify/restore and Ed25519 signed evidence are implemented; remote S3 object-store synchronization and external team chat bridges remain planned.
