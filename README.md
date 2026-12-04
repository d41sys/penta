# Penta

**A zero-bloat, learn-while-testing, cross-OS AI red-team workspace.**

> *"You don't have to install everything if you don't need it."*

Penta is an open-source (**Apache-2.0**) **native desktop app (macOS · Windows · Linux) + CLI** for penetration testing and red-team learning. Built on a **100% pure-Rust core** (`crates/penta-*`) paired with a **Tauri v2 + React (WebGL)** visual workspace, Penta starts with **zero pre-installed scanners**. It ships a built-in terminal, MITM HTTPS proxy, split-pane notes/docs, interactive Asset & Exploration graphs, and an LLM/ACP copilot that recommends and installs plugins **only when your target needs them** while explaining every step so beginners learn by doing.

---

## Core Principles

1. **Zero Bloat by Default:** Zero external scanners pre-installed. Built-in Rust HTTP/WS client + MITM HTTPS proxy (`hudsucker`/`rustls`) + cross-OS PTY terminal (`portable-pty`) handle ~60% of web/API testing out of the box. Install plugins on demand or run them ephemerally once and auto-clean.
2. **Workspace Runtime First, LLM Second:** Every action—manual terminal commands, plugins, built-in AI workers, or **ACP** agents (Claude Code, Codex, Copilot)—flows through one **Event Bus, Policy/Scope Gate, and SQLite WAL Ledger**. Manual and autonomous workflows share one brain.
3. **Learn While Testing (Mentor Lens):** Toggle inline explanations on any probe, HTTP exchange, or plugin card. Every AI step offers **"Send to my terminal"** with annotated flags so you build real red-team muscle memory.
4. **Proof Over Noise:** Findings require captured wire traffic from the built-in proxy and a replayable Proof-of-Concept (PoC) verified in a clean run.
5. **Performance & Security by Construction:** Memory-safe Rust core compiled directly into Tauri v2 with **zero localhost API port, zero JWT in JS, and zero CORS attack surface**; `cap-std` workspace confinement; dial-time DNS pinning; pure-Rust Bash AST inspection; and `mlua` sandboxed Luau scripting.

---

## Operating Modes

| Mode | Who Drives? | Best For |
|---|---|---|
| **Manual + Copilot** | You type in the built-in terminal; AI watches outputs, updates the Asset Graph, and explains findings. | Hands-on learning, CTF, surgical testing |
| **Guided Learn Mode** | AI proposes each step + explains *why* + offers **"Run for me"** or **"Send to my terminal"**. | Beginners learning red-team methodology step by step |
| **Autonomous Mode** | Deterministic recon first → LLM planner/worker loop → verified PoC findings + post-run walkthrough. | Fast coverage, repeatable authorized assessments |
| **ACP Agent Block** | Bring your existing **Claude Code / Codex / Copilot** via Agent Client Protocol inside a Penta-scoped pane. | Using existing AI subscriptions with Penta's proxy & guardrails |

---

## Documentation & Specifications

- **[Current Progress & Competitive Benchmark (`docs/PROGRESS-AND-BENCHMARK.md`)](docs/PROGRESS-AND-BENCHMARK.md)** — Verified implementation status across all 8 crates + Desktop app, compared side-by-side against ARTEX, Caido/Burp, PentestGPT/HexStrike, and Kali Linux.
- **[MVP Specification (`docs/MVP.md`)](docs/MVP.md)** — v0.1 scope, non-goals, 1-click legal practice labs, and milestone plan.
- **[System Architecture (`docs/ARCHITECTURE.md`)](docs/ARCHITECTURE.md)** — Pure-Rust Cargo workspace (`penta-core`, `penta-policy`, `penta-proxy`, `penta-pty`, `penta-plugins`, `penta-agent`, `penta-cli`) + Tauri v2 / React / `tauri-specta` / WebGL UI.
- **[Plugin Specification (`docs/PLUGIN-SPEC.md`)](docs/PLUGIN-SPEC.md)** — `plugin.yaml` contract, Tier 0/1/2 runtimes, dual-direction MCP (`rmcp`), sandboxed Luau (`mlua`) parsers/rules, SSH/`iroh` optional remote Tier-2 runner, and `GUIDE.md` learning cards.
- **[Visual Design System (`docs/DESIGN-SYSTEM.md`)](docs/DESIGN-SYSTEM.md)** — Minimalist Blue / Gray / White tokens and figure standards.
- **[Security Policy (`SECURITY.md`)](SECURITY.md)** — Trust boundaries, threat model, and vulnerability reporting.
- **[Example Plugins (`examples/plugins/`)](examples/plugins/)** — Reference manifests for [`httpx`](examples/plugins/httpx/plugin.yaml) (Tier 1 single binary) and [`sqlmap`](examples/plugins/sqlmap/plugin.yaml) (Tier 2 thin container).

### Architecture Diagrams (Self-Contained HTML/SVG)

1. **[Penta System Architecture](docs/diagrams/architecture.html)** — Tauri v2 Desktop & CLI → Pure-Rust Workspace Runtime → LLM/ACP/Mentor & JIT Plugin Host.
2. **[JIT Plugin & Learn-While-Testing Flow](docs/diagrams/jit-plugin-flow.html)** — End-to-end sequence from Tier-0 probe to capability gap, verified install (or micro-probe fallback), and manual terminal replay.
3. **[Plugin Tiers & Security Boundary Stack](docs/diagrams/plugin-security-stack.html)** — 5-layer stack highlighting Layer 3 (Unified Policy, Scope & MITM Proxy Gate) across Tier 0/1/2 runtimes.

---

## Repository Layout

```text
penta/
├── Cargo.toml             # Pure-Rust workspace (all crates + CLI)
├── crates/
│   ├── penta-core/        # Event Bus, SQLite WAL + blake3 blobs, Dual Graphs (petgraph), Markdown store
│   ├── penta-policy/      # Scope allowlist, dial-time DNS pin, Bash AST guard, cap-std, nonce framing
│   ├── penta-proxy/       # MITM HTTP/HTTPS recording proxy (hudsucker + hyper + rustls + rcgen)
│   ├── penta-pty/         # Cross-OS PTY terminal bridge (portable-pty: Unix PTY + Windows ConPTY)
│   ├── penta-plugins/     # JIT registry, plugin.yaml, SHA-256 verifier, MCP (rmcp), Luau (mlua), OCI/SSH runner
│   ├── penta-agent/       # 2-phase Planner/Worker, Mentor Lens, PoC Verifier, ACP client (Claude/Codex)
│   ├── penta-lab/         # Bundled local vulnerable practice lab (zero Docker required)
│   └── penta-cli/         # `penta` native CLI binary
├── apps/
│   └── desktop/           # Tauri v2 (Rust shell + tauri-specta) + React 19 / TypeScript / WebGL UI
├── docs/                  # MVP, Architecture, Plugin Spec, Design System, HTML/SVG Diagrams
└── examples/plugins/      # Reference plugin.yaml + GUIDE.md manifests
```

---

## Quick Start (CLI & Desktop)

```bash
# Run full Rust workspace + adversarial security suite (46 tests)
cargo test --workspace

# Inspect built-in loopback practice labs and zero-bloat plugins
cargo run -p penta-cli -- lab list
cargo run -p penta-cli -- plugin list

# Run an end-to-end assessment against the bundled Practice Lab (zero Docker)
cargo run -p penta-cli -- init ./demo-ws --scope 127.0.0.1
cargo run -p penta-cli -- run --workspace ./demo-ws --lab

# Search captured HTTP traffic (SQLite FTS5), replay, verify BLAKE3 integrity, and export reports
cargo run -p penta-cli -- search --workspace ./demo-ws --query "invoices"
cargo run -p penta-cli -- replay --workspace ./demo-ws --url http://127.0.0.1:3000/api/invoices/101
cargo run -p penta-cli -- verify-integrity --workspace ./demo-ws
cargo run -p penta-cli -- export --workspace ./demo-ws --format sarif --out findings.sarif
cargo run -p penta-cli -- export --workspace ./demo-ws --format har --out traffic.har

# Run multi-turn autonomous LLM tool-calling agent (OpenAI / Anthropic / Ollama or offline replay)
cargo run -p penta-cli -- agent --workspace ./demo-ws --objective "Audit /api/invoices for IDOR"

# Launch the native Tauri v2 Desktop App (private native IPC, live PTY & MITM proxy)
cd apps/desktop && npm ci && npm run tauri:dev

# Or build the optimized native desktop binary
cd apps/desktop && npm run tauri:build -- --no-bundle
```

---

## Legal & Ethical Use

Penta is licensed under **Apache-2.0** and is intended strictly for **authorized security testing, educational practice labs, and security research**. Never test targets you do not own or have explicit written permission to assess.
