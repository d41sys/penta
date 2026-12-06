# Contributing to Penta

Thank you for helping build a zero-bloat, learn-while-testing AI red-team workspace.

## Architecture Boundaries

Keep the Rust core strictly modular and UI-agnostic:
- `crates/penta-core` — Event Bus, SQLite WAL + BLAKE3 blobs, Dual Graphs (`petgraph`), Markdown sync.
- `crates/penta-policy` — Unified security choke point (scope, SSRF pin, Bash AST, `cap-std`, nonce framing).
- `crates/penta-protect` — Encrypted Vault, Agent Vault Proxy, Secret/PII Scanner, Honeytokens, Private PKI/KMS.
- `crates/penta-workflow` — Hybrid DAG + AI workflow engine, baseline diff, cross-plane correlation, CBOM, bench.
- `crates/penta-proxy` — Built-in MITM HTTP/HTTPS/WS/SOCKS5 recording proxy & web workbench.
- `crates/penta-pty` — Cross-OS PTY terminal bridge.
- `crates/penta-plugins` — JIT plugin host (`plugin.yaml`, `GUIDE.md`, MCP, Luau, Tier 0/1/2 runtimes).
- `crates/penta-agent` — Cross-track Agent Core (planner/worker, Mentor Lens, PoC Verifier, ACP client).
- `crates/penta-lab` — Bundled loopback-only beginner practice labs.
- `crates/penta-cli` — Native CLI binary.
- `apps/desktop` — Tauri v2 + React 19 UI shell.

## Local Checks Before Opening a PR

```bash
# Rust formatting, strict clippy, and workspace tests
cargo fmt --all -- --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace

# Desktop UI lint, typecheck, unit tests, and build
cd apps/desktop
npm ci
npm run check
```

## Design Rules

- Every new plugin must include both `plugin.yaml` and a concise beginner `GUIDE.md`.
- No `unsafe` Rust (`unsafe_code = "forbid"` at workspace level).
