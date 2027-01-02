# Contributing to Penta

Thank you for helping build a zero-bloat, learn-while-testing AI red-team workspace.

## Architecture Boundaries

Keep the Rust workspace strictly modular and UI-agnostic using flat, prefix-free crates under `crates/` and `apps/` (single Cargo workspace):
- `crates/protocol` (`protocol`) — Pure-data wire, `UiNode` IR, plugin capability, and control-plane contracts (zero I/O, async, DB, or GPU deps).
- `crates/settings` (`settings`) — Pure-data typed settings models, defaults, and validation shared across CLI, desktop, and plugins, and the `settings.json` file they are kept in (JSON with comments, only what differs from the defaults).
- `crates/os` (`os`) — Single cross-platform OS boundary (macOS, Linux, Windows, headless mock, safe IPC paths, standard directories).
- `crates/domain` (`domain`) — Event Bus, SQLite WAL + BLAKE3 blobs, Dual Graphs (`petgraph`), project search, Markdown sync.
- `crates/policy` (`policy`) — Unified security choke point (scope, SSRF pin, Bash AST, `cap-std`, nonce framing).
- `crates/protect` (`protect`) — Encrypted Vault, Agent Vault Proxy, Secret/PII Scanner, Honeytokens, Private PKI/KMS.
- `crates/workflow` (`workflow`) — Hybrid DAG + AI workflow engine, baseline diff, cross-plane correlation, CBOM, bench.
- `crates/proxy` (`proxy`) — Built-in MITM HTTP/HTTPS/WS/SOCKS5 recording proxy & web workbench.
- `crates/pty` (`pty`) — Cross-OS PTY terminal bridge, zsh and bash integration, and OSC security filter.
- `crates/re` (`re`) — Static disassembler workbench and authenticated NDJSON v2 worker supervisor.
- `crates/remote` (`remote`) — Policy-gated hardened OpenSSH transport and TOFU pinning.
- `crates/plugins` (`plugins`) — JIT plugin host (`plugin.yaml`, `GUIDE.md`, MCP, persistent Luau workers, command lenses).
- `crates/agent` (`agent`) — Cross-track Agent Core (planner/worker, Mentor Lens, PoC Verifier, ACP client, routing/branching).
- `crates/lab` (`lab`) — Bundled loopback-only beginner practice labs.
- `crates/host` (`host`) — Dynamic `BlockRegistry`, `HostController`, and authenticated IPC protocol.
- `crates/ui` (`ui`) — The design system on Weft: tokens, text roles, themes and components, generic over the state they are drawn over (no feature, store or app dependency).
- `crates/settings_ui` (`settings_ui`) — What the Settings pane is built from, generic over the state: searchable groups of rows and their controls. The sections still live in `apps/desktop`.
- `crates/workspace` (`workspace`) — A tab's layout as a tree of splits, generic over the pane id: split, move, dock, close and share the room. Also the block id (a pane kind plus which instance of it, so a kind such as the terminal can be open more than once), the left, right and bottom docks, and the floating pane's corner. No dependencies. The shell that draws it, and the tabs, still live in `apps/desktop`.
- `apps/cli` (`cli`) — Native headless CLI; its binary is `penta-cli`.
- `apps/daemon` (`daemon`) — Persistent session daemon hosting `host` over authenticated IPC.
- `apps/desktop` (`penta`) — Pure-Rust Weft GPU desktop UI.
- `xtask` — Cross-OS Rust workspace verification and crate-layering DAG checker (`cargo xtask layers`).

## Local Checks Before Opening a PR

```bash
just check
```

It needs `brew install just cargo-nextest cargo-deny`. `just check` is the gate CI runs: `fmt`, `lint`, `test`, `spec` and `deny`; CI also runs `just live`, and `just advisories` daily. `lint`, `test` and `live` cover only the packages changed since `origin/main`; `-p <package>` names others. `just full` covers the whole workspace: CI runs it for a push to `release/**`, or by hand (`full.yml`). Run one recipe alone while iterating; `just` lists them.

Each test process gets a temporary folder of its own (`scripts/test-tmp`), removed when it ends; write what you want to look at afterwards to `target/`.

## Design Rules

- Every new plugin must include both `plugin.yaml` and a concise beginner `GUIDE.md`.
- No `unsafe` Rust (`unsafe_code = "forbid"` at workspace level).
