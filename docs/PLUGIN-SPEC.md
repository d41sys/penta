# Penta Plugin Specification (v0.1)

Penta's core principle is **"install only what you need."** Instead of bundling 150 tools upfront, every security capability beyond the tiny Tier 0 Rust core is a **declarative, verifiable, self-documenting plugin**.

---

## 1. Plugin Execution Tiers

| Tier | Runtime | Footprint | Isolation | Best For |
|---|---|---|---|---|
| **Tier 0** | Built-in Rust (in-process) | `0 MB` | Native `PinnedConnector` + Policy Gate | HTTP/WS client, MITM proxy, DNS/TLS inspect, PoC replay |
| **Tier 1** | Single binary, local **MCP (`stdio`)**, or **Luau (`mlua`)** | `1–30 MB` | OS sandbox (`seatbelt` macOS, `bwrap` Linux, Job Object/Restricted Token Windows) + forced `HTTP_PROXY` + no host secrets | Fast Go/Rust/Python CLI tools (`httpx`, `ffuf`, `nuclei`, `opengrep`, `grype`), MCP servers, and hot-reload Luau parsers/rules |
| **Tier 2** | Thin single-tool container (OCI via `bollard`) **or** Remote Linux Runner (**SSH / `iroh` QUIC**) | `50–250 MB` (or `0 MB` local if remote) | Rootless container (`cap_drop: ALL`, `read_only: true`, proxy-only egress) or isolated remote Linux VM/lab | Heavy or Linux-only tools (`sqlmap`, `playwright`, `nmap`) — supports **Ephemeral ("run once & prune")** |

---

## 2. Plugin Directory Anatomy

Every plugin—whether from the official registry, a community GitHub repo, or saved from an LLM micro-probe—has the exact same 2-file minimum structure:

```text
my-plugin/
├── plugin.yaml    # Declarative metadata, capabilities, install source, SHA-256, tool schema, risk tier
└── GUIDE.md       # Minimal beginner guide rendered in Penta's split pane (What / When / Flags / Example)
```

Optional files:
- `parser.luau` — sandboxed Luau script (`mlua`, zero filesystem/network access, bounded CPU/RAM) mapping raw tool stdout/JSON into normalized Penta Asset Graph or Finding events.
- `Dockerfile` — for custom Tier 2 container plugins.

---

## 3. `plugin.yaml` Schema Contract

```yaml
apiVersion: penta/v1
id: string                    # Strict slug matching ^[a-z0-9][a-z0-9_-]{0,63}$, e.g. "httpx" or "graphql-cop" (forbids "/" and "..")
name: string                  # Human display name
version: string               # SemVer
summary: string               # <= 140 chars shown in Plugin Sidebar & JIT suggestion card
suite: string                 # Optional Domain Suite ID: app-web | appsec-supply-chain | infra-ad-cloud |
                              # client-binary | frontier-specialists | dfir-purple
license: string               # SPDX identifier (e.g. MIT, Apache-2.0, GPL-2.0)

# Used by the LLM Planner to recommend this plugin when a capability is missing
capabilities:
  - http-probe                # Controlled vocabulary: http-probe, dir-fuzz, sqli-test, jwt-audit,
                              # graphql-audit, sast-scan, sbom-sca, template-scan, browser-auto,
                              # binary-lift, deobfuscate, static-binary-re

# Trigger hints that surface this plugin in the sidebar's "Suggested for Target" section
suggest_when:
  tech: [graphql, jwt, wordpress, spring]
  asset_types: [http_origin, api_endpoint]

# Risk class enforced by the Policy Gate
risk: passive | active | intrusive          # intrusive ALWAYS requires human approval

runtime:
  tier: 1 | 2                               # 1 = binary / local MCP / Luau; 2 = thin container / remote SSH-iroh
  ephemeral_supported: true                 # Allows "Run once & auto-remove"
  network: proxy_required | none            # proxy_required injects Penta MITM proxy & scope gate; none enforces offline execution
  filesystem: workspace_ro | workspace_rw | none

  # Tier 1 binary distribution (mandatory 64-char lowercase hex SHA-256 per platform)
  binary:
    entrypoint: httpx
    artifacts:
      darwin-arm64:
        url: https://...
        sha256: "..."
      linux-amd64:
        url: https://...
        sha256: "..."
      windows-amd64:
        url: https://...
        sha256: "..."

  # Tier 1 MCP server mode (alternative to binary CLI)
  mcp:
    transport: stdio | streamable-http | sse
    command: ["python3", "server.py"]       # Required for stdio
    url: https://mcp.example.internal/sse   # Required for streamable-http and sse (subject to ScopePolicy)

  # Tier 2 container distribution (mandatory @sha256: digest pin) or remote SSH/iroh runner
  container:
    image: ghcr.io/penta-plugins/sqlmap@sha256:...
    entrypoint: ["sqlmap"]

# Optional sandboxed Luau parser/hook (strict relative path inside bundle)
parser: parser.luau

# Typed actions exposed to both the LLM (as compact tool schemas) and UI quick-run buttons
actions:
  - name: probe_hosts
    description: "Probe HTTP origins for status, title, and detected technologies."
    risk: passive
    args_template: ["-json", "-title", "-tech-detect", "-u", "{{target_url}}"]
    params:
      target_url:
        type: string
        required: true
        scope_checked: true
    output:
      format: jsonl                         # jsonl | json | text
      ingest_as: asset_fingerprint

# Inline learning reference rendered in the split pane (strict relative path inside bundle)
guide: GUIDE.md
```

### 3.1 Identifier & Path Rules

- **`id` format:** Must strictly match `^[a-z0-9][a-z0-9_-]{0,63}$`. Namespaced slashes (`/`) and traversal tokens (`..`) are forbidden in both `crates/penta-plugins/src/manifest.rs` and `crates/penta-plugins/src/conformance.rs` so plugin IDs map safely to flat directory and registry keys.
- **Relative asset paths:** `guide`, `parser`, and any local script or entrypoint path must be strict relative paths inside the plugin bundle. Empty paths, NUL bytes, absolute paths, backslash separators (`\`), and `..` segments are rejected.
- **Offline reversing plugin convention:** Static reverse-engineering plugins (such as `kraftwerk`, `floss`, and `capa` in `suite: client-binary`) must set `risk: passive`, `runtime.network: none`, and `runtime.filesystem: workspace_ro` so untrusted binary samples are inspected offline without network egress or workspace mutation.

---

## 4. SDK Conformance & Supply-Chain Verification

`crates/penta-plugins/src/conformance.rs` provides fail-closed verification for individual plugin bundles and multi-plugin registries:

- **`verify_plugin_bundle(bundle_dir)`:**
  - Walks the bundle within strict bounds (`MAX_BUNDLE_FILES = 128`, `MAX_BUNDLE_FILE_BYTES = 512 KiB`, `MAX_BUNDLE_DEPTH = 8`) using regular-file checks and Unix `O_NOFOLLOW` + file identity verification to reject symlinks and TOCTOU swaps.
  - Validates `plugin.yaml` schema, strict `id` slug (`^[a-z0-9][a-z0-9_-]{0,63}$`), non-empty action metadata, `GUIDE.md` presence and minimum content (`>= 32` non-whitespace chars), and absence of hardcoded credential literals.
  - Rejects path traversal (`..`), absolute paths, NUL bytes, and backslash (`\`) separators across `guide`, `parser`, `script`/`scripts`, and local entrypoint references.
  - Audits `runtime.binary.entrypoint`, `runtime.container.entrypoint`, `actions[].args_template`, and `command_template` entries against shell wrappers (including multi-flag invocations such as `bash -e -c`, `sh -x -c`, `cmd /Q /C`, and `powershell`/`pwsh` command wrappers), pipe-to-shell chains, and command substitutions.
  - Computes a deterministic `bundle_sha256` over sorted `(relative_path, NUL, u64_be_len, bytes)` tuples when the bundle walk is clean.
- **`verify_plugin_collection(plugins_dir, registry_json)`:**
  - Verifies every plugin subdirectory (bounded at `MAX_COLLECTION_PLUGINS = 256`), rejects symlinked collection roots or entries, detects duplicate plugin IDs across bundles, and validates `registry.json` parity against on-disk bundles (missing entries, orphaned entries, version/suite drift).

---

## 5. Dual-Direction MCP + ACP + Luau Extensibility

1. **Penta as MCP Client (`rmcp` / HTTP+SSE):** Drop any local (`stdio`) or remote (`streamable-http`, `sse` with `url`) MCP server into `plugin.yaml` (`runtime.mcp`). Every MCP tool call is wrapped by `penta-policy` (scope checks, approvals, nonce-framed output) and **only the active workspace's tools** are injected into the LLM prompt.
2. **Penta as MCP Server (`penta mcp serve`):** Expose Penta's scoped workspace tools (`list_assets`, `query_traffic`, `list_findings`) over local `stdio` JSON-RPC 2.0 (1 MiB frame bound) so developers in external IDEs can query Penta's evidence ledger directly.
3. **ACP Agent Blocks:** Plug existing **Claude Code, Codex, or GitHub Copilot** agents into Penta via the **Agent Client Protocol** — automatically inheriting Penta's proxy, scope rules, and approval badges.
4. **Sandboxed Luau (`mlua`):** Write lightweight, hot-reloadable output parsers, traffic highlight/rewrite rules, and custom Mentor cards in Luau without recompiling Rust or shipping unsafe eval hooks.

---

## 6. JIT Plugin Lifecycle (Zero-Bloat Guarantee)

1. **Discover:** User opens a workspace with **0 installed plugins**. Tier 0 built-in HTTP/DNS probe maps initial endpoints.
2. **Suggest:** Planner detects a capability gap (e.g., `sqli-test` on a parameterized endpoint) and queries the signed `registry.json`.
3. **Preview & Learn:** Right-hand Mentor pane shows the suggestion card: **tool size, tier, risk level, and a 30-second summary from `GUIDE.md`**.
4. **Install, Run Ephemerally, or Fallback:**
   - **Install for Workspace:** Downloads artifact, verifies SHA-256 / image digest, activates only for this workspace.
   - **Run Once (Ephemeral):** Executes in a temporary sandbox (or remote SSH/`iroh` runner), streams output to the Event Bus & Asset Graph, then cleans up immediately.
   - **No-Tool Fallback:** User declines install → LLM writes a lightweight micro-probe script using Tier 0 HTTP client instead (and can later save that script as a custom `plugin.yaml`).

---

## 7. Reference Examples

- **Tier 1 (Single Binary):** [`examples/plugins/httpx/plugin.yaml`](../examples/plugins/httpx/plugin.yaml) + [`GUIDE.md`](../examples/plugins/httpx/GUIDE.md)
- **Tier 1 (Offline Static RE):** [`examples/plugins/kraftwerk/plugin.yaml`](../examples/plugins/kraftwerk/plugin.yaml) (`network: none`, `filesystem: workspace_ro`)
- **Tier 2 (Thin Container):** [`examples/plugins/sqlmap/plugin.yaml`](../examples/plugins/sqlmap/plugin.yaml) + [`GUIDE.md`](../examples/plugins/sqlmap/GUIDE.md)
