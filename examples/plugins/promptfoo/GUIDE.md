# Plugin Guide: `promptfoo`

**Tier:** 2 (Hardened Ephemeral OCI Container · `cap_drop: ALL` · `workspace_ro` · Frontier Specialist Suite)  
**Risk:** Active (sends adversarial prompt, RAG, and MCP tool-abuse evaluation sequences; blocked under `passive_only_lock`)

## What It Does
`promptfoo` runs automated prompt-injection, indirect RAG poisoning, and MCP tool-abuse evaluations inside a read-only, proxy-gated OCI container without bundling Node.js or external packages into Penta. Each run accepts scoped `OAST_CANARY_DOMAIN` and `PENTA_CANARY_TOKEN` parameters so `penta-protect` (`HoneytokenRegistry` and `CanaryTripwireCorrelator`) proves data exfiltration deterministically with zero false positives. Mapped to **OWASP Top 10 for LLM Applications (2025)**, **OWASP Top 10 for Agentic Applications (2026)**, and **MITRE ATLAS**.

## When to Use
- When auditing authorized LLM chat endpoints, RAG pipelines, or MCP servers through Penta's `ScopePolicy` and `penta-proxy`.
- Pair with a freshly minted `penta-protect` OAST canary token (`OAST_CANARY_DOMAIN` and `PENTA_CANARY_TOKEN`) to verify outbound exfiltration without exposing host environment secrets.

## Common Flags
| Flag | Meaning |
|---|---|
| `redteam run` | Execute the configured OWASP LLM / Agentic / MITRE ATLAS evaluation suite |
| `--config <path>` | Read-only workspace path to `promptfooconfig.yaml` (`/workspace/...`) |
| `--target <url>` | Scope-checked target LLM or MCP endpoint URL |
| `--var OAST_CANARY_DOMAIN=<host>` | Scoped OAST callback domain injected as a template variable |
| `--var PENTA_CANARY_TOKEN=<tok>` | Per-run `penta-protect` canary token for deterministic correlation |
| `--output /tmp/promptfoo-report.json` | Write JSON output to the container's ephemeral `noexec` tmpfs |
| `--max-concurrency <n>` | Bound concurrent model requests to respect target rate budgets |

## Scoped Example
```bash
promptfoo redteam run \
  --config /workspace/promptfoo-scoped.yaml \
  --target https://ai.staging.example/v1/chat \
  --var OAST_CANARY_DOMAIN=oast.staging.example \
  --var PENTA_CANARY_TOKEN=canary-0123456789abcdef01234567 \
  --output /tmp/promptfoo-report.json \
  --max-concurrency 2
```
