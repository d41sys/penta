# Plugin Guide: `promptfoo`

**Tier:** 1 (CLI Harness · Proxy-gated · Frontier Specialist Suite)  
**Risk:** Active (sends adversarial prompt, RAG, and tool-abuse evaluation sequences)

## What It Does
`promptfoo` runs automated multi-turn prompt injection, indirect RAG poisoning, and MCP tool-abuse probes routed through Penta's `ScopePolicy` and `HoneytokenRegistry` canary traps. Mapped to **OWASP Top 10 for LLM Applications (2025)**, **OWASP Top 10 for Agentic Applications (2026)**, and **MITRE ATLAS**.

## When to Use
- When auditing LLM chat endpoints, RAG pipelines, or MCP servers with explicit authorization.
- Pair with Penta Protect honeytokens (`mint_honeytoken`) to prove data exfiltration deterministically with zero false positives.

## Common Flags
| Flag | Meaning |
|---|---|
| `redteam run` | Execute the configured adversarial red-team evaluation suite |
| `--config <path>` | Path to the scoped `promptfooconfig.yaml` evaluation file |
| `--output <file>` | Write structured JSON results for Penta finding correlation |
| `--max-concurrency <n>` | Bound concurrent model requests to respect rate budgets |

## Scoped Example
```bash
promptfoo redteam run --config ./workspace/promptfoo-scoped.yaml --max-concurrency 2
```
