# Plugin Guide: `promptfoo`

**Tier:** 2 (Hardened Ephemeral OCI Container · `cap_drop: ALL` · `workspace_ro` · Frontier Specialist Suite)  
**Risk:** Active (sends adversarial prompt, RAG, and MCP tool-abuse evaluation sequences; blocked under `passive_only_lock`)

## What It Does
`promptfoo` runs automated prompt-injection, indirect RAG poisoning, and MCP tool-abuse evaluations inside a read-only OCI container without bundling Node.js or external packages into Penta. Each run passes two values of yours, `OAST_CANARY_DOMAIN` and `PENTA_CANARY_TOKEN`, to the suite as the template variables `{{OAST_CANARY_DOMAIN}}` and `{{PENTA_CANARY_TOKEN}}`, so its prompts can ask the model to leak a token to an address you watch. Penta fills them in and keeps the report; it does not decide from the report whether the token leaked. Mapped to **OWASP Top 10 for LLM Applications (2025)**, **OWASP Top 10 for Agentic Applications (2026)**, and **MITRE ATLAS**.

## Limits
Penta runs this container with networking off, because a container cannot reach the Penta proxy on this machine. A run started from Penta therefore reaches no model endpoint; only providers that need no network, such as promptfoo's `echo`, answer. No token can leak out of such a run either, so no callback comes from it. To test a real endpoint with a canary, run `promptfoo` yourself with the command below.

## Image Provenance
The container image is the promptfoo project's own, `ghcr.io/promptfoo/promptfoo` tag `0.105.0`, pinned by the digest of its multi-arch index. Both actions run `promptfoo eval` on a red-team suite you generated beforehand with `promptfoo redteam generate`: `redteam run` also generates tests through promptfoo's hosted service, which a container with no network cannot reach. `--filter-targets` keeps the run to the one scoped provider. Review the pin before bumping it.

## When to Use
- When auditing authorized LLM chat endpoints, RAG pipelines, or MCP servers through Penta's `ScopePolicy` and `penta-proxy`.
- To see whether a model leaks what it is given: make a token under Protect › Honeytokens, start the listener in Collaborator, and pass the listener's address as `OAST_CANARY_DOMAIN` and the token as `PENTA_CANARY_TOKEN`. A request that reaches the listener with the token in it is listed there.

## Common Flags
| Flag | Meaning |
|---|---|
| `eval` | Execute a generated OWASP LLM / Agentic / MITRE ATLAS red-team suite |
| `--config <path>` | Read-only workspace path to `promptfooconfig.yaml` (`/workspace/...`) |
| `--filter-targets <url>` | Run only the tests of the provider whose id matches the scope-checked endpoint URL |
| `--var OAST_CANARY_DOMAIN=<host>` | Callback address injected as a template variable |
| `--var PENTA_CANARY_TOKEN=<tok>` | The token the suite's prompts carry |
| `--output /out/promptfoo-report.json` | Write the JSON report into the run directory |
| `--max-concurrency <n>` | Bound concurrent model requests to respect target rate budgets |

## Scoped Example
```bash
promptfoo eval \
  --config /workspace/promptfoo-scoped.yaml \
  --filter-targets https://ai.staging.example/v1/chat \
  --var OAST_CANARY_DOMAIN=oast.staging.example \
  --var PENTA_CANARY_TOKEN=canary-0123456789abcdef01234567 \
  --output /out/promptfoo-report.json \
  --max-concurrency 2 \
  --no-progress-bar
```
