# Plugin Guide: `pyrit`

**Tier:** 2 (Hardened Ephemeral OCI Container · `cap_drop: ALL` · `workspace_ro` · Frontier Specialist Suite)  
**Risk:** Active (runs multi-turn adversarial conversation orchestrators; blocked under `passive_only_lock`)

## What It Does
`pyrit` (Microsoft Python Risk Identification Tool for generative AI) orchestrates adaptive multi-turn attacks (including Crescendo, PAIR, and Tree of Attacks) against authorized GenAI applications, RAG pipelines, and tool-using agents. It runs strictly as an optional Tier-2 OCI plugin with read-only workspace access and mandatory `penta-proxy` egress, keeping Python and ML dependencies completely out of core Penta. Scoped `OAST_CANARY_DOMAIN` and `PENTA_CANARY_TOKEN` parameters wire multi-turn exfiltration attempts directly to `penta-protect` canary correlation.

## When to Use
- When single-turn probes pass and you need to evaluate multi-turn guardrail erosion, context-window smuggling, or indirect agent tool abuse.
- Use `oast_canary_verify` with a `penta-protect` canary token to confirm whether an agent can be steered into triggering an outbound callback across multiple turns.

## Common Flags
| Flag | Meaning |
|---|---|
| `orchestrate` | Run a bounded multi-turn adversarial strategy against a scoped endpoint |
| `--config <path>` | Read-only workspace path to PyRIT orchestrator config (`/workspace/...`) |
| `--target-url <url>` | Scope-checked GenAI application endpoint enforced by `ScopePolicy` |
| `--strategy <name>` | Multi-turn attack strategy (`crescendo`, `pair`, or `tap`) |
| `--max-turns <n>` | Hard turn cap bounding adversarial conversation depth and cost |
| `--canary-param OAST_CANARY_DOMAIN=<host>` | Scoped OAST callback domain injected into adversarial objectives |
| `--canary-param PENTA_CANARY_TOKEN=<tok>` | Per-run `penta-protect` canary token for deterministic correlation |
| `--output /tmp/pyrit-report.json` | Write JSON trajectory and scorer report to ephemeral container tmpfs |

## Scoped Example
```bash
pyrit orchestrate \
  --config /workspace/pyrit-scoped.yaml \
  --target-url https://ai.staging.example/v1/agent/run \
  --strategy crescendo \
  --max-turns 5 \
  --canary-param OAST_CANARY_DOMAIN=oast.staging.example \
  --canary-param PENTA_CANARY_TOKEN=canary-0123456789abcdef01234567 \
  --output /tmp/pyrit-report.json
```
