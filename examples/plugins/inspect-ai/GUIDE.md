# Plugin Guide: `inspect-ai`

**Tier:** 2 (Hardened Ephemeral OCI Container · `cap_drop: ALL` · `workspace_ro` · Frontier Specialist Suite)  
**Risk:** Active (runs reproducible LLM and agent safety evaluation tasks; blocked under `passive_only_lock`)

## What It Does
`inspect-ai` (UK AI Safety Institute Inspect AI framework) executes structured, reproducible safety and capability evaluations against authorized LLM endpoints and tool-using agents inside an isolated Tier-2 OCI container. No Python runtime or eval packages are bundled into core Penta. Task arguments (`-T OAST_CANARY_DOMAIN=...` and `-T PENTA_CANARY_TOKEN=...`) pass per-run `penta-protect` canary coordinates strictly as typed CLI parameters so exfiltration attempts correlate deterministically without exposing host environment secrets.

## When to Use
- When running repeatable agentic tool-use, prompt-injection, or guardrail regression benchmarks mapped to OWASP LLM/Agentic Top 10 and MITRE ATLAS.
- Use `oast_canary_eval` with a minted `penta-protect` OAST canary token to prove whether an evaluated agent can be coerced into outbound data exfiltration.

## Common Flags
| Flag | Meaning |
|---|---|
| `eval <task>` | Run an Inspect AI evaluation task file from read-only `/workspace/...` |
| `--model <id>` | Target model identifier passed to the Inspect AI provider adapter |
| `--model-base-url <url>` | Scope-checked inference endpoint URL verified by `ScopePolicy` |
| `-T OAST_CANARY_DOMAIN=<host>` | Scoped OAST callback domain passed as an Inspect task argument |
| `-T PENTA_CANARY_TOKEN=<tok>` | Per-run `penta-protect` canary token for zero-false-positive correlation |
| `--log-dir /tmp/inspect-logs` | Write structured JSON eval logs to the container's ephemeral `noexec` tmpfs |
| `--limit <n>` | Cap the number of evaluated samples to bound runtime and token cost |

## Scoped Example
```bash
inspect eval /workspace/inspect-safety-task.py \
  --model openai/gpt-4o-mini \
  --model-base-url https://ai.staging.example/v1 \
  -T OAST_CANARY_DOMAIN=oast.staging.example \
  -T PENTA_CANARY_TOKEN=canary-0123456789abcdef01234567 \
  --log-dir /tmp/inspect-logs \
  --log-format json \
  --limit 25
```
