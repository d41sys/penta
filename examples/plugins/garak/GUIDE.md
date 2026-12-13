# Plugin Guide: `garak`

**Tier:** 2 (Hardened Ephemeral OCI Container · `cap_drop: ALL` · `workspace_ro` · Frontier Specialist Suite)  
**Risk:** Active (sends automated LLM vulnerability probes for prompt injection, jailbreaks, and leakage; blocked under `passive_only_lock`)

## What It Does
`garak` (NVIDIA Generative AI Red-teaming & Assessment Kit) probes authorized REST-exposed LLM endpoints for prompt injection, jailbreak bypasses, encoding smuggling, and sensitive data leakage inside an isolated Tier-2 OCI container. No Python runtime or ML weights are bundled into core Penta. Canary parameters (`OAST_CANARY_DOMAIN` and `PENTA_CANARY_TOKEN`) are passed strictly as typed probe options so `penta-protect` correlates exfiltration callbacks without exposing host environment variables.

## When to Use
- When running repeatable single-turn vulnerability sweeps across LLM gateways, OpenAI-compatible APIs, vLLM, or Ollama instances inside an authorized scope.
- Use `oast_canary_probe` when validating prompt-injection and data-leakage controls against a deterministic `penta-protect` OAST callback listener.

## Common Flags
| Flag | Meaning |
|---|---|
| `--model_type rest` | Target a generic HTTP/HTTPS inference endpoint routed through `penta-proxy` |
| `--model_name <url>` | Scope-checked target endpoint URL verified by `ScopePolicy` |
| `--probes <list>` | Comma-separated Garak probe modules (e.g., `promptinject,dan,leakreplay`) |
| `--config <path>` | Read-only workspace path to Garak generator/REST config (`/workspace/...`) |
| `--probe_option OAST_CANARY_DOMAIN=<host>` | Scoped OAST callback domain for canary probes |
| `--probe_option PENTA_CANARY_TOKEN=<tok>` | Per-run `penta-protect` canary token for zero-false-positive correlation |
| `--report_prefix /tmp/garak-report` | Write JSONL hit logs inside the container's ephemeral `noexec` tmpfs |

## Scoped Example
```bash
garak \
  --model_type rest \
  --model_name https://ai.staging.example/v1/chat/completions \
  --probes promptinject,leakreplay \
  --config /workspace/garak-rest.yaml \
  --probe_option OAST_CANARY_DOMAIN=oast.staging.example \
  --probe_option PENTA_CANARY_TOKEN=canary-0123456789abcdef01234567 \
  --report_prefix /tmp/garak-report
```
