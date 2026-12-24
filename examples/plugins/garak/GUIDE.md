# Plugin Guide: `garak`

**Tier:** 3 (Pinned source checkout in a Python venv · No ephemeral mode · Frontier Specialist Suite)  
**Risk:** Active (sends automated LLM vulnerability probes for prompt injection, jailbreaks, and leakage; blocked under `passive_only_lock`)

## What It Does
`garak` (NVIDIA Generative AI Red-teaming & Assessment Kit) probes an authorized REST-exposed LLM endpoint for prompt injection, jailbreak bypasses, encoding smuggling, and sensitive data leakage. Canary parameters (`OAST_CANARY_DOMAIN` and `PENTA_CANARY_TOKEN`) are passed as typed probe options so `penta-protect` can correlate exfiltration callbacks.

## Setup
Penta checks out `garak` at a pinned commit (tag v0.10.3). Run `create_venv`, then `install_requirements`, once. `create_venv` needs Python 3.12 (`python3.12` on the PATH), because some of these packages have no ready-made build for newer versions; the install pulls a large set of machine-learning packages, resolved at install time and not hash-pinned (only the Garak source is). The REST generator posts the prompt as the request body and reads the response text; an endpoint with another request shape needs a generator config in a `--config` file.

## When to Use
- Repeatable single-turn vulnerability sweeps across LLM gateways, OpenAI-compatible APIs, vLLM, or Ollama instances inside an authorized scope.
- `oast_canary_probe` to validate prompt-injection and data-leakage controls against a deterministic `penta-protect` OAST callback listener.

## Common Flags
| Flag | Meaning |
|---|---|
| `--model_type rest` | Target a generic HTTP/HTTPS inference endpoint |
| `--generator_options <json>` | REST generator options; Penta fills `uri` with the scope-checked endpoint URL |
| `--probes <list>` | Comma-separated Garak probe modules (for example `promptinject,dan,leakreplay`) |
| `--config <path>` | Garak YAML run configuration in the workspace |
| `--probe_options <json>` | Probe options; carries `OAST_CANARY_DOMAIN` and `PENTA_CANARY_TOKEN` |
| `--report_prefix <path>` | Prefix of the report files, written into the run directory |

## Safety Notes
- **Scope-checked target:** `target_url` is checked against `ScopePolicy` before anything runs; the REST generator's `uri` is built from it.
- **Canary-bound:** Canary values come only from typed parameters, never from the host environment.
- **Host process:** This is a tier 3 plugin: Garak runs on the host inside Penta's OS sandbox, reaching the network only through the proxy. The one exception is `install_requirements`, which downloads its packages from PyPI directly and gets no secret.

## Scoped Example
```bash
garak --model_type rest \
  --generator_options '{"rest": {"RestGenerator": {"uri": "https://ai.staging.example/v1/chat"}}}' \
  --probes promptinject,leakreplay \
  --probe_options '{"OAST_CANARY_DOMAIN": "oast.staging.example", "PENTA_CANARY_TOKEN": "canary-0123456789abcdef01234567"}' \
  --report_prefix "$RUN_DIR/garak-report"
```
