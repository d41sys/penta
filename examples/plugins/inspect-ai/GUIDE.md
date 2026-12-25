# Plugin Guide: `inspect-ai`

**Tier:** 3 (Pinned source checkout in a Python venv · No ephemeral mode · Frontier Specialist Suite)  
**Risk:** Active (runs agent and tool-use safety evaluations that send adversarial prompts; blocked under `passive_only_lock`)

## What It Does
`inspect-ai` runs UK AI Security Institute Inspect evaluation tasks (a Python task file from the workspace) against an authorized model endpoint to measure agent safety, tool-use and prompt-injection behavior. Canary values reach the task as task arguments (`-T`), so `penta-protect` can correlate exfiltration callbacks.

## Setup
Penta checks out `inspect_ai` at a pinned commit (tag 0.3.80). Run `create_venv`, then `install_requirements`, once. Python 3.10 or newer is required. The Python packages are resolved at install time and are not hash-pinned; only the Inspect source is. A task must declare the `OAST_CANARY_DOMAIN` and `PENTA_CANARY_TOKEN` task parameters it should receive.

## When to Use
- Evaluating whether an authorized LLM agent resists prompt injection and unsafe tool use.
- Benchmarks that must record whether a canary token left the sandbox.

## Common Flags
| Flag | Meaning |
|---|---|
| `eval <file>@<task>` | Run one task of an evaluation file, such as `/work/safety.py@canary_leak`. An absolute path needs the `@<task>` part |
| `--model <provider/name>` | Model under evaluation |
| `--model-base-url <url>` | Scope-checked endpoint of that model |
| `-T NAME=VALUE` | Task argument; carries the canary values |
| `--log-dir <dir>` | Write evaluation logs into the run directory |
| `--log-format json` | Write logs as JSON |
| `--limit <n>` | Evaluate at most this many samples |

## Safety Notes
- **Scope-checked target:** `target_url` is checked against `ScopePolicy` before anything runs.
- **Host process:** This is a tier 3 plugin: Inspect and the task file run on the host inside Penta's OS sandbox, reaching the network only through the proxy. The one exception is `install_requirements`, which downloads its packages from PyPI directly and gets no secret. A task file is code; review it before approving a run.

## Scoped Example
```bash
inspect eval /path/to/workspace/inspect-safety-task.py@canary_leak \
  --model openai/gpt-4o-mini \
  --model-base-url https://ai.staging.example/v1 \
  -T OAST_CANARY_DOMAIN=oast.staging.example \
  -T PENTA_CANARY_TOKEN=canary-0123456789abcdef01234567 \
  --log-dir "$RUN_DIR/inspect-logs" --log-format json --limit 25
```
