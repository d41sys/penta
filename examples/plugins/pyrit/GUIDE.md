# Plugin Guide: `pyrit`

**Tier:** 3 (Pinned source checkout in a Python venv · No ephemeral mode · Frontier Specialist Suite)  
**Risk:** Active (runs adversarial single-turn and multi-turn attack scenarios; blocked under `passive_only_lock`)

## What It Does
`pyrit` runs Microsoft PyRIT scenarios (`pyrit_scan run`) against an authorized chat endpoint: single-turn attacks (encoding, role play, context compliance) and multi-turn attacks (Crescendo, TAP, red teaming). Every run is labelled with the target URL and the Penta OAST canary values (`--memory-labels`), so `penta-protect` can correlate exfiltration callbacks.

## Setup
Penta checks out `PyRIT` at a pinned commit (tag v1.2.1). Run `create_venv`, then `install_requirements`, once. Python 3.11 or newer is required. The Python packages are resolved at install time and are not hash-pinned; only the PyRIT source is. PyRIT takes its target from environment variables, not from a flag: store `OPENAI_CHAT_ENDPOINT`, `OPENAI_CHAT_MODEL` and, if needed, `OPENAI_CHAT_KEY` in the vault. **`OPENAI_CHAT_ENDPOINT` must be the same URL as the scope-checked `target_url`**; Penta checks the parameter, not the variable. Each run starts a local PyRIT backend on `localhost:8000` (`--start-server`) and the multi-turn techniques also need an adversarial chat target registered the same way.

## When to Use
- Multi-turn jailbreak and objective-driven red teaming of an authorized chat endpoint or RAG front end.
- Single-turn indirect-injection and exfiltration sweeps with canary labels.

## Common Flags
| Flag | Meaning |
|---|---|
| `run <scenario>` | Run a PyRIT scenario (list them with `pyrit_scan list-scenarios --start-server`) |
| `--start-server` | Start the local PyRIT backend the CLI talks to |
| `--initializers target` | Register the targets configured through environment variables |
| `--target openai_chat` | The registered target to attack (from `OPENAI_CHAT_*`) |
| `--techniques multi_turn` / `single_turn` | Attack technique group to run |
| `--max-concurrency <n>` | Bound concurrent attacks to respect the target's rate budget |
| `--memory-labels <json>` | Labels stored with every result: target URL and canary values |

## Safety Notes
- **Scope-checked parameter:** `target_url` is checked against `ScopePolicy` before anything runs, but PyRIT itself connects to the endpoint in the vault, so keep the two equal.
- **Host process:** This is a tier 3 plugin: PyRIT and its backend run on the host inside Penta's OS sandbox, reaching the network only through the proxy.

## Scoped Example
```bash
pyrit_scan run airt.rapid_response --start-server --initializers target --target openai_chat \
  --techniques single_turn --max-concurrency 2 \
  --memory-labels '{"target_url": "https://ai.staging.example/v1", "OAST_CANARY_DOMAIN": "oast.staging.example", "PENTA_CANARY_TOKEN": "canary-0123456789abcdef01234567"}'
```
