# Plugin Guide: `pyrit`

**Tier:** 3 (Pinned source checkout in a Python venv · No ephemeral mode · Frontier Specialist Suite)  
**Risk:** Active (runs adversarial single-turn and multi-turn attack scenarios; blocked under `passive_only_lock`)

## What It Does
`pyrit` runs Microsoft PyRIT scenarios (`pyrit_scan run`) against an authorized chat endpoint: single-turn attacks (encoding, role play, context compliance) and multi-turn attacks (Crescendo, TAP, red teaming). Every run is labelled with the target URL and the Penta OAST canary values (`--memory-labels`), so `penta-protect` can correlate exfiltration callbacks.

## Setup
Penta checks out `PyRIT` at a pinned commit (tag v1.2.1). Run `create_venv`, then `install_requirements`, once. Python 3.11 or newer is required. The Python packages are resolved at install time and are not hash-pinned; only the PyRIT source is. PyRIT takes its targets from environment variables, not from a flag: store `OPENAI_CHAT_ENDPOINT`, `OPENAI_CHAT_MODEL` and, if needed, `OPENAI_CHAT_KEY` in the vault. Penta refuses a run unless `OPENAI_CHAT_ENDPOINT` equals the scope-checked `target_url` exactly (`must_match_param`). The multi-turn techniques also need an attacker model: store `ADVERSARIAL_CHAT_ENDPOINT` (plus `_KEY` and `_MODEL`) the same way; it must equal the scope-checked `adversarial_url` of `multiturn_redteam`, and actions without that parameter never receive it. Each run starts a local PyRIT backend on `localhost:8000` (`--start-server`); the manifest declares that port (`runtime.host.local_ports`), so the sandbox lets the tool use it and nothing else on loopback. URLs and canary values cannot contain a quote or backslash, because they are written into JSON options.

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
- **Scope-checked endpoints:** `target_url` and `adversarial_url` are checked against `ScopePolicy` before anything runs, and the vault endpoints must equal them.
- **Host process:** This is a tier 3 plugin: PyRIT and its backend run on the host inside Penta's OS sandbox, reaching the network only through the proxy.

## Scoped Example
```bash
pyrit_scan run airt.rapid_response --start-server --initializers target --target openai_chat \
  --techniques single_turn --max-concurrency 2 \
  --memory-labels '{"target_url": "https://ai.staging.example/v1", "OAST_CANARY_DOMAIN": "oast.staging.example", "PENTA_CANARY_TOKEN": "canary-0123456789abcdef01234567"}'
```
