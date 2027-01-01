# Plugin Guide: `sigma`

**Tier:** 3 (Pinned source checkout in a Python venv · No ephemeral mode · DFIR & Purple Team Suite)  
**Risk:** Passive (offline Sigma detection rule validation and SIEM query compilation; `passive_only_lock` safe)

## What It Does
`sigma` runs the Sigma CLI (pySigma) to lint Sigma YAML detection rules, verify MITRE ATT&CK metadata hygiene, and compile portable rules into SIEM queries (Splunk, Lucene, KQL, QRadar) without touching live log pipelines.

## Setup
Penta checks out `sigma-cli` at a pinned commit (tag v4.2.0). Run `create_venv`, then `install_requirements`, once. Conversion needs a pySigma backend: run `install_backend` once per backend (for example `splunk`); both download steps connect to PyPI and GitHub directly, because those hosts are not in your scope. Python 3.9 or newer is required. Rule linting and conversion themselves make no network request. The Python packages are resolved at install time and are not hash-pinned; only the `sigma-cli` source is.

## When to Use
- Validating custom or imported Sigma YAML rules before running them in Penta's Detection tab, whose results feed the Coverage table of ATT&CK techniques.
- Translating ATT&CK-mapped Sigma rules into backend-specific SIEM queries during air-gapped DFIR reviews.
- Running deterministic detection-as-code quality gates when `passive_only_lock` is enabled.

## Common Flags
| Flag | Meaning |
|---|---|
| `check --fail-on-error` | Lint Sigma rule syntax, required fields, and schema compliance with non-zero exit on error |
| `convert --target <backend>` | Compile Sigma rules for an installed backend (for example `splunk`) |
| `--pipeline <name>` | Processing pipeline that maps rule fields to the backend's (for example `splunk_windows`) |
| `--format <fmt>` | Select the backend query output format (for example `default`) |
| `--output <path>` | Write compiled queries into the run directory |
| `-- <rules_path>` | End option parsing before passing the workspace rule file or directory path |

## Safety Notes
- **Offline operation:** `check` and `convert` read local files only; only `install_requirements` and `install_backend` use the network, directly and not through Penta's proxy. They get no secret.
- **Argument boundary separation:** Uses `--` before positional workspace paths so untrusted filenames cannot be parsed as CLI flags.

## Scoped Example
```bash
# Validate a directory of Sigma rules
sigma check --fail-on-error -- /path/to/workspace/detections/sigma/

# Convert Sigma rules into Splunk queries
sigma convert --target splunk --pipeline splunk_windows --format default --output "$RUN_DIR/sigma-queries.out" -- /path/to/workspace/detections/sigma/
```
