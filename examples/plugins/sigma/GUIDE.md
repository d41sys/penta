# Plugin Guide: `sigma`

**Tier:** 2 (Hardened Ephemeral OCI Container · Zero network egress · DFIR & Purple Team Suite)  
**Risk:** Passive (offline Sigma detection rule validation and SIEM query compilation; `passive_only_lock` safe)

## What It Does
`sigma` runs Sigma CLI inside an isolated, zero-network Tier-2 OCI container (`--network=none`, `--read-only`, `--cap-drop=ALL`) to lint Sigma YAML detection rules, verify MITRE ATT&CK / D3FEND metadata hygiene, and compile portable rules into target SIEM queries (Splunk, Lucene, KQL, QRadar) without touching live log pipelines.

## When to Use
- Validating custom or imported Sigma YAML detection packs before committing them to a Purple Team coverage matrix.
- Translating ATT&CK-mapped Sigma rules into backend-specific SIEM queries during air-gapped DFIR reviews.
- Running deterministic detection-as-code quality gates when `passive_only_lock` is enabled.

## Common Flags
| Flag | Meaning |
|---|---|
| `check --fail-on-error` | Lint Sigma rule syntax, required fields, and schema compliance with non-zero exit on error |
| `convert --target <backend>` | Compile Sigma rules for a specific SIEM backend (e.g. `splunk`, `lucene`, `kusto`) |
| `--format <fmt>` | Select the backend query output format (e.g. `default`, `savedsearches`) |
| `--output <path>` | Write compiled queries strictly inside the ephemeral `/tmp` scratch mount |
| `-- <rules_path>` | End option parsing before passing the workspace rule file or directory path |

## Safety Notes
- **Strictly offline compilation:** Executes with `network: none` and `filesystem: workspace_ro`; never queries live SIEM clusters or exfiltrates detection logic.
- **Argument boundary separation:** Uses `--` before positional workspace paths to prevent untrusted filenames from being parsed as CLI flags.

## Scoped Example
```bash
# Validate a directory of Sigma rules offline
sigma check --fail-on-error -- /workspace/detections/sigma/

# Convert Sigma rules into Splunk queries in ephemeral /tmp
sigma convert --target splunk --format default --output /tmp/sigma-queries.out -- /workspace/detections/sigma/
```
