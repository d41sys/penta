# Plugin Guide: `yara-x`

**Tier:** 1 (Pure-Rust Single Binary · Zero network egress · DFIR & Purple Team Suite)  
**Risk:** Passive (read-only local binary and artifact signature matching; `passive_only_lock` safe)

## What It Does
`yara-x` (`yr`) runs pure-Rust YARA-X rules passively over compiled binaries, firmware dumps, memory images, and incident artifacts with zero network activity. Mapped to **MITRE ATT&CK**, **MITRE D3FEND**, and **NIST CSF 2.0 (Detect)**.

## When to Use
- During DFIR triage, malware analysis, firmware audits, or purple-team detection validation where zero network egress is mandatory.
- To validate custom detection signatures against collected workspace artifacts before deploying them to production EDR/SIEM pipelines.

## Common Flags
| Flag | Meaning |
|---|---|
| `scan <rules> <artifact>` | Scan a target file or directory against one or more `.yar` rule files |
| `--output-format ndjson` | Emit line-delimited JSON matches for Penta ingestion |
| `--scan-list` | Read target paths from a newline-delimited manifest file |
| `--timeout <secs>` | Cap per-file scan time to prevent pathological regex stalls |

## Scoped Example
```bash
yr scan --output-format ndjson ./workspace/rules/triage.yar ./workspace/artifacts/sample.bin
```
