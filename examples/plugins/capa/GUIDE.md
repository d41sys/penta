# Plugin Guide: `capa`

**Tier:** 1 (Offline Single-Tool CLI · Zero network egress · DFIR & Purple Team Suite)  
**Risk:** Passive (read-only static capability extraction; `passive_only_lock` safe)

## What It Does
`capa` (Mandiant Capa, `mandiant/capa`) statically inspects PE, ELF, and .NET binaries to detect program capabilities (such as process injection, credential harvesting, anti-analysis checks, persistence, and cryptography) and maps matched rules directly to **MITRE ATT&CK** tactics/techniques and the **Malware Behavior Catalog (MBC)**.

## When to Use
- During DFIR triage to get an immediate behavioral profile of an unknown PE, ELF, or .NET executable before diving into full disassembly.
- **Mapping into Penta findings and detection coverage:** Ingest `capa -j` JSON output so ATT&CK technique IDs (e.g., `T1055`, `T1027`, `T1547`) attach to Penta findings. The Coverage tab beside Detection then lists each technique with its D3FEND countermeasures, and says whether a detection rule catches it.
- **Offline Rules Packs:** Point `-r <rules_dir>` at a pinned local `capa-rules` snapshot (paired with Penta's air-gap-safe `data-templates` and `data-taxonomies` packs) for deterministic, reproducible offline scans.

## Common Flags
| Flag | Meaning |
|---|---|
| `-j` / `--json` | Emit full structured JSON with ATT&CK, MBC, namespaces, and matched feature addresses |
| `-r <rules_dir>` | Load rules from a pinned offline `capa-rules` directory instead of embedded defaults |
| `-s <sigs_dir>` | Specify a local FLIRT signature directory to filter library noise |
| `-t <tag>` | Filter analysis to rules matching a specific ATT&CK technique or MBC tag |
| `-f <format>` | Explicitly select input format (`pe`, `elf`, `dotnet`, `sc32`, `sc64`, `auto`) |
| `-v` / `-vv` | Increase human-readable detail with matched function offsets and sub-features |

## Safety Notes
- **Never executes sample binaries:** Capa performs static feature extraction only (imports, strings, basic-block/instruction patterns, .NET metadata) inside Penta's `network: none`, `filesystem: workspace_ro` sandbox.
- **Air-gapped & `passive_only_lock` safe:** Requires zero outbound network traffic when using bundled or local `-r` rule packs.
- **Untrusted input caution:** Treat binary-derived strings, section names, and symbol identifiers echoed in JSON output as untrusted data before rendering or feeding into LLM prompts.

## Scoped Example
```bash
# Emit MITRE ATT&CK and MBC capability JSON for Penta findings and the detection coverage table
capa -j ./workspace/artifacts/sample.exe

# Run deterministically against a pinned offline capa-rules directory
capa -j -r ./workspace/rules/capa-rules ./workspace/artifacts/sample.elf
```
