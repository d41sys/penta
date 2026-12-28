# Plugin Guide: `floss`

**Tier:** 1 (Offline Single-Tool CLI · Zero network egress · DFIR & Purple Team Suite)  
**Risk:** Passive (read-only static analysis and bounded emulation; `passive_only_lock` safe)

## What It Does
`floss` (Mandiant FLARE Obfuscated String Solver, `mandiant/flare-floss`) automatically recovers four classes of strings from compiled binaries and shellcode: **static** (ASCII/UTF-16LE), **stack** (constructed byte-by-byte on the stack), **tight** (decoded in tight register loops), and **decoded** (decrypted by dedicated string-decoding routines). Structured JSON output (`floss --json`) feeds directly into Penta's DFIR artifact ledger.

On Apple Silicon and other platforms without an upstream build, installing this plugin downloads no program: put `floss` on your PATH yourself with `pipx install flare-floss`.

## When to Use
- During initial DFIR triage and malware/implant analysis when plain `strings` misses XORed, stack-built, or runtime-decoded C2 URLs, mutexes, registry keys, and command templates.
- **Combined with `yara-x` and static triage prevalence:** Run `yara-x` for fast family/packer hits, extract obfuscated strings with `floss --json`, and rank rare high-signal indicators against benign baseline string prevalence to surface true IOCs and draft new YARA-X rules.
- When `passive_only_lock` is enabled and all forensic triage must stay completely air-gapped.

## Common Flags
| Flag | Meaning |
|---|---|
| `--json` / `-j` | Emit machine-readable JSON with string types, offsets, and decoding addresses |
| `--no static` | Skip static string extraction to cut output noise and speed up triage |
| `--only stack tight decoded` | Run only deobfuscation passes (stack, tight, and decoded strings) |
| `-n <len>` | Set minimum string length (default `4`; raise to `6` or `8` on large binaries) |
| `-f <format>` | Override binary format (`auto`, `pe`, `sc32`, `sc64`) for raw shellcode dumps |
| `--disabled-functions <addrs>` | Skip pathological functions during bounded emulation |

## Performance Bounds
- On large PE/Go/Rust binaries, full static + emulation scans can be slow and noisy. Prefer `--no static` or `--only stack tight decoded` to focus CPU budget on obfuscated indicators.
- Raise `-n 6` when triaging megabyte-scale samples to reduce false-positive noise in JSON ingestion.

## Safety Notes
- **Read-only static analysis:** FLOSS uses static analysis and bounded Vivisect emulation inside Penta's `network: none`, `filesystem: workspace_ro` sandbox—samples are never natively executed on the host OS.
- **Untrusted string payloads:** Decoded strings from hostile binaries may contain ANSI escape sequences, path-like payloads, or prompt-injection text; always treat FLOSS JSON output as untrusted data.

## Scoped Example
```bash
# Full structured JSON string extraction for Penta ingestion
floss --json ./workspace/artifacts/sample.bin > ./workspace/triage/floss.json

# Bounded high-signal run focusing strictly on obfuscated strings
floss --json -n 6 --only stack tight decoded -- ./workspace/artifacts/sample.bin
```
