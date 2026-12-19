# Plugin Guide: `ghidra`

**Tier:** 2 (Hardened Ephemeral OCI Container · Zero network egress · Client & Binary Suite)  
**Risk:** Passive (read-only static decompilation and symbol inspection; `passive_only_lock` safe)

## What It Does
`ghidra` executes NSA Ghidra's `analyzeHeadless` analyzer inside an isolated, zero-network Tier-2 OCI container (`--network=none`, `--read-only`, `--cap-drop=ALL`) to disassemble, decompile, and audit symbols, imports, and call graphs across ELF, PE, and Mach-O binaries without executing the target binary or installing a JVM on the host.

## Image Provenance
The container image is third-party, not published by the Ghidra project: `blacktop/ghidra` 11.2.1, a build of the NSA release, pinned by the digest of its multi-arch index. The image's own entrypoint (`/entrypoint.sh`) runs its first argument, `/ghidra/support/analyzeHeadless`, with `HOME=/tmp`. Review the pin before bumping it.

## When to Use
- Auditing compiled C/C++/Rust/Go binaries for insecure API imports, legacy cryptographic primitives, or unexpected privilege-escalation hooks.
- Performing deep static control-flow review after fast triage with `capa`, `floss`, or `kraftwerk`.
- Running reproducible, air-gapped binary symbol audits when `passive_only_lock` is enabled.

## Common Flags
| Flag | Meaning |
|---|---|
| `-import <file>` | Import a binary artifact from the read-only `/workspace` mount into a project in the run directory (`/out`) |
| `-readOnly` | Prevent project mutations from persisting after headless analysis completes |
| `-analysisTimeoutPerFile <secs>` | Enforce a strict per-binary analysis timeout budget |
| `-noanalysis` | Skip full auto-analysis for rapid header, section, and import-table triage |
| `-log <path>` | Write deterministic analysis diagnostics inside the run directory |

## Safety Notes
- **Never executes analyzed binaries:** Ghidra performs strictly static lifting and decompilation inside an offline (`network: none`) container with `filesystem: workspace_ro`.
- **Bounded resource budget:** Always pair `-analysisTimeoutPerFile` with Penta's container PID and memory caps to prevent pathological binaries from exhausting CPU or RAM.

## Scoped Example
```bash
# Headless read-only static symbol and decompilation audit with a 300s timeout
analyzeHeadless /out/ghidra-proj audit-session \
  -import /workspace/artifacts/service-bin \
  -readOnly \
  -analysisTimeoutPerFile 300 \
  -log /out/ghidra-analysis.log
```
