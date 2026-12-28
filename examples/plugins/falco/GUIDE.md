# Plugin Guide: `falco`

**Tier:** 2 (Hardened Ephemeral OCI Container · Zero network egress · DFIR & Purple Team Suite)  
**Risk:** Passive (offline Falco rule validation and captured syscall replay; `passive_only_lock` safe)

## What It Does
`falco` executes Falco inside an unprivileged, zero-network Tier-2 OCI container (`--network=none`, `--read-only`, `--cap-drop=ALL`) to statically validate runtime security rule packs and replay pre-captured `.scap` syscall traces into structured JSON alerts without loading host kernel modules or attaching live eBPF probes.

## Image Provenance
The container image is the Falco project's own, `falcosecurity/falco-no-driver` 0.39.2, pinned by the digest of its multi-arch index. The no-driver variant ships no kernel module or eBPF probe, which is all a rule validation or `.scap` replay needs. Review the pin before bumping it.

## When to Use
- Auditing custom Falco YAML rule sets for macro resolution, field compatibility, and condition syntax before deployment.
- Replaying incident `.scap` syscall captures offline to verify detection coverage against ATT&CK runtime behaviors.
- Testing container and host syscall alerting rules safely under `passive_only_lock`.

## Common Flags
| Flag | Meaning |
|---|---|
| `--validate <path>` | Statically validate Falco rules files and report schema or filter errors |
| `-r <rules_path>` | Load a specific Falco rules file from the read-only `/workspace` mount |
| `-o engine.kind=replay` | Switch Falco into offline capture-file replay mode with zero kernel access |
| `-o engine.replay.capture_file=<path>` | Specify the offline `.scap` syscall capture file to replay |
| `-o json_output=true` | Emit deterministic JSON alert records for Penta ingestion |

## Safety Notes
- **Zero kernel privileges:** Runs with `--cap-drop=ALL`, `network: none`, and `filesystem: workspace_ro`; never inserts eBPF programs or reads live host syscalls.
- **Offline replay only:** Capture analysis operates strictly on read-only workspace trace artifacts.

## Scoped Example
```bash
# Validate Falco runtime security rules offline
falco --validate /workspace/detections/falco/custom_rules.yaml --option json_output=true

# Replay a captured syscall trace against Falco rules in JSON format
falco -r /workspace/detections/falco/custom_rules.yaml \
  -o engine.kind=replay \
  -o engine.replay.capture_file=/workspace/captures/incident.scap \
  -o json_output=true \
  -o json_include_output_property=true
```
