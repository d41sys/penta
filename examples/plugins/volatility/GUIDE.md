# Plugin Guide: `volatility`

**Tier:** 2 (Hardened Ephemeral OCI Container · Zero network egress · DFIR & Purple Team Suite)  
**Risk:** Passive (read-only offline memory image forensics; `passive_only_lock` safe)

## What It Does
`volatility` executes Volatility 3 (`vol`) inside an air-gapped, read-only Tier-2 OCI container (`--network=none`, `--read-only`, `--cap-drop=ALL`) to extract process trees, loaded modules, socket tables, injected memory regions, and forensic timelines from captured RAM images using strictly offline symbol packs.

## When to Use
- Triaging Windows or Linux RAM dumps for hidden processes, hollowed executables, or anomalous network sockets.
- Extracting structured JSON forensic timelines (`timeliner.Timeliner`) to correlate with PCAP and host log evidence.
- Conducting reproducible incident-response memory forensics when `passive_only_lock` is enforced.

## Common Flags
| Flag | Meaning |
|---|---|
| `--offline` | Disable remote symbol-server downloads and rely solely on bundled/local ISF tables |
| `-r json` | Render plugin output in deterministic machine-readable JSON |
| `-c <dir>` | Confine Volatility 3 cache files to the ephemeral `/tmp/vol-cache` scratch directory |
| `-o <dir>` | Confine dumped artifacts and outputs to `/tmp/vol-out` |
| `-f <image>` | Read the target RAM image from the read-only `/workspace` mount |

## Safety Notes
- **Strict offline isolation:** Runs with `--offline`, `network: none`, and `filesystem: workspace_ro`; never modifies forensic evidence images or contacts external symbol servers.
- **No payload execution:** Parses memory structures statically inside an unprivileged container; carved binaries are never executed.

## Scoped Example
```bash
# Enumerate processes from a captured memory image in JSON format
vol --offline -r json -c /tmp/vol-cache -f /workspace/evidence/host.raw -- windows.pslist.PsList

# Build a structured offline forensic timeline
vol --offline -r json -c /tmp/vol-cache -o /tmp/vol-out -f /workspace/evidence/host.raw timeliner.Timeliner
```
