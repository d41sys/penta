# Plugin Guide: `volatility`

**Tier:** 3 (Pinned source checkout in a Python venv · No ephemeral mode · DFIR & Purple Team Suite)  
**Risk:** Passive (offline memory image analysis; `passive_only_lock` safe)

## What It Does
`volatility` runs Volatility 3 to triage RAM images: process lists, network connections, injected code and a merged activity timeline, rendered as JSON. It only reads the image and writes its symbol cache into the run directory.

## Setup
Penta checks out `volatility3` at a pinned commit (tag v2.11.0). Run `create_venv`, then `install_requirements`, once. Python 3.8 or newer is required. The Python packages are resolved at install time and are not hash-pinned; only the Volatility source is. Symbol tables are not bundled: `--offline` keeps Volatility from downloading them, so put the symbol packs for the image's operating system into Volatility's `symbols` directory first.

## When to Use
- Triage of a captured RAM image: running processes, sockets, injected regions, loaded modules.
- Building a forensic timeline from memory artifacts during incident response.
- Air-gapped analysis of sensitive evidence when `passive_only_lock` is enabled.

## Common Flags
| Flag | Meaning |
|---|---|
| `--offline` | Disable remote symbol-server downloads and rely on local symbol tables |
| `-q` | Quiet mode: no progress bar in the output |
| `-r json` | Render plugin output as JSON |
| `--cache-path <dir>` | Keep Volatility's identifier cache in the run directory (the directory must exist) |
| `-o <dir>` | Write files a plugin dumps into the run directory |
| `-f <image>` | The RAM image to analyze |

## Safety Notes
- **Evidence is never modified:** The image is opened read-only; nothing is written beside it.
- **No payload execution:** Volatility parses memory structures statically; carved binaries are never executed.

## Scoped Example
```bash
# Enumerate processes from a captured memory image in JSON format
vol --offline -q -r json --cache-path "$RUN_DIR" -f /path/to/workspace/evidence/host.raw -- windows.pslist.PsList

# Build a structured offline forensic timeline
vol --offline -q -r json --cache-path "$RUN_DIR" -o "$RUN_DIR" -f /path/to/workspace/evidence/host.raw timeliner.Timeliner
```
