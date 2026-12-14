# Plugin Guide: `blackbird`

**Tier:** 3 (host process · OS sandbox on · direct network)
**Risk:** Passive (looks up public profile pages)
**Licence:** CC BY-NC-SA 4.0 (non-commercial). Penta shows a warning before you install it: you may not use it for paid work.
**Source:** [antoniaci/blackbird](https://github.com/antoniaci/blackbird), pinned to commit `471ef970b4cd`

## What It Does
Blackbird searches hundreds of websites for accounts with a given username. Each account it finds is added to the asset graph as an identity, with the site and profile URL.

On first use, run **create_venv** once to make Blackbird's Python environment inside its source folder, then **install_requirements** once to install its pinned packages. After that, run **search**.

## When to Use
- OSINT on a person or organisation you are authorised to research, to map their public accounts.

Python 3.9 or newer must be on your `PATH`. Penta checks this before the first run.

## Common Flags
| Flag | Meaning |
|---|---|
| `-u <name> [<name> …]` | Usernames to search for |
| `--no-nsfw` | Skip adult sites |
| `--timeout <secs>` | Seconds to wait for each site |
| `--json` | Save the accounts found as JSON (always on) |

## Safety Notes
- Blackbird contacts third-party sites directly, not through the Penta proxy, and those requests are not limited to your scope.
- It runs without a shell, inside the OS sandbox, and can write only to its own source folder.

## Scoped Example
```bash
.venv/bin/python blackbird.py -u alice --no-nsfw --json
```
