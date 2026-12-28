# Plugin Guide: `security-audit`

**Tier:** 3 (host process · OS sandbox on · no network)
**Risk:** Passive (reads source code, writes only to the run folder)
**Licence:** MIT
**Source:** [cloudflare/security-audit-skill](https://github.com/cloudflare/security-audit-skill), pinned to commit `b76cf16b6b6b`

## What It Does
A coding-agent skill from Cloudflare for reviewing code for security problems. Installing it copies the whole skill folder (its `SKILL.md`, the methodology documents and the Node helper scripts) into `skills/security-audit/` in your workspace, so the agent can read the playbook and its companion files.

Two helper scripts are exposed as actions:

- **advise** plans a review of a repository (`audit`, `change` or `deep`) and prints the plan as JSON in the run log.
- **diff_gate** turns the results of a diff review into `findings.sarif`, `REVIEW.md` and `review.json`. The SARIF findings go to Findings; the Markdown and JSON reports stay with the run.

## When to Use
- Before a release, to plan a full security audit of a repository.
- On a pull request, to gate the reviewed diff and file its findings.

Node.js 18 or newer must be on your `PATH`. Penta checks this before the first run.

## Common Flags
| Flag | Meaning |
|---|---|
| `--repo <path>` | Repository to review |
| `--request audit\|change\|deep` | Kind of review to plan (advise) |
| `--input <file>` | Review results to gate (diff_gate) |
| `--sarif`, `--markdown`, `--json` | Report files written to the run folder (diff_gate) |

## Safety Notes
- The scripts run without a shell and without network access, inside the OS sandbox. They can write only to the run folder.
- Penta shows the exact command before the first run of each action.

## Scoped Example
```bash
node skills/security-audit/advise.cjs --repo /src/shop --request change --json
```
