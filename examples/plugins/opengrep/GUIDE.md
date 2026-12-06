# Plugin Guide: `opengrep`

**Tier:** 1 (Single Binary · Offline · Zero network egress · AppSec & Supply Chain Suite)  
**Risk:** Passive (read-only local static analysis)

## What It Does
`opengrep` scans source code locally using semantic AST pattern rules to spot SQL injection sinks, missing authentication middleware, unsafe deserialization, and weak cryptography—ideal for **grey-box** testing where you have both source code and a live app.

## When to Use
- When a target repository is mounted read-only inside your workspace (`workspace_ro`).
- To correlate static code sinks directly with live HTTP endpoints in Penta's Asset Graph before verifying in Repeater.

## Common Flags
| Flag | Meaning |
|---|---|
| `scan <path>` | Scan a local repository directory using semantic rules |
| `--config <rules>` | Select a local rule pack or custom YAML rule file |
| `--json` | Emit structured JSON findings for Penta ingestion |
| `--sarif` | Emit OASIS SARIF 2.1.0 for CI/CD and executive reports |

## Scoped Example
```bash
opengrep scan --json ./target-repo
```
