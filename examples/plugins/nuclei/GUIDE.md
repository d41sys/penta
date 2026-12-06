# Plugin Guide: `nuclei`

**Tier:** 1 (Single Go Binary · ~25 MB · No Docker needed · App & Web Suite)  
**Risk:** Active (sends targeted HTTP probes matching selected YAML templates)

## What It Does
`nuclei` executes declarative YAML templates to detect known CVEs, exposed administrative panels, cloud metadata leaks, and security misconfigurations with structured JSONL evidence.

## When to Use
- After `httpx` or passive traffic fingerprinting identifies the target's technology stack.
- **Always filter by detected technology** (`-tags spring`, `-tags nginx`, `-tags misconfig`) instead of running thousands of unrelated templates blindly.

## Common Flags
| Flag | Meaning |
|---|---|
| `-u <url>` | Scoped target URL to scan |
| `-tags <list>` | Run only templates matching detected stack tags |
| `-severity <list>` | Filter templates by severity (`critical,high,medium`) |
| `-rl <n>` | Limit requests per second to stay within noise policy |
| `-jsonl -silent` | Emit clean JSONL for Penta Finding ingestion |

## Scoped Example
```bash
nuclei -u http://127.0.0.1:3000 -tags misconfig,exposure -rl 15 -jsonl -silent
```
