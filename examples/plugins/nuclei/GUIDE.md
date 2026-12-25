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
| `-t <folder>` | Templates to run: a checkout of `projectdiscovery/nuclei-templates`, or one template file |
| `-tags <list>` | Run only templates matching detected stack tags |
| `-no-interactsh` | Always on: no callbacks to the public interactsh servers, so templates that need one find nothing |
| `-severity <list>` | Filter templates by severity (`critical,high,medium`) |
| `-rl <n>` | Limit requests per second to stay within noise policy |
| `-jsonl -silent` | Emit clean JSONL for Penta Finding ingestion |

## Scoped Example
The download holds no templates, and the sandbox does not let nuclei fetch them. Clone `https://github.com/projectdiscovery/nuclei-templates` yourself and pass its folder as `templates`.

```bash
nuclei -u http://127.0.0.1:3000 -t ./nuclei-templates/http -tags misconfig,exposure -rl 15 -jsonl -silent
```
