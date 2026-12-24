# Plugin Guide: `sqlmap`

**Tier:** 2 (Thin Isolated Container · Ephemeral supported · App & Web Suite)  
**Risk:** Intrusive — **Always requires explicit operator approval before running.**

## What It Does
`sqlmap` tests HTTP parameters (query strings, form fields, headers, JSON bodies) for SQL injection vulnerabilities using boolean-based, error-based, and time-based payloads by running the pinned source release (tag 1.8.12) with the host's Python.

## When to Use
- **Only after** you observe a concrete SQL injection signal (e.g., a database syntax error on `'`, or a reproducible response delta between `1 OR 1=1` and `1 AND 1=2`).
- **Do not** run it blindly across every endpoint—it is noisy and can slow down or lock production databases.

## Common Flags
| Flag | Meaning |
|---|---|
| `-u <url>` | Target URL containing the parameter |
| `-p <param>` | Restrict testing to **one specific parameter** (faster & safer) |
| `--level=1 --risk=1` | Minimal, non-destructive probe set (avoid `--risk=3` unless authorized) |
| `--banner` | Prove injection cleanly by reading only the DB version banner |
| `--batch` | Non-interactive defaults (never prompts mid-run) |

## Scoped Example
```bash
sqlmap -u "http://127.0.0.1:3000/api/products/search?q=apple" -p q --level=1 --risk=1 --banner --batch
```

*Tip: Watch Penta's HTTP History pane while `sqlmap` runs to see the exact payloads sent and how the target responds.*
