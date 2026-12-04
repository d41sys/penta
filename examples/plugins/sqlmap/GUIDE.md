# Plugin Guide: `sqlmap`

**Tier:** 2 (Thin Isolated Container · Ephemeral supported)  
**Risk:** Intrusive — **Always requires explicit approval before running.**

## What is it?
`sqlmap` tests HTTP parameters (query strings, form fields, headers, JSON bodies) for SQL injection vulnerabilities using boolean-based, error-based, and time-based payloads.

## When should you use it?
- **Only after** you observe a concrete SQL injection signal (e.g., a database syntax error on `'`, or a suspicious response-length change when testing `1 OR 1=1` vs `1 AND 1=2`).
- **Do not** run it blindly across every endpoint—it is noisy and can slow down or lock production databases.

## Safe Starter Flags
| Flag | Meaning |
|---|---|
| `-u <url>` | Target URL containing the parameter |
| `-p <param>` | Restrict testing to **one specific parameter** (faster & safer) |
| `--level=1 --risk=1` | Minimal, non-destructive probe set (avoid `--risk=3` unless authorized) |
| `--banner` | Prove injection cleanly by reading only the DB version banner |
| `--batch` | Non-interactive defaults (never prompts mid-run) |

## Try It Yourself (Safe Local Lab)
```bash
sqlmap -u "http://127.0.0.1:3000/rest/products/search?q=apple" -p q --level=1 --risk=1 --banner --batch
```
*Tip: Watch Penta's Traffic pane while `sqlmap` runs to see the exact payloads it sends and how the server responds.*
