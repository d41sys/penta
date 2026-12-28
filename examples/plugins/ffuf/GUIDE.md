# Plugin Guide: `ffuf`

**Tier:** 1 (Single Go Binary · ~10 MB · No Docker needed)  
**Risk:** Active (sends multiple HTTP requests per second)

## What It Does
`ffuf` ("Fuzz Faster U Fool") replaces the `FUZZ` keyword in a URL, header, or query parameter with entries from a wordlist to uncover undocumented routes, admin endpoints, or hidden parameters.

## When to Use
- After `httpx` confirms a live web origin and you want to discover API routes beyond what is linked in HTML.
- Keep rate limits conservative (`-rate 20`) on production targets to avoid noisy traffic or triggering WAF blocks.

## Common Flags
| Flag | Meaning |
|---|---|
| `-u <url/FUZZ>` | Target URL with `FUZZ` placeholder |
| `-w <file>` | Path to wordlist |
| `-mc 200,301,302,403` | Match only interesting HTTP status codes |
| `-rate 20` | Cap requests per second |
| `-json` | Emit structured JSON for Penta Asset Graph ingestion |

## Scoped Example
```bash
ffuf -u http://127.0.0.1:3000/api/FUZZ -w wordlist.txt -mc 200,401,403 -rate 20
```
