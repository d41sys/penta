# Plugin Guide: `ffuf`

**Tier:** 1 (Single Go Binary · ~10 MB · No Docker needed)  
**Risk:** Active (sends multiple HTTP requests per second)

## What is it?
`ffuf` ("Fuzz Faster U Fool") replaces the `FUZZ` keyword in a URL or header with entries from a wordlist to uncover undocumented routes, admin endpoints, or hidden parameters.

## When should you use it?
- After `httpx` confirms a live web app and you want to discover API routes beyond what is linked in HTML.
- Keep rate limits conservative (`-rate 20`) on real targets to avoid noisy traffic.

## Safe Starter Flags
| Flag | Meaning |
|---|---|
| `-u <url/FUZZ>` | Target URL with `FUZZ` placeholder |
| `-w <file>` | Path to wordlist |
| `-mc 200,301,302,403` | Match only interesting HTTP status codes |
| `-rate 20` | Cap requests per second |

## Try It Yourself (Safe Local Lab)
```bash
ffuf -u http://127.0.0.1:3000/api/FUZZ -w wordlist.txt -mc 200,401,403
```
