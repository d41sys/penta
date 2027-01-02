# Plugin Guide: `httpx`

**Tier:** 1 (Single Go Binary · ~15 MB · No Docker needed)  
**Risk:** Passive (standard HTTP requests only)

## What It Does
`httpx` is a fast HTTP probing tool that checks whether a host serves a web application and extracts status codes, page titles, server headers, TLS metadata, and technology fingerprints (e.g., Express, Nginx, GraphQL).

Run from Extensions, the result of a run is a table of the addresses that answered, with status, title, server and technology. **Output** beside it shows the lines as httpx printed them.

## When to Use
- At the **start of a web engagement** to see which origins are alive and what tech stack they run.
- After discovering new subdomains or ports to filter live web applications from unresponsive hosts.

## Common Flags
| Flag | Meaning |
|---|---|
| `-u <url>` | Target URL to probe |
| `-status-code` | Print the HTTP response code (`200`, `302`, `403`, etc.) |
| `-title` | Extract the HTML `<title>` tag |
| `-tech-detect` | Fingerprint frameworks, CDNs, and server software |
| `-json` | Emit structured JSON so Penta updates your Asset Graph automatically |

## Scoped Example
```bash
httpx -u http://127.0.0.1:3000 -status-code -title -tech-detect -json
```

*Tip: Every request made in Penta's built-in terminal is routed through the workspace proxy so you can inspect the exact raw headers in the HTTP History pane.*
