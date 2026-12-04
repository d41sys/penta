# Plugin Guide: `httpx`

**Tier:** 1 (Single Go Binary · ~15 MB · No Docker needed)  
**Risk:** Passive (standard HTTP requests only)

## What is it?
`httpx` is a fast HTTP probing tool that checks whether a host serves a web application and automatically extracts status codes, page titles, server headers, and technology fingerprints (e.g., Express, Nginx, GraphQL).

## When should you use it?
- At the **start of a web engagement** to see what is actually alive and what tech stack it runs.
- After discovering new subdomains or ports to filter live web apps from dead hosts.

## Useful Flags to Learn
| Flag | Meaning |
|---|---|
| `-u <url>` | Target URL to probe |
| `-status-code` | Print the HTTP response code (`200`, `302`, `403`, etc.) |
| `-title` | Extract the HTML `<title>` tag |
| `-tech-detect` | Fingerprint frameworks, CDNs, and server software |
| `-json` | Emit structured JSON so Penta updates your Asset Graph automatically |

## Try It Yourself (Safe Local Lab)
```bash
httpx -u http://127.0.0.1:3000 -status-code -title -tech-detect
```
*Tip: Every request made in Penta's built-in terminal is routed through the workspace proxy so you can inspect the exact raw headers in the Traffic pane.*
