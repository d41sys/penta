# Plugin Guide: `playwright`

**Tier:** 2 (Hardened Ephemeral OCI Container · Zero-Bloat JIT · App & Web Suite)  
**Risk:** Active (gated by `ScopePolicy` and blocked automatically under `passive_only_lock`)

## What It Does
`playwright` launches an isolated Chromium browser session set to use Penta's built-in MITM proxy, with an ephemeral user profile (`--user-data-dir`) and a strict SubjectPublicKeyInfo (SPKI) certificate pin (`--ignore-certificate-errors-spki-list`) scoped solely to the active workspace CA. Chromium and Playwright binaries are never bundled in core Penta; this plugin is fetched on demand in a rootless, read-only container.

## Limits
Penta runs this container with networking off, because a container cannot reach the Penta proxy on this machine. A browser started from Penta therefore loads no page, and nothing arrives in HTTP History. The uses below need the command run outside Penta's container, with the proxy address of your machine.

## When to Use
- Auditing JavaScript-heavy single-page applications (React, Next.js, Vue, Angular) where static crawlers miss dynamic client-side routes, OAuth/OIDC redirects, or authenticated XHR/Fetch calls.
- Capturing browser traffic cleanly into Penta's HTTP History and `AssetGraph` without modifying your host OS browser profile or system trust store.
- Pairing with Penta's offline mobile intercept setup wizard to compare desktop SPA flows against Android and iOS clients.

## Common Flags
| Flag | Meaning |
|---|---|
| `--proxy-server=<url>` | Route all Chromium HTTP/HTTPS/WebSocket traffic through Penta's local MITM proxy |
| `--ignore-certificate-errors-spki-list=<pin>` | Trust only certificates signed by the workspace CA SPKI SHA-256 pin (never disables TLS validation globally) |
| `--user-data-dir=<path>` | Isolate cookies, local storage, and cache inside an ephemeral per-session profile directory |
| `--headless=new` | Run headless Chromium for automated SPA route and API discovery |
| `--disable-background-networking` | Suppress browser background telemetry and update traffic from polluting HTTP History |

## Scoped Example
```bash
/ms-playwright/chromium-1155/chrome-linux/chrome --no-sandbox \
  --proxy-server=http://127.0.0.1:8788 \
  --ignore-certificate-errors-spki-list=<workspace-ca-spki-sha256-base64> \
  --user-data-dir=/tmp/penta-pw-profile \
  --no-first-run \
  --no-default-browser-check \
  --disable-background-networking \
  http://127.0.0.1:3000/
```

*Tip: Use Penta's offline mobile intercept wizard (`penta_plugins::mobile_wizard`) to export the public workspace CA certificate, Android `network_security_config.xml`, and iOS `.mobileconfig` profile without ever touching CA private key material.*
