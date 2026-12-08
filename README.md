# Penta

Cross-OS (macOS · Windows · Linux) security workbench and CLI built with Rust and Tauri v2.

## Quick Start

```bash
# Run Rust workspace tests
cargo test --workspace

# Run the CLI
cargo run -p penta-cli -- --help

# Run the desktop app in development
cd apps/desktop && npm ci && npm run tauri:dev
```

## Capture, intercept, and replay traffic

1. Open **Intercept** and choose **Open browser**. Penta starts the proxy on `127.0.0.1:8788` if it is off, then opens Chrome, Chromium, Edge, or Brave with a separate profile. That browser already uses the proxy and trusts the Penta certificate, so you do not need to configure anything. Your normal browser profile is not touched.
2. Browse the target. Requests appear in **HTTP History**, including targets on `localhost`.
3. Turn **Intercept** on. Each paused request shows as raw HTTP. Edit the method, path, headers, or body, then choose **Forward**, **Drop**, or **Send to Repeater**.
4. In **Repeater**, edit the raw request and choose **Send** (Cmd+Enter). Every header, including cookies, is sent.

Scope (Settings) decides what Penta records and intercepts. Out-of-scope traffic passes through unchanged. An empty allowlist records everything. Hosts on the denylist and hosts blocked by asset rules are refused. If an upstream proxy is configured, out-of-scope traffic is refused instead of passed through. Scanners and other automated tools only send requests to in-scope hosts.

To use a different browser, set its HTTP proxy to `127.0.0.1:8788`. Then choose **CA certificate** and import that file as a trusted root. The certificate stays the same across restarts and workspaces. It is stored in `~/.penta/proxy-ca/`. Treat its private key as a credential.

## Review a security posture snapshot

Open **Protect & Vault → Posture Review**. Choose **Load example** to see the JSON format, then replace the example with your own policy and evidence. You can also import a JSON file up to 256 KiB. Use field names and access decisions, not credentials or raw response bodies.

Choose **Review snapshot**. Each result shows the control, its evidence, and a verdict: **pass**, **fail**, or **not assessed**. Omit sections you have no evidence for. The reviewer works offline; it does not collect identity-provider events, inspect a live database, or probe endpoints. For PostgreSQL, supply effective grants, including inherited and `PUBLIC` privileges, rather than a list of direct grants.

## License & Authorized Use

Licensed under **Apache-2.0** (see [LICENSE](LICENSE)). Intended strictly for authorized security testing, research, and educational use.
