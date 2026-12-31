# Penta

Security workbench and CLI for macOS, built with Rust and Weft.

## Install

Penta runs on macOS 13 or later on Apple silicon. It is not notarized by Apple, so macOS blocks a copy that a browser downloaded. A copy downloaded in Terminal opens right away:

```bash
curl -LO https://github.com/d41sys/penta/releases/latest/download/penta-desktop-macos-arm64.dmg
hdiutil attach penta-desktop-macos-arm64.dmg
ditto /Volumes/Penta/Penta.app /Applications/Penta.app
hdiutil detach /Volumes/Penta
```

To update, move the old Penta to the Trash first.

To use a browser instead, download the same file from the [latest release](https://github.com/d41sys/penta/releases/latest), open it, and copy Penta to Applications. The first time:

1. Open Penta. macOS says that it cannot check the app. Close that message.
2. Open **System Settings › Privacy & Security**, scroll down to **Security**, and choose **Open Anyway**.
3. Confirm with **Open**.

After that Penta opens like any other app.

The app comes with the command line. To get only `penta-cli`, download and unpack it in Terminal; macOS blocks a copy that was unpacked in Finder.

```bash
curl -LO https://github.com/d41sys/penta/releases/latest/download/penta-cli-macos-arm64.tar.gz
tar -xzf penta-cli-macos-arm64.tar.gz
./penta-cli version
```

Keep the `resources` folder beside `penta-cli`: it holds the bundled plugins.

## Quick Start

```bash
# Run Rust workspace tests
cargo test --workspace

# Run the command line tool, `penta-cli`
cargo run -p cli --bin penta-cli -- --help

# Run the desktop app in development
cargo run -p penta --bin penta
```

## Capture, intercept, and replay traffic

On first start Penta asks for a workspace: give a new one a name (it proposes a folder under `~/Penta`, which you can change), or open a folder you have.

1. Open **Intercept** or **HTTP History** and choose **Open browser**. Penta starts the proxy on `127.0.0.1:8788` if it is off, then opens Chrome, Chromium, Edge, or Brave with a separate profile. That browser already uses the proxy and trusts the Penta certificate, so you do not need to configure anything. Your normal browser profile is not touched.
2. Browse the target. Requests appear in **HTTP History**, including targets on `localhost`.
3. Turn **Intercept** on. Each paused request shows as raw HTTP. Edit the method, path, headers, or body, then choose **Forward**, **Drop**, or **Send to Repeater**.
4. In **Repeater**, edit the raw request and choose **Send** (Cmd+Enter). Every header, including cookies, is sent.

Scope (Settings) decides what Penta records and intercepts. Out-of-scope traffic passes through unchanged. An empty allowlist records everything. Hosts on the denylist and hosts blocked by asset rules are refused. That holds for the host a request is sent to and the one its `Host` header names, except in a tunnel that passes through unread, as out-of-scope HTTPS does: there Penta sees only the host connected to. Out-of-scope traffic is also refused when it would reach a private, loopback, link-local or cloud-metadata address (loopback is allowed when the loopback lab is on), so add an intranet or local target to the scope to browse it. If an upstream proxy or routing proxy rule is configured, out-of-scope traffic is refused instead of passed through. Scanners and other automated tools only send requests to in-scope hosts.

To use a different browser, set its HTTP proxy to `127.0.0.1:8788`. Then choose **CA certificate** and import that file as a trusted root. The certificate stays the same across restarts and workspaces. It is stored in `~/.penta/proxy-ca/`, which only your account can read. Treat its private key as a credential. If the stored files are damaged, Penta keeps them with a `.broken` suffix, creates a new CA and says so; you then have to trust the new certificate.

### Operating systems and browsers

| Operating system | Release builds | Tested in CI | Browsers that **Open browser** finds |
| --- | --- | --- | --- |
| macOS 13 or later, arm64 | Desktop app and CLI | Yes | Chrome for Testing, Chromium, Google Chrome, Chrome Canary, Microsoft Edge, Brave |

| Browser | Setup |
| --- | --- |
| The Chromium-based browsers above | None with **Open browser**: the proxy is set and the Penta CA is pinned for that launch |
| Firefox, Safari and others | By hand: set the HTTP proxy and import the CA certificate. Not tested |

Penta is released for macOS only. The code has parts for Linux and Windows, but nothing builds or tests them.

Chrome for Testing is found in the Playwright and Puppeteer download folders.

## Review a security posture snapshot

Open **Protect & Vault → Posture Review**. Choose **Load example** to see the JSON format, then replace the example with your own policy and evidence. You can also import a JSON file up to 256 KiB. Use field names and access decisions, not credentials or raw response bodies.

Choose **Review snapshot**. Each result shows the control, its evidence, and a verdict: **pass**, **fail**, or **not assessed**. Omit sections you have no evidence for. The reviewer works offline; it does not collect identity-provider events, inspect a live database, or probe endpoints. For PostgreSQL, supply effective grants, including inherited and `PUBLIC` privileges, rather than a list of direct grants.

## License & Authorized Use

Licensed under **Apache-2.0** (see [LICENSE](LICENSE)). Intended strictly for authorized security testing, research, and educational use.
