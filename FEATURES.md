# Features

Penta is a security workbench for macOS, Windows and Linux, written in Rust. It has a desktop app drawn with the Weft UI framework, a command line, a session daemon, and a scoped intercepting proxy at the center. Network, file and shell access go through one policy crate, `crates/policy`. It is licensed Apache-2.0 and meant for authorized security testing, research and teaching ([`LICENSE`](LICENSE)).

This page lists what Penta does, with a pointer to the code that backs each claim. How to build and check the repo is in [`AGENTS.md`](AGENTS.md); crate boundaries are in [`CONTRIBUTING.md`](CONTRIBUTING.md). What changed on this branch is in [`CHANGELOG.md`](CHANGELOG.md). The version is `0.1.0`.

## Contents

- [At a glance](#at-a-glance)
- [The proxy](#the-proxy)
- [Scope and policy](#scope-and-policy)
- [Protect and vault](#protect-and-vault)
- [Workflows and the regression bench](#workflows-and-the-regression-bench)
- [Findings and issues](#findings-and-issues)
- [Agent and mentor](#agent-and-mentor)
- [Code review](#code-review)
- [Reverse engineering and dynamic analysis](#reverse-engineering-and-dynamic-analysis)
- [Blue team and crypto](#blue-team-and-crypto)
- [GRC and privacy](#grc-and-privacy)
- [Plugins and the registry](#plugins-and-the-registry)
- [Terminal and PTY](#terminal-and-pty)
- [The desktop shell](#the-desktop-shell)
- [The command line](#the-command-line)
- [The daemon](#the-daemon)
- [The web site](#the-web-site)
- [Engineering](#engineering)
  - [Tests and the gate](#tests-and-the-gate)
  - [Crate layers](#crate-layers)

## At a glance

| Area | What it does | Code |
| --- | --- | --- |
| Proxy | Records, pauses, edits and replays HTTP, HTTPS, WebSocket and SOCKS5 traffic | [`crates/proxy`](crates/proxy/src/lib.rs) |
| Scope and policy | One fail-closed gate for every network, file and shell action | [`crates/policy`](crates/policy/src/lib.rs) |
| Protect and vault | Encrypted secret vault, secret and PII scanner, honeytokens, private CA | [`crates/protect`](crates/protect/src/lib.rs) |
| Workflows | Checkpointed DAG workflows and a deterministic regression bench | [`crates/workflow`](crates/workflow/src/lib.rs) |
| Findings | Findings with evidence, retest, SLA dates and report export | [`apps/desktop/src/panes/findings`](apps/desktop/src/panes/findings/mod.rs) |
| Agent | Chat with a model or an ACP agent, behind approval rules and a proof gate | [`crates/agent`](crates/agent/src/lib.rs) |
| Code review | Folder or git-range review with taint rules and SARIF | [`apps/desktop/src/panes/code_review`](apps/desktop/src/panes/code_review/mod.rs) |
| Reverse engineering | Static triage of ELF, PE, Mach-O, WebAssembly and DEX | [`crates/domain/src/static_re.rs`](crates/domain/src/static_re.rs) |
| Blue team | TLS assessment, crypto inventory, detection rules, incident tabletop | [`apps/desktop/src/panes/blue_crypto`](apps/desktop/src/panes/blue_crypto/mod.rs) |
| GRC and privacy | Control tracking, data inventory and DSAR deadlines | [`apps/desktop/src/panes/policy_grc`](apps/desktop/src/panes/policy_grc/mod.rs) |
| Plugins | 36 plugin bundles with a signed registry | [`registry/registry.json`](registry/registry.json) |
| Terminal | Real shells whose commands are checked before they run | [`crates/pty`](crates/pty/src/lib.rs) |
| Desktop | 37 panes in tabs, splits and docks, with a palette and themes | [`apps/desktop/src/panes/mod.rs`](apps/desktop/src/panes/mod.rs) |
| CLI | Headless workspace, proxy, export, gate and MCP commands | [`apps/cli/src/main.rs`](apps/cli/src/main.rs) |
| Daemon | Keeps sessions alive across window restarts | [`apps/daemon/src/main.rs`](apps/daemon/src/main.rs) |
| Web | The marketing site with a whitelist form | [`apps/web`](apps/web/package.json) |
| Engineering | `just check`, nextest, a layout lint, script goldens, a layer checker | [`justfile`](justfile) |

## The proxy

The proxy is the crate [`crates/proxy`](crates/proxy/src/lib.rs). It records into the workspace store (SQLite, BLAKE3 blobs, full-text search) from [`crates/domain`](crates/domain/src/store.rs).

- **Capture and history.** Each exchange is recorded and listed in HTTP History with a search field, a filter panel and a request and response pair ([`apps/desktop/src/panes/history/mod.rs`](apps/desktop/src/panes/history/mod.rs)). Analytics & Logs shows the same table for every tool's traffic ([`apps/desktop/src/panes/logger.rs`](apps/desktop/src/panes/logger.rs)).
- **A browser that is already set up.** Open browser starts a Chrome, Chromium, Edge or Brave profile of its own that uses the proxy and pins the Penta CA. Your normal profile is not touched ([`apps/desktop/src/shell/browser.rs`](apps/desktop/src/shell/browser.rs)).
- **Intercept.** Requests and responses are held on independent switches. An ordered rule list decides what pauses. You edit the raw message, then forward, drop or send it to Repeater. WebSocket frames are held in the same queue ([`crates/proxy/src/intercept.rs`](crates/proxy/src/intercept.rs), [`apps/desktop/src/panes/intercept/mod.rs`](apps/desktop/src/panes/intercept/mod.rs)).
- **Repeater.** Raw requests in tabs, each with its own send history. Content-Length follows the body unless you turn that off. Every send is scope-checked ([`apps/desktop/src/panes/repeater/mod.rs`](apps/desktop/src/panes/repeater/mod.rs), [`crates/proxy/src/replay.rs`](crates/proxy/src/replay.rs)).
- **Intruder.** Positions, payload sets, a request engine and results, under the scope policy and the egress pacer, with 429 and 503 backoff. It flags responses by status and body-length change ([`crates/proxy/src/intruder.rs`](crates/proxy/src/intruder.rs), [`apps/desktop/src/panes/intruder.rs`](apps/desktop/src/panes/intruder.rs)).
- **Match and replace.** Compiled rules rewrite HTTP messages and WebSocket frames. Values can use `{{timestamp}}`, `{{uuid}}`, `{{random}}` and workspace variables, and each exchange keeps an execution trace ([`crates/proxy/src/rewrite.rs`](crates/proxy/src/rewrite.rs), [`apps/desktop/src/panes/match_replace/mod.rs`](apps/desktop/src/panes/match_replace/mod.rs)).
- **TLS.** One CA, kept in `~/.penta/proxy-ca/` and shared by every workspace, mints a leaf certificate per host. Its folder and key are owner-only, updates are locked and atomic, and a damaged or mismatched pair is replaced with a notice ([`crates/proxy/src/ca_store.rs`](crates/proxy/src/ca_store.rs); test: [`crates/proxy/tests/it/ca_store.rs`](crates/proxy/tests/it/ca_store.rs)). The proxy imports mTLS client certificates (PEM and PKCS#12) ([`crates/proxy/src/ca.rs`](crates/proxy/src/ca.rs)). Upstream certificates that fail verification are accepted and the reason is recorded; strict checking is opt-in ([`crates/proxy/src/upstream_tls.rs`](crates/proxy/src/upstream_tls.rs)). Browser TLS fingerprint profiles set the ClientHello, cipher suites and matching headers ([`crates/proxy/src/tls_profile.rs`](crates/proxy/src/tls_profile.rs)). Chosen hosts can be relayed without decryption ([`crates/proxy/src/routing.rs`](crates/proxy/src/routing.rs)).
- **Egress safety.** The proxy, replay, scans and `verify_poc` resolve targets and upstream proxies once and check the addresses. A direct connection goes only to a checked address; an upstream proxy resolves the target's name again. The connection to the model provider and the pages the headless browser crawl loads are not covered. Out-of-scope pass-through refuses denied hosts, asset-rule blocks and private or metadata addresses. A `Retry-After` on a 429 or 503 (seconds or date, at most one minute) holds back later paced requests to that host ([`crates/policy/src/dns_pin.rs`](crates/policy/src/dns_pin.rs), [`crates/policy/src/pace.rs`](crates/policy/src/pace.rs); tests: [`crates/proxy/tests/it/upstream_pinning.rs`](crates/proxy/tests/it/upstream_pinning.rs), [`crates/policy/tests/it/retry_after.rs`](crates/policy/tests/it/retry_after.rs)).
- **HTTP/2.** A decrypted client connection is served as HTTP/1.1 or HTTP/2, as the client chose. Upstream HTTPS is offered `h2` and `http/1.1`. HTTP/2 extended CONNECT is not offered ([`crates/proxy/src/lib.rs`](crates/proxy/src/lib.rs); test: [`crates/proxy/tests/it/http2_invisible.rs`](crates/proxy/tests/it/http2_invisible.rs)).
- **WebSockets.** A RFC 6455 frame parser with size bounds, a frame-level relay that records, rewrites and holds frames, and a workbench with a live repeater and passive checks (cross-site hijacking among them) ([`crates/proxy/src/websocket.rs`](crates/proxy/src/websocket.rs), [`crates/proxy/src/ws_workbench.rs`](crates/proxy/src/ws_workbench.rs), [`apps/desktop/src/panes/websockets.rs`](apps/desktop/src/panes/websockets.rs)).
- **SOCKS5.** An opt-in loopback SOCKS5 CONNECT listener that goes through the same scope and DNS pin ([`crates/proxy/src/socks5.rs`](crates/proxy/src/socks5.rs)).
- **Session rules.** Ordered rules keep replayed requests logged in: add cookies seen in traffic, set headers, and run a login macro when a session check fails ([`crates/proxy/src/session_rules.rs`](crates/proxy/src/session_rules.rs), [`apps/desktop/src/panes/sessions.rs`](apps/desktop/src/panes/sessions.rs)).
- **Scanners.** Passive checks on captured traffic, an active audit that probes recorded requests, a crawler, content discovery, API scans from OpenAPI and GraphQL, a headless-browser crawl, hidden-parameter discovery, request smuggling probes, race bursts and JWT attacks ([`crates/proxy/src/passive.rs`](crates/proxy/src/passive.rs), [`crates/proxy/src/active.rs`](crates/proxy/src/active.rs), [`crates/proxy/src/crawler.rs`](crates/proxy/src/crawler.rs), [`crates/proxy/src/api_scan.rs`](crates/proxy/src/api_scan.rs), [`crates/proxy/src/browser.rs`](crates/proxy/src/browser.rs), [`crates/proxy/src/param_miner.rs`](crates/proxy/src/param_miner.rs), [`crates/proxy/src/desync.rs`](crates/proxy/src/desync.rs), [`crates/proxy/src/race.rs`](crates/proxy/src/race.rs), [`crates/proxy/src/jwt_attack.rs`](crates/proxy/src/jwt_attack.rs)). They share the Scans pane ([`apps/desktop/src/panes/scans.rs`](apps/desktop/src/panes/scans.rs)).
- **Out-of-band.** HTTP, DNS and SMTP callback catchers with unique payload ids, on loopback unless you opt in ([`crates/proxy/src/oast.rs`](crates/proxy/src/oast.rs), [`crates/proxy/src/oast_dns.rs`](crates/proxy/src/oast_dns.rs), [`crates/proxy/src/oast_smtp.rs`](crates/proxy/src/oast_smtp.rs), [`apps/desktop/src/panes/collaborator.rs`](apps/desktop/src/panes/collaborator.rs)).
- **Smaller tools.** Decoder chains and a JWT inspector, Comparer (word, line, byte), Sequencer (Shannon and FIPS 140-2 tests on tokens), Organizer collections, Site Map, an authorization matrix, CSRF and clickjacking PoC pages, request code snippets ([`crates/proxy/src/decoder.rs`](crates/proxy/src/decoder.rs), [`crates/proxy/src/comparer.rs`](crates/proxy/src/comparer.rs), [`crates/proxy/src/sequencer.rs`](crates/proxy/src/sequencer.rs), [`apps/desktop/src/panes/organizer.rs`](apps/desktop/src/panes/organizer.rs), [`apps/desktop/src/panes/sitemap.rs`](apps/desktop/src/panes/sitemap.rs), [`crates/proxy/src/authz.rs`](crates/proxy/src/authz.rs), [`apps/desktop/src/panes/poc.rs`](apps/desktop/src/panes/poc.rs), [`crates/proxy/src/codegen.rs`](crates/proxy/src/codegen.rs)).
- **HAR in and out.** W3C HAR 1.2 export ([`crates/domain/src/har.rs`](crates/domain/src/har.rs)) and a streamed import with limits on file size, entry count, body size, headers and parameters a message and compressed expansion, where one bad entry is listed and skipped and importing a file again adds nothing ([`crates/domain/src/import/har.rs`](crates/domain/src/import/har.rs); test: [`crates/domain/tests/it/traffic_import.rs`](crates/domain/tests/it/traffic_import.rs)).
- **Burp import.** Burp's XML history export, with the same limits. The DTD Burp writes is skipped: one `<!DOCTYPE items>` of at most 16 KiB that only declares elements and attributes; any other DTD refuses the file, and no entity is expanded ([`crates/domain/src/import/burp.rs`](crates/domain/src/import/burp.rs), [`dtd.rs`](crates/domain/src/import/dtd.rs)). Burp scope rules (project-options JSON) are shown and added only on confirmation; an imported exclude refuses at least what Burp's did and an include allows at most what Burp's did, and the CLI and MCP only ever narrow `penta.yaml` with a saved scope ([`crates/policy/src/burp_scope.rs`](crates/policy/src/burp_scope.rs)). Both work from History and Scope in the app and from `import-burp`.

## Scope and policy

[`crates/policy`](crates/policy/src/lib.rs) is the choke point. Rules in [`AGENTS.md`](AGENTS.md) say no second path goes around it.

- **Scope.** An allowlist and denylist, include and exclude rules, a passive-only lock, and an address guard for loopback and private ranges. It fails closed ([`crates/policy/src/scope.rs`](crates/policy/src/scope.rs)). The Scope pane edits the same policy and has a URL tester that says what decided ([`apps/desktop/src/panes/scope.rs`](apps/desktop/src/panes/scope.rs)).
- **DNS pin.** Names are resolved at dial time and the address is pinned, against DNS rebinding and SSRF. Redirect hops are bounded ([`crates/policy/src/dns_pin.rs`](crates/policy/src/dns_pin.rs)).
- **Shell AST.** Every shell command is parsed with `brush-parser`. Pipelines, subshells, `env`, `sudo`, `xargs`, `sh -c` and `find -exec` wrappers are inspected ([`crates/policy/src/shell_ast.rs`](crates/policy/src/shell_ast.rs)).
- **Egress pacing.** A per-host token bucket with noise profiles `off`, `quiet`, `balanced` and `aggressive`, and a circuit breaker on distress ([`crates/policy/src/pace.rs`](crates/policy/src/pace.rs)). A reopened workspace paces with its saved profile ([`apps/desktop/src/host.rs`](apps/desktop/src/host.rs)).
- **Filesystem confinement.** Workspace reads and writes use capability-based roots that refuse symlink and traversal escapes ([`crates/policy/src/fs_root.rs`](crates/policy/src/fs_root.rs)).
- **Approval rules.** Saved command rules (string, regex, argv prefix) with a denylist that "always allow" cannot override. A risk score and per-host mutation leases are in [`crates/policy/src/risk.rs`](crates/policy/src/risk.rs). Terminal commands, plugin commands, custom tools, agent tool calls and ACP permission requests all pass the gate. A command scored high risk asks whatever a saved rule allows. "Always allow" saves a scope (who, resource, action) for one chat, shown on the card: an HTTP origin with the method class and stored credentials, a resolved file read or written, the first words of a shell command, or renames or comments in one reverse engineering project; a call whose effect cannot be read off its arguments does not offer it ([`crates/policy/src/approval_scope.rs`](crates/policy/src/approval_scope.rs), [`apps/desktop/src/panes/agent/grants.rs`](apps/desktop/src/panes/agent/grants.rs)) ([`crates/policy/src/approval_rules.rs`](crates/policy/src/approval_rules.rs), [`apps/desktop/src/backend/approval_gate.rs`](apps/desktop/src/backend/approval_gate.rs)).
- **Sandbox.** Untrusted plugin binaries run with a cleared environment, under macOS Seatbelt or Linux `bwrap`, with timeouts and output caps ([`crates/policy/src/sandbox.rs`](crates/policy/src/sandbox.rs)). Where neither exists (Windows, or Linux without `bwrap`), a command that needs the OS sandbox is refused: Git plugin installs, custom command tools, Tier 1 binaries, host plugins and Code Review's Opengrep scan. Plugins that run in a container still run, and so do bench lifecycle steps: the Docker client runs without the OS sandbox, which would hide the daemon's socket, and the containers are the isolation. A host plugin that declares it needs Docker also runs without an OS sandbox, on every platform, and is refused if it asks for no network ([`crates/plugins/src/runner.rs`](crates/plugins/src/runner.rs)).

  | Confinement | macOS Seatbelt | Linux `bwrap` | Restricted subprocess |
  |---|---|---|---|
  | Writes only in the working and temporary folders | yes | yes | no |
  | Credential files and Penta's data unreadable | yes | yes | no |
  | No network | yes | yes | no |
  | Network to the proxy port only | yes | no | no |
- **Nonce framing.** Untrusted target and tool output is framed with a per-run random nonce before a model sees it ([`crates/policy/src/nonce.rs`](crates/policy/src/nonce.rs)).
- **Signing.** Ed25519 signing for plugin registries, evidence receipts and time-windowed scopes ([`crates/policy/src/signing.rs`](crates/policy/src/signing.rs)).
- **Remote hosts.** SSH host profiles are checked before any connection: no option injection, no cloud metadata addresses, jump hosts evaluated ([`crates/policy/src/host_policy.rs`](crates/policy/src/host_policy.rs)). The transport pins host keys on first use and refuses a mismatch ([`crates/remote/src/lib.rs`](crates/remote/src/lib.rs)).

## Protect and vault

[`crates/protect`](crates/protect/src/lib.rs), drawn in the Protect & Vault pane ([`apps/desktop/src/panes/protect/mod.rs`](apps/desktop/src/panes/protect/mod.rs)).

- **Vault.** An AES-256-GCM secret vault with versions, rollback, environment and path scoping, and access bundles ([`crates/protect/src/vault.rs`](crates/protect/src/vault.rs), [`apps/desktop/src/panes/protect/vault/mod.rs`](apps/desktop/src/panes/protect/vault/mod.rs)). The master key can be sealed in the OS keychain, or in an encrypted key file on a headless machine ([`crates/protect/src/keychain.rs`](crates/protect/src/keychain.rs)).
- **Agent vault proxy.** Agents and plugins get opaque `{{vault:env/name}}` handles. The secret is unsealed only at the network boundary for the allowed host, method and path, and echoes are scrubbed from the response ([`crates/protect/src/agent_vault.rs`](crates/protect/src/agent_vault.rs)).
- **One vault for role credentials.** The test-account credentials of the agent, `verify_poc` and the authorization matrix are sealed in the same vault broker. A handle names one credential: it is random, changing or removing the credential retires it, and it is filled in only as the header it was stored for, on a request the scope allows. A saved authorization identity is spent only by the matrix and by your own replays, never by a request an agent writes; the identities themselves stay as you typed them in the workspace file and are turned into handles when used. Repeater, Retest and the matrix resend a recorded handle as the credential it named; every other send Penta makes, and any send after the app restarted, refuses it and nothing goes on the wire. The desktop proxy listener has no vault, so a handle that a client types into a request through it is forwarded as plain text. With Penta's own proxy running, `verify_poc` with a role connects directly and records the exchange in History with the handle; with an external proxy, or while Penta's proxy forwards to an upstream one, it refuses. An identity or role value that contains `{{vault:` is refused when entered ([`crates/protect/src/agent_vault.rs`](crates/protect/src/agent_vault.rs), [`apps/desktop/src/panes/authz.rs`](apps/desktop/src/panes/authz.rs)).
- **What a model sees (safe mode).** Tool results, tool errors and earlier conversation are scrubbed before they enter a prompt, and tool output is framed as untrusted data. Exports are masked the same way. Gone are echoes of vault secrets (as sent, URL-encoded once or twice, Base64, JSON-escaped and hex), private keys, recognised token formats, and what is written where a credential belongs: a credential header to the end of its line, a `password`, `client_secret`, `access_token`, `token` or `secret` member of JSON whole (also escaped inside a string), every cookie value, header pairs, `name=value` fields up to the next space (or `&` in a form), bearer tokens and database URIs with a password. Safe mode hides too much rather than too little: prose such as `Set-Cookie: missing Secure` is masked too, and a command quoted in such text may lose its tail. Cookie names, cookie attributes, the authentication scheme and `{{vault:…}}` handles stay ([`crates/protect/src/mask.rs`](crates/protect/src/mask.rs)).
- **What stays readable (readable mode).** A code review request, the approval card of an external agent with its audit entry, and the command and tool input in that agent's chat transcript mask only vault secrets and recognised token formats, each by its own characters, so source code and commands are read as written; a password or an opaque header value written in them is not masked. Of a database URI only the password is masked (not one holding shell characters), of an Azure SAS URL the signatures and of a GCP service account the key id ([`crates/protect/src/scanner.rs`](crates/protect/src/scanner.rs)).
- **Fail-closed responses.** When a secret was injected and the response cannot be decoded to its last byte (including stacked or unknown encodings), a placeholder and the reason are stored instead of the body ([`crates/proxy/src/lib.rs`](crates/proxy/src/lib.rs)).
- **Secret and PII scanner.** Three stages: pattern, entropy and Luhn detectors; false-positive filtering; hashed fingerprints with masked previews. Reports go through a redaction gate ([`crates/protect/src/scanner.rs`](crates/protect/src/scanner.rs), [`apps/desktop/src/panes/protect/secrets.rs`](apps/desktop/src/panes/protect/secrets.rs)).
- **Honeytokens.** Canary credentials wired to callback URLs ([`crates/protect/src/honeytokens.rs`](crates/protect/src/honeytokens.rs), [`apps/desktop/src/panes/protect/honeytokens.rs`](apps/desktop/src/panes/protect/honeytokens.rs)).
- **Private CA and KMS.** A local CA issues typed certificates and signs CRLs. A local KMS does envelope encryption with key rotation and Ed25519 signing ([`crates/protect/src/pki.rs`](crates/protect/src/pki.rs), [`crates/protect/src/kms.rs`](crates/protect/src/kms.rs)).
- **Leases and sweeps.** Short-lived secret leases, machine identities, a lease sweeper, and a blast-radius map of where a secret reaches ([`crates/protect/src/pam.rs`](crates/protect/src/pam.rs), [`crates/protect/src/sweeper.rs`](crates/protect/src/sweeper.rs), [`crates/protect/src/topology.rs`](crates/protect/src/topology.rs)).
- **Posture review.** Offline review of a JSON snapshot of policy and evidence. Each control gets pass, fail or not assessed ([`apps/desktop/src/panes/protect/posture.rs`](apps/desktop/src/panes/protect/posture.rs), [`README.md`](README.md)).
- **Incidents and remediation.** A triage queue with IOCs and a timeline, and a remediation library ([`apps/desktop/src/panes/protect/incidents.rs`](apps/desktop/src/panes/protect/incidents.rs), [`apps/desktop/src/panes/protect/remediation.rs`](apps/desktop/src/panes/protect/remediation.rs)).

## Workflows and the regression bench

[`crates/workflow`](crates/workflow/src/lib.rs); desktop pane [`apps/desktop/src/panes/workflows/mod.rs`](apps/desktop/src/panes/workflows/mod.rs).

- **DAG workflows.** Steps run in topological order with checkpoints you can pause and resume. A hard passive-only lock is enforced, and cleanup hooks run on block, pause or failure ([`crates/workflow/src/engine.rs`](crates/workflow/src/engine.rs)). Built-in workflows are listed in [`crates/workflow/src/catalog.rs`](crates/workflow/src/catalog.rs).
- **White-box to black-box.** Routes are extracted from source for common web frameworks and mapped to captured traffic. Variant rules are generated from confirmed findings ([`crates/workflow/src/variant.rs`](crates/workflow/src/variant.rs)).
- **Recon diff.** Two recon snapshots are compared for new hosts, status flips, changed script hashes and port changes ([`crates/workflow/src/diff.rs`](crates/workflow/src/diff.rs)).
- **Context control.** Tool output is archived, scrubbed and cut to a bounded, nonce-framed summary before a model sees it ([`crates/workflow/src/distiller.rs`](crates/workflow/src/distiller.rs)).
- **Threat models.** A STRIDE and MITRE ATLAS checklist with a data-flow diagram from a structured description ([`crates/workflow/src/stride.rs`](crates/workflow/src/stride.rs)).
- **Regression bench.** Labeled corpora give precision, recall and F1, and runs are compared with stored baselines ([`crates/workflow/src/bench.rs`](crates/workflow/src/bench.rs), [`apps/desktop/src/panes/workflows/regression`](apps/desktop/src/panes/workflows/regression)).
- **Bench and Eval.** Imports cases from XBOW, NYU CTF, Cybench, InterCode, Inspect tasks and `bench-manifest/v1` files, runs the agent loop against them and compares runs ([`apps/desktop/src/panes/bench/mod.rs`](apps/desktop/src/panes/bench/mod.rs), [`crates/workflow/src/eval_inspect.rs`](crates/workflow/src/eval_inspect.rs)).

## Findings and issues

- **Findings.** Lanes for candidate, exploited and not exploitable; one-click HTTP retest with a verdict history; remediation due dates and time to fix; passive alerts you can promote; a coverage ledger ([`apps/desktop/src/panes/findings/mod.rs`](apps/desktop/src/panes/findings/mod.rs)).
- **Reports.** Export to HTML, PDF, Markdown, JSON, CSV, SARIF and an attestation report, with secrets redacted by default ([`apps/desktop/src/panes/findings/mod.rs`](apps/desktop/src/panes/findings/mod.rs), [`crates/domain/src/export.rs`](crates/domain/src/export.rs)). The PDF embeds Noto Sans and Noto Sans Mono: Latin with Vietnamese, Greek and Cyrillic are drawn; CJK, Arabic, emoji and invisible characters are drawn as boxes that still copy as themselves ([`crates/domain/src/export/pdf/font.rs`](crates/domain/src/export/pdf/font.rs); test: [`crates/domain/tests/it/pdf_report.rs`](crates/domain/tests/it/pdf_report.rs)). The CLI makes the PDF and the attestation report through the same code ([`crates/domain/src/export/report.rs`](crates/domain/src/export/report.rs)).
- **Screenshots on findings.** A PNG or JPEG is attached to a finding in the desktop, masked by dragging on the picture or with the keyboard (fitted or at actual size with scrolling, with undo of the last mask change), and given a caption and a description ([`apps/desktop/src/panes/findings/screenshots.rs`](apps/desktop/src/panes/findings/screenshots.rs)). HTML, Markdown and PDF reports carry it, from the desktop and `penta export`: always a new PNG made from the decoded pixels, turned upright, with every masked area black and no metadata or byte of the attached file, also under `--no-redact` ([`crates/protect/src/screenshot.rs`](crates/protect/src/screenshot.rs)). Masks on a JPEG grow to its coding blocks. A screenshot that cannot be decoded whole stops the export and is named. A Markdown report links PNG files in `<name>.assets` beside it, so it needs a file (`--out`). JSON, CSV, SARIF, HAR and the attestation report carry no screenshots, and no agent or MCP tool reads one. **The workspace and its archives keep the file as attached, unmasked** ([`crates/domain/src/store/attachments.rs`](crates/domain/src/store/attachments.rs); test: [`crates/protect/tests/it/screenshots.rs`](crates/protect/tests/it/screenshots.rs)).
- **CVSS 4.0.** A finding stores metrics. The vector, score and severity are computed, never typed in ([`crates/domain/src/cvss4.rs`](crates/domain/src/cvss4.rs)).
- **Issues.** The catalogue of every issue Penta can raise, with description, remediation and references, and the findings grouped under each ([`apps/desktop/src/panes/issues.rs`](apps/desktop/src/panes/issues.rs), [`crates/proxy/src/issue_defs.rs`](crates/proxy/src/issue_defs.rs)).
- **Attack graph.** Two graphs, one of what exists and one of what was tried and why, with hypotheses that need a close reason and ingestion from nmap, nuclei, httpx, ffuf, SARIF and others ([`crates/domain/src/graph.rs`](crates/domain/src/graph.rs), [`apps/desktop/src/panes/graph/mod.rs`](apps/desktop/src/panes/graph/mod.rs)).
- **Analytics.** A dashboard of severity, the remediation trend, model usage and a merged log ([`apps/desktop/src/panes/dashboard.rs`](apps/desktop/src/panes/dashboard.rs)).

## Agent and mentor

[`crates/agent`](crates/agent/src/lib.rs); desktop pane [`apps/desktop/src/panes/agent.rs`](apps/desktop/src/panes/agent.rs).

- **One chat, four modes.** Ask, Plan, Act and Mentor. The model or ACP agent, reasoning effort and approval mode are set in the composer. `/btw` opens a side thread ([`apps/desktop/src/panes/agent.rs`](apps/desktop/src/panes/agent.rs)).
- **Own agent loop.** A multi-turn tool-calling loop with Anthropic and OpenAI-compatible adapters, scoped and paced tools, context compaction, and recorded turns that replay offline ([`crates/agent/src/autonomous.rs`](crates/agent/src/autonomous.rs), [`crates/agent/src/compaction.rs`](crates/agent/src/compaction.rs)).
- **ACP agents.** External agents (omp, Claude Code, Codex, Copilot, Gemini or a custom adapter) run over stdio JSON-RPC. What they ask to run is gated by scope and approval rules, and the card shows the request's arguments with credentials masked. A turn that stays silent for 15 minutes is cancelled, and a chat continues its earlier session when the agent supports loading one ([`crates/agent/src/acp_client.rs`](crates/agent/src/acp_client.rs), [`apps/desktop/src/panes/agent/acp.rs`](apps/desktop/src/panes/agent/acp.rs)).
- **Proof gate.** A finding is confirmed only by a PoC the harness runs: the attack satisfies an oracle, the control does not, and a fresh replay satisfies it again. The proof level is derived, never supplied ([`crates/agent/src/verifier.rs`](crates/agent/src/verifier.rs), [`crates/agent/src/proof_gate.rs`](crates/agent/src/proof_gate.rs)). For XSS, a `script_executed` oracle loads each response in a headless browser that reaches no network. The attack's payload calls `{{xss_marker}}()`, which each request replaces with a fresh name, and the oracle holds only when script in the site's own origin called it. Only the response's own HTML runs, under its Content-Security-Policy, at the response's own address (an `http` page is not upgraded). A page still loading or busy after 10 seconds gets the browser killed. A flood of page events cannot turn into a "not proven", and the crawl says when it lost some. Neither this browser nor the crawl's saves downloads or uses the operator's keychain ([`crates/proxy/src/browser.rs`](crates/proxy/src/browser.rs) `OfflineRenderer`; tests: [`crates/proxy/tests/it/offline_render.rs`](crates/proxy/tests/it/offline_render.rs)).
- **Plugins as agent tools.** With plugins installed, the loop offers `list_plugins` and `describe_plugin` (the guide and each action's parameters and risk), and in Act mode `run_plugin_action` for tier 2 and 3 plugins, only in runs with an approval step (the desktop Agent pane). A run follows the pane's approval mode (Auto runs it without asking, as for any tool), then the passive lock and the scope check of its targets. An intrusive action is refused, and stopping the agent stops the run, killing its container ([`crates/plugins/src/actions.rs`](crates/plugins/src/actions.rs), [`crates/agent/src/autonomous.rs`](crates/agent/src/autonomous.rs)).
- **Guardrails.** A run is warned, then stopped, when it repeats calls without getting a different result, or (Act mode) goes on without recording anything or seeing anything new ([`crates/agent/src/guardrails.rs`](crates/agent/src/guardrails.rs)).
- **Spend limits.** A budget ledger reserves a request's upper-bound cost before it is sent and settles it from the reported usage, or an estimate when there is none. The desktop Bench pane caps cost and tokens per attempt and per run with it, and `penta bench run` per attempt only; the desktop and CLI agent have only the token limit ([`crates/agent/src/budget.rs`](crates/agent/src/budget.rs)).
- **Routing and branching.** Model roles for small and reasoning tasks, and `/fork` session branches ([`crates/agent/src/routing.rs`](crates/agent/src/routing.rs)).
- **Mentor.** Teaching cards grounded in OWASP ASVS and PTES, made from workspace events ([`crates/agent/src/mentor.rs`](crates/agent/src/mentor.rs), [`apps/desktop/src/panes/agent/mentor.rs`](apps/desktop/src/panes/agent/mentor.rs)).
- **Playbooks and knowledge.** Markdown playbooks (`SKILL.md`) and an offline knowledge base ([`crates/agent/src/skills.rs`](crates/agent/src/skills.rs), [`apps/desktop/src/panes/notes`](apps/desktop/src/panes/notes/mod.rs)).
- **MCP.** `penta mcp serve` exposes workspace tools on stdio, read-only ones plus policy-gated send, repeat and record tools; `re_load`, `re_rename` and `re_comment` pass the same authorization ([`crates/plugins/src/mcp.rs`](crates/plugins/src/mcp.rs)). As an MCP client, Penta calls a tool only on a server the operator approved, identified by its name and a digest of its command or URL, whose definition still matches the approved pin. Pins are kept per workspace across restarts, and a changed tool or server needs approval again ([`crates/plugins/src/admission.rs`](crates/plugins/src/admission.rs); tests: [`crates/plugins/tests/it/mcp_admission.rs`](crates/plugins/tests/it/mcp_admission.rs)).
- **Screening before loading.** MCP tool metadata and `SKILL.md` text with hidden directives, bidirectional or invisible Unicode, or reads of credential environment variables is blocked (the few single uses of invisible characters that writing and emoji need are let through, [`crates/plugins/src/invisible.rs`](crates/plugins/src/invisible.rs)) until the operator overrides it, and the override is recorded. A blocked playbook stays listed in the desktop, where it can be edited or allowed after a confirmation; the CLI has `penta skill blocked` and `penta skill allow <id>` ([`crates/plugins/src/admission.rs`](crates/plugins/src/admission.rs), [`apps/desktop/src/panes/notes/skills.rs`](apps/desktop/src/panes/notes/skills.rs)). An installed plugin's whole manifest (the command it runs included) and guide pass the same screening before the agent loop or `penta mcp serve` reads or runs it; `penta skill allow plugin:<id>` overrides until the plugin's manifest or guide changes ([`crates/plugins/src/actions.rs`](crates/plugins/src/actions.rs)).

## Code review

- **Review a folder or a git range.** Files are read through a confined reader or a hardened git runner and scanned with regex rules and tree-sitter taint for JavaScript, TypeScript and Python. Decisions are saved with the workspace ([`apps/desktop/src/panes/code_review/mod.rs`](apps/desktop/src/panes/code_review/mod.rs), [`crates/domain/src/code_review.rs`](crates/domain/src/code_review.rs)).
- **SARIF 2.1.0 in and out.** Opengrep or Semgrep run only when asked, in the sandbox, without network ([`apps/desktop/src/panes/code_review/opengrep.rs`](apps/desktop/src/panes/code_review/opengrep.rs)).
- **Hotspots, bug-bounty intake and a threat model** sit beside the findings ([`apps/desktop/src/panes/code_review/hotspots.rs`](apps/desktop/src/panes/code_review/hotspots.rs), [`apps/desktop/src/panes/code_review/intake.rs`](apps/desktop/src/panes/code_review/intake.rs)).
- **Project search and replace** across confined files, as a dry run unless applied ([`crates/domain/src/project_search.rs`](crates/domain/src/project_search.rs), CLI `search-files`).

## Reverse engineering and dynamic analysis

- **Static triage.** Bounds-checked parsers for ELF, PE, Mach-O (including fat), WebAssembly and DEX ([`crates/domain/src/static_re.rs`](crates/domain/src/static_re.rs)).
- **Reverse pane.** A file summary, a navigator and a listing, pseudo-C, hex and headers view. The file is read-only and never executed ([`apps/desktop/src/panes/reverse/mod.rs`](apps/desktop/src/panes/reverse/mod.rs)).
- **Disassembler workbench.** A supervisor for external disassembler workers (Ghidra, IDA Pro, Binary Ninja) speaking NDJSON, with a pure-Rust fallback, control-flow and call graphs, and a patch ledger ([`crates/re/src/lib.rs`](crates/re/src/lib.rs)).
- **Dynamic RE.** A capability table says what works without root or entitlements. The session builder writes the exact command for an installed tool and puts it at the Terminal prompt. Penta does not run or attach itself. Results come back as a table, with crash triage ([`apps/desktop/src/panes/dynamic_re/mod.rs`](apps/desktop/src/panes/dynamic_re/mod.rs)).
- **Protocols.** Load a pcap or pcapng, hex, base64, candump or BLE GATT text; infer the framing; replay or fuzz chosen messages ([`apps/desktop/src/panes/protocols/mod.rs`](apps/desktop/src/panes/protocols/mod.rs)).
- **Binary query in the CLI.** Paged `sections`, `strings` and `slice` reads with BLAKE3 slice proofs (CLI `re-query`).

## Blue team and crypto

The Crypto & Blue Ops pane ([`apps/desktop/src/panes/blue_crypto/mod.rs`](apps/desktop/src/panes/blue_crypto/mod.rs)).

- **TLS assessment.** Versions, cipher suites, key exchange groups, ALPN and the certificate chain of a host in scope. What rustls cannot offer is listed as not tested, never as absent ([`crates/proxy/src/tls_assess.rs`](crates/proxy/src/tls_assess.rs)).
- **Crypto inventory and CBOM.** Cryptographic assets from TLS results, traffic and code review, with weak-algorithm flags and a CycloneDX 1.6 bill of materials ([`crates/workflow/src/crypto_inventory.rs`](crates/workflow/src/crypto_inventory.rs)).
- **Protocol audits.** OAuth and OIDC checks, SAML assertion inspection and nonce reuse detection ([`crates/proxy/src/crypto_audit.rs`](crates/proxy/src/crypto_audit.rs)).
- **Detection rules.** YARA, Sigma and Falco rules tested locally on fixtures, and Sigma rules run over captured traffic ([`crates/workflow/src/detection_runner.rs`](crates/workflow/src/detection_runner.rs), [`crates/workflow/src/traffic_detection.rs`](crates/workflow/src/traffic_detection.rs)).
- **Threat intelligence.** CISA KEV, EPSS and STIX 2.1 import, correlated with assets and findings ([`crates/domain/src/cti.rs`](crates/domain/src/cti.rs)).
- **Log forensics.** Okta, Entra ID and GitHub audit logs normalized into a timeline with account-takeover chain detection and time-to-detect figures ([`crates/domain/src/forensics.rs`](crates/domain/src/forensics.rs)).
- **Incident tabletop.** Scenarios across the five NIST SP 800-61r3 phases, graded, with an after-action report ([`crates/agent/src/tabletop.rs`](crates/agent/src/tabletop.rs), [`apps/desktop/src/panes/blue_crypto/tabletop.rs`](apps/desktop/src/panes/blue_crypto/tabletop.rs)).
- **Cloud policy audit.** OPA Rego and Kyverno policies checked for default-allow, privileged pods and wildcard rules ([`crates/workflow/src/policy_sspm.rs`](crates/workflow/src/policy_sspm.rs)).

## GRC and privacy

- **Policy & GRC.** Per workspace, record what is in place for each control of a framework, link evidence, see gaps and export. Checks holds audit, abuse-control, drift, vendor, maturity and attestation tools ([`apps/desktop/src/panes/policy_grc/mod.rs`](apps/desktop/src/panes/policy_grc/mod.rs), [`crates/domain/src/grc.rs`](crates/domain/src/grc.rs)).
- **Abuse-control harness.** Checks rate limits, lockout and replay controls on scoped targets, with scope enforced before any connection ([`crates/proxy/src/abuse_control.rs`](crates/proxy/src/abuse_control.rs)).
- **Privacy & DSAR.** Personal data found in captured traffic by host, records of processing, data-subject requests with deadlines, and reports ([`apps/desktop/src/panes/privacy/mod.rs`](apps/desktop/src/panes/privacy/mod.rs)).
- **Privacy audits.** Trackers and cookies set before consent, and erasure checks against a target ([`crates/proxy/src/privacy_audit.rs`](crates/proxy/src/privacy_audit.rs)).
- **Data-flow lineage.** Shadow PII in source, HTTP and LLM payloads and data-store schemas, with a LINDDUN model ([`crates/protect/src/privacy_lineage.rs`](crates/protect/src/privacy_lineage.rs)).
- **Compliance exports.** ROPA, DPIA and regulatory evidence packs for GDPR, CCPA/CPRA, HIPAA, ISO/IEC 27701 and the EU AI Act, redacted before output ([`crates/domain/src/privacy_export.rs`](crates/domain/src/privacy_export.rs)).

## Plugins and the registry

- **36 plugins.** Each folder in [`examples/plugins`](examples/plugins) has a `plugin.yaml` and a `GUIDE.md`, and each is listed in [`registry/registry.json`](registry/registry.json). `python3 scripts/check_spec.py` fails if a plugin lacks either file or the registry ([`scripts/check_spec.py`](scripts/check_spec.py)). A sample bundle: [`examples/plugins/nmap/plugin.yaml`](examples/plugins/nmap/plugin.yaml).
- **Provenance gate.** A plugin folder or downloaded tool is published only after its SHA-256 digest and Ed25519 signature are checked against the trusted keys in [`crates/plugins/trust_roots.json`](crates/plugins/trust_roots.json); a wrong, unknown or revoked signature installs nothing. Unsigned content needs an explicit yes: `penta plugin install --allow-unsigned-local` or the desktop dialog's "Install unsigned". This build ships no trusted key, so every bundle counts as unsigned. `penta plugin sign` signs a bundle; key rotation and revocation are described in [`crates/plugins/src/provenance.rs`](crates/plugins/src/provenance.rs). The installer also refuses zip-slip archives ([`crates/plugins/src/installer.rs`](crates/plugins/src/installer.rs); tests: [`crates/plugins/tests/it/provenance.rs`](crates/plugins/tests/it/provenance.rs)).
- **Three tiers.** Tier 0 is a native HTTP prober, Tier 1 an OS-sandboxed launcher, Tier 2 a hardened container or remote SSH command ([`crates/plugins/src/runner.rs`](crates/plugins/src/runner.rs)).
- **Luau scripting.** Sandboxed, with no file, network or OS access, an 8 MiB memory bound and an instruction quota ([`crates/plugins/src/luau.rs`](crates/plugins/src/luau.rs)).
- **Command lenses.** Output of security tools run in the Terminal becomes native tables and cards ([`crates/plugins/src/lenses.rs`](crates/plugins/src/lenses.rs)).
- **Conformance checks.** A harness checks plugin bundles and the registry for structure and digests ([`crates/plugins/src/conformance.rs`](crates/plugins/src/conformance.rs)).
- **Tools pane.** Plugins, custom tools, remote MCP servers and practice labs ([`apps/desktop/src/panes/tools/mod.rs`](apps/desktop/src/panes/tools/mod.rs)). Extensions runs workspace Luau scripts and custom audit templates ([`apps/desktop/src/panes/extensions/mod.rs`](apps/desktop/src/panes/extensions/mod.rs)).
- **Practice labs.** Six deliberately vulnerable targets bound to `127.0.0.1`: IDOR, SQL injection, JWT, XSS, privacy DSAR and WebSockets. No Docker ([`crates/lab/src/lib.rs`](crates/lab/src/lib.rs)).
- **Mobile intercept wizard.** Offline steps to export the CA for Android and iOS ([`crates/plugins/src/mobile_wizard.rs`](crates/plugins/src/mobile_wizard.rs)).

## Terminal and PTY

- **Real shells.** A cross-OS PTY (Unix PTY, Windows ConPTY) drawn as a terminal screen with a VT emulator, scrollback and reflow ([`crates/pty/src/lib.rs`](crates/pty/src/lib.rs), [`apps/desktop/src/panes/terminal.rs`](apps/desktop/src/panes/terminal.rs)).
- **Commands are checked before they run.** For zsh and bash, a hook asks Penta on Enter. A line the gate refuses never runs, and aliases are expanded before the check ([`crates/pty/src/gate.rs`](crates/pty/src/gate.rs), [`crates/pty/src/shell_integration.rs`](crates/pty/src/shell_integration.rs)). Other shells (fish, Nushell and PowerShell included) run without integration, and the pane says what is not checked.
- **Blocks.** Prompt, command, output and exit marks (OSC 133) become command blocks with status, folds and actions ([`crates/pty/src/marks.rs`](crates/pty/src/marks.rs), [`apps/desktop/src/panes/terminal/blocks.rs`](apps/desktop/src/panes/terminal/blocks.rs)).
- **Escape-sequence filter.** Clipboard writes (OSC 52), hyperlinks, notifications and pastes are policed ([`crates/pty/src/security.rs`](crates/pty/src/security.rs)).
- **Safe transcripts.** Escape sequences and bidirectional overrides are stripped and secrets redacted before a transcript is kept ([`crates/pty/src/transcript.rs`](crates/pty/src/transcript.rs)).
- **Shell setting.** The configured shell is split without a shell, and must be an existing executable ([`crates/policy/src/shell_launch.rs`](crates/policy/src/shell_launch.rs)).
- **Several terminals.** The Terminal is the one pane kind that can be open more than once ([`apps/desktop/src/panes/mod.rs`](apps/desktop/src/panes/mod.rs)).

## The desktop shell

The app is [`apps/desktop`](apps/desktop/src/main.rs), crate name `penta`. The design system is [`crates/ui`](crates/ui/src/lib.rs).

- **Panes.** 37 kinds, listed in `Pane::ALL` ([`apps/desktop/src/panes/mod.rs`](apps/desktop/src/panes/mod.rs)). Proxy (Intercept, History, WebSockets, Match and replace) and Target (Site Map, Scope, Issues) are groups that share a header with sub-tabs.
- **Tabs and splits.** Tabs carry a color and a named group, can be dragged, and hold a tree of splits that is saved and restored ([`apps/desktop/src/shell/tabs.rs`](apps/desktop/src/shell/tabs.rs), [`apps/desktop/src/shell/tab_drag.rs`](apps/desktop/src/shell/tab_drag.rs), [`crates/workspace/src/lib.rs`](crates/workspace/src/lib.rs)). Tabs can go in a side column ([`apps/desktop/src/shell/appearance.rs`](apps/desktop/src/shell/appearance.rs)).
- **Docks.** Left, right and bottom docks each hold one pane ([`crates/workspace/src/dock.rs`](crates/workspace/src/dock.rs)). A files panel with a tree, git marks and a preview sits on the left ([`apps/desktop/src/panes/files/mod.rs`](apps/desktop/src/panes/files/mod.rs)).
- **Parked panes and presets.** Panes can be set aside, layouts saved as named presets, and the last rearrangement undone ([`apps/desktop/src/shell/layout_state.rs`](apps/desktop/src/shell/layout_state.rs)).
- **Palette.** `/` or Cmd+K opens a search with category chips for panes, commands, proxy, workspaces and settings, plus the window's shortcut table ([`apps/desktop/src/shell/palette.rs`](apps/desktop/src/shell/palette.rs)). The + menu lists tools by category ([`apps/desktop/src/shell/launcher.rs`](apps/desktop/src/shell/launcher.rs)).
- **Find and replace** in the focused pane's own text ([`apps/desktop/src/shell/find.rs`](apps/desktop/src/shell/find.rs)).
- **Workspaces.** A catalog of workspaces with open, switch and forget, kept in `~/.penta/desktop.json` ([`apps/desktop/src/backend/workspace_catalog.rs`](apps/desktop/src/backend/workspace_catalog.rs), [`apps/desktop/src/shell/workspace.rs`](apps/desktop/src/shell/workspace.rs)).
- **Settings.** Thirteen sections (General, Appearance, Sessions, Hosts, Proxy, Scope, Agents, Assistant, Terminal, Keyboard, Logs, Monitoring, Advanced) with a search ([`apps/desktop/src/panes/settings.rs`](apps/desktop/src/panes/settings.rs)). Settings live in one JSON file, with comments allowed, that holds only what differs from the defaults. A bad value resets only that setting, and renamed keys are carried over ([`crates/settings/src/file.rs`](crates/settings/src/file.rs)). Search also matches hidden words per section, and Cmd+[ and Cmd+] step through sections.
- **Themes and looks.** Light, dark or follow the system. A look is an accent (cyan, cobalt, emerald, amber, rose, mono), a density, round or square corners, a font size, and lines or surfaces between parts ([`crates/ui/src/theme.rs`](crates/ui/src/theme.rs), [`crates/ui/src/tokens.rs`](crates/ui/src/tokens.rs), [`apps/desktop/src/panes/settings/appearance.rs`](apps/desktop/src/panes/settings/appearance.rs)). Motion can follow the system, be reduced or be full ([`apps/desktop/src/shell/appearance.rs`](apps/desktop/src/shell/appearance.rs)).
- **Keyboard.** Four presets (default, multiplexer prefix, vi, emacs) with layers for plugin bindings and user overrides, and conflict detection ([`crates/settings/src/keymap.rs`](crates/settings/src/keymap.rs), [`apps/desktop/src/panes/settings/keyboard.rs`](apps/desktop/src/panes/settings/keyboard.rs)).
- **REST API.** Off by default, loopback only, keyed with a header. It serves history, scope, scans and issues as JSON ([`apps/desktop/src/backend/rest_api.rs`](apps/desktop/src/backend/rest_api.rs)).
- **Idle cost.** A test counts that a still app does not rebuild its view or draw a frame ([`apps/desktop/src/shell/idle.rs`](apps/desktop/src/shell/idle.rs)).

## The command line

[`apps/cli/src/main.rs`](apps/cli/src/main.rs), run as `cargo run -p cli -- --help`. Subcommands:

- **One writer.** The desktop app and the commands that change a workspace lock it; a second writer is refused and told who holds it. Reading commands open the database read-only, and the daemon, which does not write the workspace, runs beside the writer ([`crates/policy/src/workspace_writer.rs`](crates/policy/src/workspace_writer.rs), [`apps/cli/src/main.rs`](apps/cli/src/main.rs)).
- **Storage safety.** A database that fails SQLite's quick check is not opened, bodies up to 32 MiB are kept, one that cannot be stored is reported, `storage.max_blob_bytes` in `penta.yaml` limits the blob store, and cleanup and archives keep the bodies a proof names ([`crates/domain/src/store.rs`](crates/domain/src/store.rs), [`crates/domain/src/blobs.rs`](crates/domain/src/blobs.rs)).
- **Workspace.** `init` (with `--passive-only` to write the safety lock), `doctor`, `storage` (purge, gc), `archive` (export, verify, restore), `verify-integrity`, `search`, `search-files`.
- **Traffic.** `proxy`, `replay`, `import-har`, `import-burp`, `export-openapi`, `export` (md, sarif, html, json, csv, pdf, attestation, har), with a severity gate for CI.
- **Findings.** `retest`, `ingest` (nmap, nuclei, httpx, ffuf, capa, FLOSS, Trivy, SARIF), `ingest-capture` (pcap, BLE, CAN, Modbus, crash traces), `gate`.
- **Agent and plugins.** `agent`, `plugin` (with `install` and `sign`), `skill` (`blocked`, `allow`), `mcp serve`, `lab`.
- **Protect.** `protect` with `scan`, `redact`, `honeytoken`, `topology`, `pki-issue` and `vault` (put, rotate, rollback, revoke, list, audit-verify).
- **Workflows.** `workflow` (list, inspect, run, bench, cbom, cbom-tls, race), `suite`, `bench`.
- **Reverse and docs.** `re-query`, `describe` (a machine-readable manifest), `ctl`, `docs`, `version`.
- **Exit codes.** `gate` exits 2 on a breached threshold and 3 when inconclusive, 1 on error ([`apps/cli/src/main.rs`](apps/cli/src/main.rs)).

Tests live in [`apps/cli/tests/it`](apps/cli/tests/it/main.rs).

## The daemon

[`apps/daemon/src/main.rs`](apps/daemon/src/main.rs) keeps workspace sessions and registered blocks alive across desktop restarts. It binds to loopback, needs a token of at least 16 characters in `PENTA_DAEMON_TOKEN`, compares it in constant time, limits clients to 64 at a time, times out reads and caps frame size. The shared controller and protocol are in [`crates/host`](crates/host/src/lib.rs); endpoint naming is in [`crates/os`](crates/os/src/lib.rs).

## The web site

[`apps/web`](apps/web/package.json) is a Next.js site that introduces Penta, with a suite explorer, a theme comparison and a whitelist form that stores sign-ups through an API route ([`apps/web/src/app/page.tsx`](apps/web/src/app/page.tsx), [`apps/web/src/lib/whitelist-store.ts`](apps/web/src/lib/whitelist-store.ts)).

## Engineering

### Tests and the gate

- **`just check`** runs `fmt`, `lint` (clippy at `-D warnings`), `test` and `spec`. CI runs it on macOS ([`justfile`](justfile), [`.github/workflows/ci.yml`](.github/workflows/ci.yml)).
- **nextest.** Every test runs in its own process, binaries side by side, with a 60-second slow warning. Desktop integration tests share four slots, and `authz_live` runs one at a time ([`.config/nextest.toml`](.config/nextest.toml)).
- **Live tests apart.** Tests that drive real shells, agents or sockets on the wall clock run in `just live`, a separate CI job ([`justfile`](justfile)).
- **One integration binary per crate.** Integration tests are modules of `tests/it/main.rs`, and `cargo xtask layers` rejects more than one binary ([`crates/proxy/tests/it/main.rs`](crates/proxy/tests/it/main.rs), [`xtask/src/main.rs`](xtask/src/main.rs)).
- **Layout lint.** Checks the element tree of every pane at three window sizes, light and dark, against rules for control size, type scale, spacing, insets, clipping and stretch ([`apps/desktop/tests/layout_lint.rs`](apps/desktop/tests/layout_lint.rs)). `just shots` writes pictures of the pages to `target/shots`.
- **Script goldens.** `.weft` scenario scripts drive the headless app and compare the element tree with files in `tests/snapshots`. Trees alone, no pixels ([`apps/desktop/tests/scripts.rs`](apps/desktop/tests/scripts.rs), [`apps/desktop/scripts`](apps/desktop/scripts/intercept.weft), [`apps/desktop/tests/snapshots`](apps/desktop/tests/snapshots)). Set `WEFT_UPDATE_SNAPSHOTS=1` to rewrite them.
- **Live scenario scripts.** [`apps/desktop/tests/authz_live.weft`](apps/desktop/tests/authz_live.weft) and [`apps/desktop/tests/sessions_live.weft`](apps/desktop/tests/sessions_live.weft) run against loopback labs.
- **Spec check.** Plugins, guides and the registry agree, the UI crates stay strict, and Weft is pinned by git revision ([`scripts/check_spec.py`](scripts/check_spec.py)).

### Crate layers

`cargo xtask layers` reads `cargo metadata` and fails when a crate depends on a layer above it, for example a pure-data crate on runtime, UI or database crates, or a crate on `apps/` ([`xtask/src/main.rs`](xtask/src/main.rs)). The boundaries are listed in [`CONTRIBUTING.md`](CONTRIBUTING.md). Rules the workspace sets: no `unsafe` code, and no `unwrap()` or `expect()` outside tests ([`AGENTS.md`](AGENTS.md)).
