# Changelog

All notable changes to Penta are listed here. The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/). Penta is at `0.1.0` and has no tagged release yet.

## Unreleased

### Added

- `penta plugin install` installs a local bundle and `penta plugin sign` signs one. Without a trusted signature, install needs `--allow-unsigned-local`.
- `penta skill blocked` lists playbooks that screening blocked; `penta skill allow <id>` loads one anyway and records the decision. In the desktop, a blocked playbook stays listed and editable, and "Allow playbook" does the same after you confirm.
- Settings › General has a Language setting: System, English or Tiếng Việt. It applies at once, and the shell and Settings are translated to Vietnamese; other panes stay in English for now.
- Settings search finds a row by words it does not show. "dark mode" finds Theme, and "shortcut" finds the Keyboard section. Each section has its own hidden words.
- In Settings, Cmd+[ and Cmd+] step to the previous and next section, and Up and Down move between the search field, the sections and the rows' controls.
- The proof gate can prove an XSS by its running, not by its echo. With a `script_executed` oracle, the attack's payload calls `{{xss_marker}}()`, and each response is loaded in a headless Chrome, Chromium, Edge or Brave that reaches no network. The finding is verified only when the attack and its replay run the call and the control does not. A page that shows the payload as text no longer counts.
- The Agent pane can use the plugins installed in a workspace. It lists them, reads a plugin's guide and actions, and in Act mode runs an action of a container or host plugin. The run follows the pane's approval mode (Auto runs it without asking), then scope and the passive lock, and an intrusive action is refused. Stopping the run stops the plugin too.
- `FEATURES.md` lists what Penta does, with a pointer to the code for each claim.
- `just` is the entry point for builds and checks. `just` lists the recipes, `just live` runs the tests that need real shells, agents and sockets, and `just shots [pane]` writes a picture of every pane's pages to `target/shots`.
- CI has a `just live` job beside `just check`.
- History imports HAR 1.2 files and Burp Suite XML exports ("Import HAR or Burp XML…" in its More menu), and the CLI has `penta import-burp`. Entries that are refused are listed, and importing a file again adds nothing.
- A Burp export is taken with the DTD Burp writes at its top. The DTD is skipped, not interpreted; a file whose DTD does more than declare elements and attributes (an entity, an external file) is refused whole.
- Burp Suite scope rules can be imported on the Scope page or with `penta import-burp --apply-scope`. They are shown first and added only when confirmed.
- `penta ingest` reads capa, FLOSS, Trivy and SARIF output too.
- A workspace can limit the space its captured bodies take: `storage.max_blob_bytes` in `penta.yaml`. At the limit a new body is refused and reported; nothing is deleted to make room. A helper process (`penta mcp serve`, which an agent session starts) counts separately, so the limit can be overshot while one runs.

### Fixed

- **Credentials stay out of AI prompts.** Everything a tool returns, including errors, and the earlier conversation is scrubbed of cookies, authorization values, API keys, written passwords and encoded echoes of vault secrets before a model sees it. This covers the autonomous agent, `/btw` side questions and attached documents. A written password is masked when it is eight characters or more, holds a digit and follows `password` or `passwd` and `:` or `=`, also at the end of a name like `DB_PASSWORD`; it is masked there and in exports. History keeps ordinary session cookies, so Repeater can still replay a request.
- Role credentials of the agent, `verify_poc` and the authorization matrix are sealed in one vault and sent as handles: History and the matrix show a `{{vault:…}}` handle instead of the value, and a role handle is filled in only as its own header. Each handle names one credential, so changing or removing a role or identity retires it, and a saved authorization identity cannot be used by an agent's own requests. Repeater and Retest resend a recorded handle as that credential or refuse; other sends Penta makes refuse it. The desktop proxy listener has no vault: a handle that a client types into a request through it is forwarded as plain text. With Penta's own proxy running, `verify_poc` with a role credential connects directly and records the exchange in History with the handle; with an external proxy, or while Penta's proxy forwards to an upstream one, it refuses instead of going around it. An identity or role value that contains `{{vault:` is refused when it is entered.
- A response to a request that carried a vault secret, and that cannot be decompressed to its last byte, is no longer stored or passed on. A placeholder and the reason take its place, and the authorization matrix reports such a response as inconclusive.
- **The command check sees inside loops and tests.** A command substituted in the list of a `for`, in a `case` word or pattern, in `[[ … ]]` or in `(( … ))` is now checked like any other; before, `for i in $(rm -rf /etc)` was allowed. Quotes and escapes in `(( … ))` and `$(( … ))`, and an apostrophe in a here-document, no longer hide one. The same holds for an array index (`unset 'a[$(…)]'`), a substring offset (`${x:…}`), `$[ … ]` and the words of `let`. A bash 5.3 `${ …; }` command is refused; `$(…)` does the same and can be checked.
- **A private key is redacted whole.** Exports, Save item, reports and text sent to an AI model lost only the key's `BEGIN` line. Encrypted and PGP keys are covered too, and most that were cut off.
- **Compressed bodies are checked for secrets.** A redacted HAR and Save item write a body with a gzip, deflate or Brotli `Content-Encoding` unpacked. One Penta cannot unpack is left out and marked. Save item also masks secrets in a body that is not UTF-8. `penta export --format har --no-redact` still writes bodies as they were received.
- Exports mask `Cookie`, `Set-Cookie` and `Authorization` values, API keys, token fields and written passwords, in HAR header lists and in text. Code review SARIF and triage copies are redacted too.
- A code review request masks only vault secrets and recognised token formats, so the model reads the code as written, including a password written in it.
- The approval card of an external agent and its audit entry show the whole command, with only vault secrets and recognised tokens masked.
- **Out-of-scope browsing can no longer reach internal addresses through the proxy.** A pass-through connection to a private, loopback, link-local or cloud-metadata address, to a denied host or to a host blocked by asset rules is refused, and the address checked is the address connected to. A denied IPv4 address is also denied when spelled as IPv6 (mapped, NAT64, 6to4) or reached through a name, for scans and upstream proxies too. Loopback stays reachable when the loopback lab is on. To browse an intranet or local target, add it to the scope.
- Upstream proxies from routing rules, and the proxy given to `verify_poc` and plugin probes, are resolved once, checked and pinned. A proxy on loopback needs the loopback lab (not for `verify_poc` and probes, where it is normally Penta's own), and one on a private address is refused. A target reached through such a proxy must resolve locally.
- `Retry-After` on a 429 or 503 response holds back later paced requests to that host, for at most one minute. Active, API, authorization, discovery and desync scans, Intruder, the HTTP crawler, Sequencer capture, custom HTTP tools and agent loops report it, unless the noise profile is off.
- The shared proxy CA is updated atomically under a lock, so two runs or an interrupted rotation can no longer leave a key that does not match its certificate. Its folder and key are owner-only. A damaged or mismatched pair is kept with a `.broken` suffix and replaced, and Penta says so.
- **One writer per workspace.** The desktop app and the CLI commands that change a workspace now lock it, and a second writer is refused with the name and process id of the first. Commands that only read (`search`, `export`, `verify-integrity`, `export-openapi`, `bench runs`, `gate`, `doctor`) still run beside it. A `penta mcp serve` that you start yourself is refused while the workspace is open elsewhere.
- **Bodies that could not be stored are no longer dropped silently.** When the disk is full or the write fails, a captured or sent exchange stays in History, marked failed with the reason. Replay, scans, Intruder, races and a finding retest say the request was sent and could not be recorded; a scan stops there, and Intruder does not retry it. HAR import returns the error and says how many exchanges it had imported.
- Every body Penta accepts can be stored: the blob store and the capture limit (was 8 MiB) take 32 MiB, as much as the proxy, a replay and HAR import accept. A body over a size limit leaves the exchange complete in History, with a note that it was not stored.
- A damaged workspace database is refused when it is opened.
- Storage cleanup and archives keep the request and response bodies that a proof names, and `verify-integrity` checks them. A proof manifest that is missing or damaged stops cleanup and export instead of losing those bodies.
- `cargo xtask layers` also rejects a forbidden dependency between `policy`, `domain`, `protect`, `proxy`, `plugins`, `agent`, `workflow` and the apps.
- The desktop app and the other crates share one version number, `0.1.0`.

### Changed

- The CLI, including `penta mcp serve`, also refuses what the workspace's saved exclude rules and denied hosts refuse. Saved include rules and allowed hosts do not widen `penta.yaml` there.
- HAR import reads the file as a stream and limits it: 512 MiB, 100,000 entries, 32 MiB a body, 10,000 headers or parameters a message. An entry without `startedDateTime` is refused. `import-har` exits with an error when part of a file was not imported.
- **Plugins are checked for a signature before they are published.** This release ships no trusted key, so every bundle is unsigned: the desktop shows that and asks for "Install unsigned". A wrong, unknown or revoked signature is always refused.
- **MCP tools need approval.** The desktop shows each tool's description before you approve, with invisible characters written out. A tool is called only on a server you approved and only while its definition matches what you approved, across restarts too. Approve again after a server or tool changes. `re_load`, `re_rename` and `re_comment` over MCP now need the same authorization as other writes.
- **MCP tool descriptions and `SKILL.md` files with hidden instructions, invisible characters or reads of credential environment variables are blocked** until you allow them; in the desktop "Allow this tool" asks you to confirm. An installed plugin whose manifest (the command it runs included) or guide fails the same check is not shown to or run by the agent or `penta mcp serve`; `penta skill allow plugin:<id>` allows that exact plugin until its manifest or guide changes. Single invisible characters that emoji and right-to-left, Indic, Southeast Asian and CJK writing use are let through, up to what such text needs.
- **Without an OS sandbox (Windows, or Linux without `bwrap`), commands that need one are refused** instead of running unconfined: Git plugin installs, custom command tools, Tier 1 binaries, host plugins and Code Review's Opengrep scan. Containers still run, including bench lifecycle steps. A host plugin that declares it needs Docker runs without an OS sandbox on every platform.
- **Build tools.** `just` and `cargo-nextest` replace the Makefile. Install them with `brew install just cargo-nextest`. `just check` runs `fmt`, `lint`, `test` and `spec`, and `just test` runs every test except the live ones, then the doctests.
- **Test layout.** Each crate has one integration test binary, `tests/it/main.rs`, instead of one binary per file (92 became 7). `cargo xtask layers` rejects a crate with more than one. The unused `cargo xtask check` is removed.
- **Dev and test builds.** Third-party crates are built optimized and without debug info. Workspace crates stay unoptimized and keep file and line in backtraces. For a debugger session, set `CARGO_PROFILE_DEV_DEBUG=full`.
- **Script tests.** The `.weft` script goldens compare the element tree only, not pixels, so a restyle no longer changes a golden. `WEFT_UPDATE_SNAPSHOTS=1` rewrites them. The PNG goldens are deleted.
- **Settings file.** A value that is not valid resets only that setting, or only that item of a list. Every other setting in the file is kept, and numbers are clamped into range.
- **Settings keys.** The file can carry a renamed or retired setting to its new key and remove the old key from the text, so a later save cannot bring it back. No key has been renamed yet.
- Weft is updated to `a00a217`.
- **"Always allow" covers what it names, not the whole tool.** For HTTP requests it covers one tool, one origin (scheme, host, port), one class of method (read, write or delete) and the same stored credentials; for an external agent also one resolved file for reading or writing, a shell command that starts with the words shown, or renames or comments in one reverse engineering project. It lasts for that chat and agent, the card says what it covers, and a request with no such scope does not offer it. It is offered only for a request Penta reads in full: not for one that names a vault handle, names a method override (`_method` and the like) however it is written, sends a header outside the usual ones, or has a body other than JSON or a form, nor for a command that an external agent gave only as the title of its call (the card says so). **"Always allow" answers saved before this are dropped**, so the next such call asks again. Where an external agent offers a one-time allow, its own "always allow" is no longer shown: Penta could not see what it went on to run.
- **A high-risk command always asks**, whatever a saved allow rule or "Always allow" says, also in the terminal where no rule matches it.
- An external agent's approval card shows the request's arguments as JSON, with credentials masked.
- An approved plugin action asks again when the values it is given change, and an approved custom command runs only the command that was shown.
- A turn of an external agent that says nothing for 15 minutes is cancelled with an error; time spent waiting for your answer does not count. A chat whose agent can load sessions continues its earlier one.
- The shell hook scripts for fish, Nushell and PowerShell are removed; only zsh and bash are checked, and the pane already marks other shells "Unchecked". Scripts of those shells left by an earlier install are deleted.

### Removed

- Tests that only said an element was there (99 `expect <key> w > 300` lines in the scripts), a test that read a PNG header, and two ignored perf tables that asserted nothing.
- The Makefile.

### Fixed

- A reopened workspace now paces requests with its saved noise profile. It always started with Balanced (10 requests a second) until the profile was changed in Settings. The authz live tests, which set Off for their loopback lab, went from 48 s to 8 s.
- Flaky tests:
  - `ace_fails_closed` (abuse control) uses the longest backoff, so the circuit cannot half-open before the run ends on a loaded machine.
  - `stopping_smtp_does_not_wait_for_a_test_mail` sends up to 20 mails, because with optimized dependencies one could finish in the single step the test drives.
  - The PTY live tests wait for the prompt after a late answer before typing, and accept the late answer being discarded by the shell hook. Any late line that does run must still be inert.
  - The authz live tests run one at a time. Together they stalled about 600 s on the CI runner; the cause is not found.
