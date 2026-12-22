# Changelog

All notable changes to Penta are listed here. The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/). Penta is at `0.1.0` and has no tagged release yet.

## Unreleased

### Added

- Settings › General has a Language setting: System, English or Tiếng Việt. It applies at once, and the shell and Settings are translated to Vietnamese; other panes stay in English for now.
- Settings search finds a row by words it does not show. "dark mode" finds Theme, and "shortcut" finds the Keyboard section. Each section has its own hidden words.
- In Settings, Cmd+[ and Cmd+] step to the previous and next section, and Up and Down move between the search field, the sections and the rows' controls.
- `FEATURES.md` lists what Penta does, with a pointer to the code for each claim.
- `just` is the entry point for builds and checks. `just` lists the recipes, `just live` runs the tests that need real shells, agents and sockets, and `just shots [pane]` writes a picture of every pane's pages to `target/shots`.
- CI has a `just live` job beside `just check`.
- A workspace can limit the space its captured bodies take: `storage.max_blob_bytes` in `penta.yaml`. At the limit a new body is refused and reported; nothing is deleted to make room. A helper process (`penta mcp serve`, which an agent session starts) counts separately, so the limit can be overshot while one runs.

### Fixed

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

- **Build tools.** `just` and `cargo-nextest` replace the Makefile. Install them with `brew install just cargo-nextest`. `just check` runs `fmt`, `lint`, `test` and `spec`, and `just test` runs every test except the live ones, then the doctests.
- **Test layout.** Each crate has one integration test binary, `tests/it/main.rs`, instead of one binary per file (92 became 7). `cargo xtask layers` rejects a crate with more than one. The unused `cargo xtask check` is removed.
- **Dev and test builds.** Third-party crates are built optimized and without debug info. Workspace crates stay unoptimized and keep file and line in backtraces. For a debugger session, set `CARGO_PROFILE_DEV_DEBUG=full`.
- **Script tests.** The `.weft` script goldens compare the element tree only, not pixels, so a restyle no longer changes a golden. `WEFT_UPDATE_SNAPSHOTS=1` rewrites them. The PNG goldens are deleted.
- **Settings file.** A value that is not valid resets only that setting, or only that item of a list. Every other setting in the file is kept, and numbers are clamped into range.
- **Settings keys.** The file can carry a renamed or retired setting to its new key and remove the old key from the text, so a later save cannot bring it back. No key has been renamed yet.
- Weft is updated to `a00a217`.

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
