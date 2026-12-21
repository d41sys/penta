# Changelog

All notable changes to Penta are listed here. The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/). Penta is at `0.1.0-alpha.1` and has no tagged release yet.

## Unreleased

### Added

- Settings › General has a Language setting: System, English or Tiếng Việt. It applies at once, and the shell and Settings are translated to Vietnamese; other panes stay in English for now.
- Settings search finds a row by words it does not show. "dark mode" finds Theme, and "shortcut" finds the Keyboard section. Each section has its own hidden words.
- In Settings, Cmd+[ and Cmd+] step to the previous and next section, and Up and Down move between the search field, the sections and the rows' controls.
- `FEATURES.md` lists what Penta does, with a pointer to the code for each claim.
- `just` is the entry point for builds and checks. `just` lists the recipes, `just live` runs the tests that need real shells, agents and sockets, and `just shots [pane]` writes a picture of every pane's pages to `target/shots`.
- CI has a `just live` job beside `just check`.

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
