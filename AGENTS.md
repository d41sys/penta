# Penta: agent guide

## Every change: clean, check, review

1. **Clean first.** Delete the dead code, stale API or outdated pattern in the area you touch before adding to it. Never silence it with `#[allow(dead_code)]`.
2. **Check.** `just check` must exit 0. Read the exit code of `just` itself, not of a pipe behind it.
3. **Verify the behaviour.** Run what you changed (CLI command, test for the new case, the desktop UI) and report what you saw. Green tests on unchanged behaviour prove nothing about the new one.
4. **Review the diff** before reporting done: every hunk needed, no leftover debug code, no loosened lint or test. Changes to `penta-policy`, `penta-protect` or the proxy get a second, independent reviewer.

A mistake made twice becomes a type, a lint or a test, not another line in this file.

## `just check`

It is the gate CI runs (macOS), with `just live` beside it. Toolchain is pinned in `rust-toolchain.toml`; `brew install just cargo-nextest` gives the tools. `just` lists every recipe. Narrower ones while iterating:

| Recipe | Covers |
|---|---|
| `just fmt` | rustfmt over every crate |
| `just lint` | clippy `-D warnings`, every crate and target |
| `just test [args]` | every test but the live ones (cargo-nextest, `.config/nextest.toml`), then doctests; `just test -p penta` narrows it |
| `just live` | real shells, agents and sockets on the wall clock (`live_tests` in the `justfile`) |
| `just spec` | crate layers; plugins, guides and registry agree |
| `just shots [pane]` | a picture of every pane's pages in `target/shots` |

A new gate goes in the `justfile`, never only in `.github/workflows/ci.yml`.

## Layout

Crate boundaries are in `CONTRIBUTING.md`. Dependencies point inward: UI and CLI depend on crates, crates never depend on `apps/` (`cargo xtask layers` enforces it). One Cargo workspace holds every crate and app.

## Rules

- No `unsafe`; the workspace forbids it.
- No `unwrap()` or `expect()` outside tests; return the crate's error type.
- Network, filesystem and shell access go through `penta-policy`. Do not add a second path around it.
- Every plugin in `examples/plugins/` ships `plugin.yaml` and `GUIDE.md` and is listed in `registry/registry.json`.
- `docs/`, `.audit/` and `.overnight/` are local notes. They may be stale; the code and tests are the source of truth.
