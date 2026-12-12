# Penta: agent guide

## Every change: clean, check, review

1. **Clean first.** Delete the dead code, stale API or outdated pattern in the area you touch before adding to it. Never silence it with `#[allow(dead_code)]`, `biome-ignore` or `@ts-expect-error`. In `apps/desktop`, `npm run deadcode` (knip) fails on unused files, dependencies and exports.
2. **Check.** `make check` must exit 0. Read the exit code of `make` itself, not of a pipe behind it.
3. **Verify the behaviour.** Run what you changed (CLI command, test for the new case, the desktop UI) and report what you saw. Green tests on unchanged behaviour prove nothing about the new one.
4. **Review the diff** before reporting done: every hunk needed, no leftover debug code, no loosened lint, CSP directive or test. Changes to `penta-policy`, `penta-protect` or the proxy get a second, independent reviewer.

A mistake made twice becomes a type, a lint or a test, not another line in this file.

## `make check`

It is the gate CI runs (macOS). Toolchains are pinned: Rust in `rust-toolchain.toml`, Node in `.nvmrc` (`nvm use` before `make ui`). Narrower targets while iterating:

| Target | Covers |
|---|---|
| `make fmt` | rustfmt, workspace and Tauri crate |
| `make rust` | clippy `-D warnings`, `cargo test --workspace`, CLI smoke |
| `make ui` | `apps/desktop`: Biome, `tsc`, knip, Vitest, Vite build |
| `make tauri` | clippy and tests for `apps/desktop/src-tauri` |
| `make spec` | plugins, guides and registry agree; Tauri CSP strict |

A new gate goes in the `Makefile`, never only in `.github/workflows/ci.yml`.

## Layout

Crate boundaries are in `CONTRIBUTING.md`. Dependencies point inward: UI and CLI depend on crates, crates never depend on `apps/`. `apps/desktop/src-tauri` is a separate Cargo workspace.

## Rules

- No `unsafe`; the workspace forbids it.
- No `unwrap()` or `expect()` outside tests; return the crate's error type.
- Network, filesystem and shell access go through `penta-policy`. Do not add a second path around it.
- Every plugin in `examples/plugins/` ships `plugin.yaml` and `GUIDE.md` and is listed in `registry/registry.json`.
- `docs/`, `.audit/` and `.overnight/` are local notes. They may be stale; the code and tests are the source of truth.
