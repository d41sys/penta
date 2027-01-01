# Penta's commands: `just` lists them. CI runs `just check` and `just live`; green here means
# green there. The toolchain is pinned in rust-toolchain.toml;
# `brew install just cargo-nextest cargo-deny` gives the tools.
#
# `lint`, `test` and `live` cover the packages changed since origin/main (`PENTA_BASE` names
# another base), or those named with `-p`, and never the whole workspace (`cargo xtask changed`).

set shell := ["bash", "-euo", "pipefail", "-c"]

# Tests that drive real shells, real agents, real browsers or real sockets on the wall clock: their time
# depends on the machine, so they run apart from the gate, in `just live` (CI runs both).
live_tests := "(package(pty) & test(/^live::/)) | (package(penta) & kind(bin) & test(/^(panes::(terminal|agent|intercept|dynamic_re|tools)|walkthrough)::live::/)) | (package(proxy) & binary(it) & test(/^offline_render::the_deadline_holds/))"

# List the recipes
default:
    @just --list --unsorted

# The gate for the changed packages: formatting, lints, tests but the live ones, spec checks, dependency rules
check: fmt lint test spec deny

# rustfmt over every crate
fmt:
    cargo fmt --all -- --check

# Clippy at -D warnings over every target of the changed packages (`just lint -p proxy`)
lint *args:
    pkgs="$(cargo xtask changed {{args}})"; [ -z "$pkgs" ] || \
        cargo clippy $pkgs --no-deps --all-targets -- -D warnings

# Tests of the changed packages but the live ones, binaries side by side (`just test -p penta`)
test *args:
    pkgs="$(cargo xtask changed {{args}})"; [ -z "$pkgs" ] || \
        cargo nextest run $pkgs --profile ci --no-tests=pass -E 'not ({{live_tests}})' {{args}}

# If changed: real shells (PTY, Terminal, Dynamic RE, Tools), agent chat, Intercept over loopback, a browser deadline, an engagement; the layout lint in Vietnamese
live *args:
    pkgs="$(cargo xtask changed --only pty,penta,proxy {{args}})"; [ -z "$pkgs" ] || \
        cargo nextest run $pkgs --profile ci --no-tests=pass -E '{{live_tests}}' {{args}}
    pkgs="$(cargo xtask changed --only penta {{args}})"; [ -z "$pkgs" ] || \
        LAYOUT_LINT_LOCALE=vi cargo nextest run $pkgs --profile ci --test layout_lint

# Crate layers; plugins, guides and the registry agree
spec:
    cargo xtask layers
    python3 scripts/check_spec.py
    python3 scripts/i18n.py stale --check

# Dependency licences, sources and bans (deny.toml): changes only when the tree or the rules do
deny:
    cargo deny check bans licenses sources

# Known flaws in dependencies (deny.toml). Not part of `check`: it fetches the advisory database
# and can turn red with no change here; CI runs it daily and when Cargo.lock or deny.toml change.
advisories:
    cargo deny check advisories

# Translations that lack a key or lag their English (`python3 scripts/i18n.py ack` once reviewed)
i18n:
    python3 scripts/i18n.py missing
    python3 scripts/i18n.py stale

# Pictures of every pane's pages, or one pane's (`just shots history`), in target/shots
shots pane="":
    {{ if pane == "" { "" } else { "LAYOUT_LINT_PANE=" + pane } }} \
        LAYOUT_LINT_SHOTS={{justfile_directory()}}/target/shots \
        cargo test -p penta --test layout_lint every_pane -- --nocapture

# Juice Shop with flaws for Penta's tools to find, on http://127.0.0.1:3000 (see examples/juice-shop)
juice:
    docker compose -f examples/juice-shop/compose.yaml up --build --wait

# Penta's own checks against the running lab (`just juice` first)
juice-test:
    mkdir -p target && rm -rf target/juice-samples
    docker compose -f examples/juice-shop/compose.yaml cp shop:/lab/samples/binary target/juice-samples
    PENTA_JUICE=http://127.0.0.1:3000 cargo test -p proxy --test it juice_ -- --ignored
    PENTA_JUICE=http://127.0.0.1:3000 PENTA_JUICE_SAMPLES={{justfile_directory()}}/target/juice-samples \
        cargo test -p cli --test it juice_shop_ -- --include-ignored

# How much of the running lab each tool finds, wrongly reports and misses (six minutes, on a lab just started with `just juice-stop juice`)
juice-score:
    PENTA_JUICE=http://127.0.0.1:3000 cargo test -q -p proxy --test it lab_score:: -- --ignored --nocapture

# Stop the lab and forget what was done to it
juice-stop:
    docker compose -f examples/juice-shop/compose.yaml down

# The optimized desktop app (dev builds are several times slower per frame)
run:
    cargo run --profile fast -p penta --bin penta
