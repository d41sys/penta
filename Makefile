# The one gate. CI runs `make check`; green here means green there.
# Toolchain is pinned in rust-toolchain.toml.

.PHONY: check fmt rust desktop spec run-desktop

check: fmt rust desktop spec

fmt:
	cargo fmt --all -- --check

rust:
	cargo clippy --workspace --exclude penta --all-targets -- -D warnings
	cargo test --workspace --exclude penta
	cargo run -p cli -- version
	cargo run -p cli -- lab list
	cargo run -p cli -- plugin list

desktop:
	cargo clippy -p penta --all-targets -- -D warnings
	cargo test -p penta

spec:
	cargo xtask layers
	python3 scripts/check_spec.py

# The optimized desktop app, for using it. Dev builds are several times slower per frame.
run-desktop:
	cargo run --profile fast -p penta --bin penta
