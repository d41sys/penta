# The one gate. CI runs `make check`; green here means green there.
# Toolchain is pinned in rust-toolchain.toml.
DESKTOP := apps/desktop/Cargo.toml

.PHONY: check fmt rust desktop spec

check: fmt rust desktop spec

fmt:
	cargo fmt --all -- --check
	cargo fmt --manifest-path $(DESKTOP) -- --check

rust:
	cargo clippy --workspace --all-targets -- -D warnings
	cargo test --workspace
	cargo run -p penta-cli -- version
	cargo run -p penta-cli -- lab list
	cargo run -p penta-cli -- plugin list

desktop:
	cargo clippy --manifest-path $(DESKTOP) --all-targets -- -D warnings
	cargo test --manifest-path $(DESKTOP)

spec:
	python3 scripts/check_spec.py
