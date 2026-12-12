# The one gate. CI runs `make check`; green here means green there.
# Toolchains are pinned: Rust in rust-toolchain.toml, Node in .nvmrc.
TAURI := apps/desktop/src-tauri/Cargo.toml

.PHONY: check fmt rust ui tauri spec node-version

check: fmt rust ui tauri spec

fmt:
	cargo fmt --all -- --check
	cargo fmt --manifest-path $(TAURI) -- --check

rust:
	cargo clippy --workspace --all-targets -- -D warnings
	cargo test --workspace
	cargo run -p penta-cli -- version
	cargo run -p penta-cli -- lab list
	cargo run -p penta-cli -- plugin list

node-version:
	@want=$$(cat .nvmrc); have=$$(node -p 'process.versions.node.split(".")[0]'); \
	if [ "$$have" != "$$want" ]; then \
		echo "Node $$want required (.nvmrc), found $$have. Run: nvm install && nvm use"; exit 1; \
	fi

# Needs `npm ci` in apps/desktop first.
ui: node-version
	cd apps/desktop && npm run check

tauri:
	cargo clippy --manifest-path $(TAURI) --all-targets -- -D warnings
	cargo test --manifest-path $(TAURI)

spec:
	python3 scripts/check_spec.py
