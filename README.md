# Penta

Cross-OS (macOS · Windows · Linux) security workbench and CLI built with Rust and Tauri v2.

## Quick Start

```bash
# Run Rust workspace tests
cargo test --workspace

# Run the CLI
cargo run -p penta-cli -- --help

# Run the desktop app in development
cd apps/desktop && npm ci && npm run tauri:dev
```

## Review a security posture snapshot

Open **Protect & Vault → Posture Review**. Choose **Load example** to see the JSON format, then replace the example with your own policy and evidence. You can also import a JSON file up to 256 KiB. Use field names and access decisions, not credentials or raw response bodies.

Choose **Review snapshot**. Each result shows the control, its evidence, and a verdict: **pass**, **fail**, or **not assessed**. Omit sections you have no evidence for. The reviewer works offline; it does not collect identity-provider events, inspect a live database, or probe endpoints. For PostgreSQL, supply effective grants, including inherited and `PUBLIC` privileges, rather than a list of direct grants.

## License & Authorized Use

Licensed under **Apache-2.0** (see [LICENSE](LICENSE)). Intended strictly for authorized security testing, research, and educational use.
