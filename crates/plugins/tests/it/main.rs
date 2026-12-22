//! The crate's integration tests build into this one binary: one link, not one per file.

#[cfg(unix)]
mod actions;
mod blue_crypto_plugins;
mod dynamic_re_plugins;
mod external_tools;
mod external_tools_hardening;
mod genai_plugins_conformance;
mod installer_supply_chain;
mod manifest_security;
mod mcp_admission;
mod mcp_write_tools;
mod playwright_mobile;
mod plugin_conformance_harness;
mod provenance;
mod registry_digests;
mod runner_hardening;
mod screening;
