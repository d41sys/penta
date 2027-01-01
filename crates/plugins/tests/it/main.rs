//! The crate's integration tests build into this one binary: one link, not one per file.

mod account_mcp;
mod account_mcp_own;
#[path = "../../../agent/tests/it/account_server.rs"]
mod account_server;
#[cfg(unix)]
mod actions;
#[path = "../../../policy/tests/it/alone.rs"]
mod alone;
mod blue_crypto_plugins;
mod dynamic_re_plugins;
mod external_tools;
mod external_tools_hardening;
mod genai_plugins_conformance;
mod installer_supply_chain;
mod live_traffic;
mod manifest_security;
mod mcp_admission;
mod mcp_write_tools;
mod playwright_mobile;
mod plugin_conformance_harness;
mod provenance;
mod registry_digests;
mod runner_hardening;
mod screening;
mod script_run;
mod upstream_rules;
mod view_hooks;
