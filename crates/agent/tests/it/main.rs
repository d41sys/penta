//! The crate's integration tests build into this one binary: one link, not one per file.

mod agent_tasks;
#[path = "../../../policy/tests/it/alone.rs"]
mod alone;
mod autonomous_failover_streaming;
mod budget;
mod effect_gate;
mod global_stop;
mod ingest_adversarial;
mod loop_upgrade;
mod model_visible;
#[cfg(unix)]
mod plugin_tools;
mod remote_mcp_and_attack_chains;
mod run_modes;
mod script_oracle;
mod upstream_rules;
mod verifier_proxy;
