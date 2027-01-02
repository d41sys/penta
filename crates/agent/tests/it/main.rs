//! The crate's integration tests build into this one binary: one link, not one per file.

use domain::WorkspaceStore;

mod access_rules;
mod account_agent_own;
mod account_diff;
mod account_proof;
mod account_server;
mod account_tools;
mod agent_tasks;
#[path = "../../../policy/tests/it/alone.rs"]
mod alone;
mod autonomous_failover_streaming;
mod binary_tools;
mod budget;
mod effect_gate;
mod global_stop;
mod ingest_adversarial;
mod local_only;
mod loop_upgrade;
mod model_visible;
#[cfg(unix)]
mod plugin_tools;
mod proof_cases;
mod remote_mcp_and_attack_chains;
mod run_modes;
mod script_oracle;
mod upstream_rules;
mod verifier_proxy;

/// Let the agent use the three Vault roles on `host`, over plain HTTP.
pub fn bind_vault_roles(store: &WorkspaceStore, host: &str) -> Result<(), domain::StoreError> {
    let hosts = [format!("http://{host}")];
    let settings = serde_json::json!({ "config": {
        "roleHosts": { "user_a": hosts, "user_b": hosts, "admin": hosts },
    }});
    store.set_kv(domain::AUTHZ_SETTINGS_KEY, &settings.to_string(), 1)
}
mod verdict_cases;
