//! The crate's integration tests build into this one binary: one link, not one per file.

mod adversarial_security;
mod bench_asr_gate;
mod cli_security_boundaries;
mod closed_pipe;
mod doctor_and_ci_gate;
mod export_reports;
mod global_stop;
mod import_cli;
mod ingest_capture_cli;
mod juice_shop_binary_samples;
mod juice_shop_mcp;
mod juice_shop_text_samples;
mod live_e2e_pipeline;
mod live_r3_gate_e2e;
mod local_only_cli;
mod mcp_write_tools_cli;
mod operator_controls_cli;
mod own_listener;
mod plugin_install_cli;
mod protect_adversarial;
mod proxy_ca;
mod script_cli;
mod secrets_cli;
mod several_writers;
mod shared_pace;
mod smoke;
mod traffic_cmds;
mod tries_cli;
mod upstream_rules;
mod workbench_cli_parity;
mod workflow_and_suites_integration;
mod workspace_lock;

/// The `penta-cli` binary, with a Penta folder that is this test's alone, so that no test writes to
/// the real `~/.penta`. Every test starts it through this.
fn cli() -> std::process::Command {
    thread_local! {
        static HOME: std::io::Result<tempfile::TempDir> = tempfile::tempdir();
    }
    let mut command = std::process::Command::new(env!("CARGO_BIN_EXE_penta-cli"));
    HOME.with(|home| match home {
        Ok(home) => command.env("PENTA_HOME", home.path()),
        Err(e) => panic!("no folder for PENTA_HOME: {e}"),
    });
    command
}
