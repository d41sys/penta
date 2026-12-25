//! The crate's integration tests build into this one binary: one link, not one per file.

mod adversarial_security;
mod bench_asr_gate;
mod cli_security_boundaries;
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
mod mcp_write_tools_cli;
mod operator_controls_cli;
mod plugin_install_cli;
mod protect_adversarial;
mod smoke;
mod upstream_rules;
mod workbench_cli_parity;
mod workflow_and_suites_integration;
mod workspace_lock;
