//! The crate's integration tests build into this one binary: one link, not one per file.

mod archive_scale;
mod archive_verify_vault_refs;
mod backup;
mod binary_diff_and_apk;
mod blob_reachability;
mod blob_write_failures;
mod code_review_store;
mod export_staleness_and_compliance;
mod finding_priority;
mod finding_proof_migration;
mod history_scale;
mod import_property;
mod js_deobf_adversarial;
mod ledger_telemetry_re;
mod newer_schema;
mod parser_fuzz_gauntlet;
mod pdf_report;
mod re_packet_and_cve_check;
mod review_engine;
mod sarif_cvss4_compliance;
mod signed_archive_and_engagement;
mod static_re_adversarial;
mod store_integrity_hardening;
mod traffic_import;
mod triage_and_stride;
mod wasm_re_security;
