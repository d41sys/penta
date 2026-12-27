//! The crate's integration tests build into this one binary: one link, not one per file.

#[path = "../../../policy/tests/it/alone.rs"]
mod alone;
mod crypto_blue_ops;
mod eval_inspect_adapter;
mod global_stop;
mod perf_regression_budgets;
mod upstream_rules;
mod variant_analysis;
