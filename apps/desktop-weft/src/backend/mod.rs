//! Pure-Rust host orchestration shared by Wave 3 panes, Settings, and Workspace Gate.

pub mod approval_gate;
pub mod rest_api;
pub mod workspace_catalog;

/// Redact credential patterns from audit/stream strings before persisting to SQLite.
pub fn redact_stream_credentials(text: &str) -> String {
    let (redacted, _) = penta_protect::SecretScanner::new().redact_text_for_export(text);
    redacted
}
