//! Cryptographic per-run nonce framing for untrusted target and tool outputs.

use rand::RngCore;

/// Generate a fresh 128-bit lowercase hex nonce for a single agent run.
#[must_use]
pub fn generate_run_nonce() -> String {
    let mut bytes = [0_u8; 16];
    rand::rng().fill_bytes(&mut bytes);
    hex::encode(bytes)
}

/// Frames untrusted target or tool output with a per-run nonce so hostile target responses
/// cannot spoof system instructions inside LLM prompts.
#[must_use]
pub fn frame_untrusted_output(nonce: &str, source: &str, content: &str) -> String {
    let sanitized = content.replace(
        &format!("</untrusted_data nonce=\"{nonce}\">"),
        "[escaped-closing-tag]",
    );
    format!(
        "<untrusted_data nonce=\"{nonce}\" source=\"{source}\">\n{sanitized}\n</untrusted_data nonce=\"{nonce}\">"
    )
}
