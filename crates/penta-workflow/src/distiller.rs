//! Context Engineering Boundary (`ToolOutputDistiller`).
//!
//! Directly addresses LLM pentest agent postmortems (Stanford *ARTEMIS*, *EnIGMA*, XBOW):
//! raw scanner logs, HTML responses, and Nmap/ffuf dumps MUST NOT be dumped into the LLM context
//! window. `ToolOutputDistiller` archives full raw bytes into BLAKE3 `BlobStore`, scrubs any
//! leaked secrets/PII via `penta-protect`, extracts high-signal highlights, and emits a strict
//! character-bounded, nonce-framed `DistilledToolDelta`.

use penta_core::BlobStore;
use penta_policy::frame_untrusted_output;
use penta_protect::SecretScanner;
use serde::{Deserialize, Serialize};

pub const DEFAULT_MAX_EXCERPT_CHARS: usize = 1600;
pub const DEFAULT_MAX_HIGHLIGHTS: usize = 20;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DistilledToolDelta {
    pub tool_name: String,
    pub raw_bytes: usize,
    pub raw_blob_hash: Option<String>,
    pub redacted_secrets_count: usize,
    pub truncated: bool,
    pub highlights: Vec<String>,
    pub nonce_framed_summary: String,
}

/// Distill noisy raw tool stdout/HTTP body into a compact, secret-redacted, nonce-framed delta.
#[must_use]
pub fn distill_tool_output(
    tool_name: &str,
    raw_output: &str,
    nonce: &str,
    blobs: Option<&BlobStore>,
    max_excerpt_chars: usize,
) -> DistilledToolDelta {
    let raw_bytes = raw_output.len();
    let (redacted_text, redacted_secrets_count) =
        SecretScanner::new().redact_text_for_export(raw_output);
    let raw_blob_hash = blobs.and_then(|b| b.put(redacted_text.as_bytes()).ok());

    let mut highlights = Vec::new();
    for line in redacted_text.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        let low = trimmed.to_ascii_lowercase();
        let high_signal = low.contains("critical")
            || low.contains("high")
            || low.contains("vuln")
            || low.contains("cve-")
            || low.contains("cwe-")
            || low.contains("open ")
            || low.contains("http/")
            || low.contains("200 ")
            || low.contains("401 ")
            || low.contains("403 ")
            || low.contains("500 ")
            || low.contains("/api/")
            || low.contains("redacted:");
        if high_signal {
            let short: String = trimmed.chars().take(180).collect();
            if !highlights.contains(&short) {
                highlights.push(short);
            }
            if highlights.len() >= DEFAULT_MAX_HIGHLIGHTS {
                break;
            }
        }
    }

    let cap = max_excerpt_chars.max(256);
    let truncated = redacted_text.chars().count() > cap;
    let excerpt: String = redacted_text.chars().take(cap).collect();
    let compact_body = if highlights.is_empty() {
        excerpt
    } else {
        format!(
            "HIGHLIGHTS ({}):\n{}\n\nEXCERPT:\n{}",
            highlights.len(),
            highlights.join("\n"),
            excerpt
        )
    };
    let nonce_framed_summary = frame_untrusted_output(nonce, tool_name, &compact_body);

    DistilledToolDelta {
        tool_name: tool_name.to_string(),
        raw_bytes,
        raw_blob_hash,
        redacted_secrets_count,
        truncated,
        highlights,
        nonce_framed_summary,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::{SystemTime, UNIX_EPOCH};

    #[test]
    fn caps_large_stdout_archives_to_blake3_and_scrubs_secrets()
    -> Result<(), Box<dyn std::error::Error>> {
        let nanos = SystemTime::now().duration_since(UNIX_EPOCH)?.as_nanos();
        let dir = std::env::temp_dir().join(format!("penta-distill-{nanos}"));
        let blobs = BlobStore::open(&dir)?;

        let aws_key = format!("AKIA{}", "R7W9M2Q4K8P1N5X3");
        let mut noisy = String::new();
        for i in 0..4000 {
            noisy.push_str(&format!("noise line {i} padding padding padding\n"));
        }
        noisy.push_str(&format!(
            "CRITICAL CVE-2026-9999 exposed /api/admin key={aws_key}\n"
        ));

        let delta = distill_tool_output("nuclei", &noisy, "nonce-1234", Some(&blobs), 800);
        assert!(delta.truncated);
        assert!(delta.raw_bytes > 100_000);
        assert!(delta.raw_blob_hash.is_some());
        assert!(delta.redacted_secrets_count >= 1);
        assert!(!delta.nonce_framed_summary.contains(&aws_key));
        assert!(delta.nonce_framed_summary.contains("CVE-2026-9999"));
        assert!(delta.nonce_framed_summary.contains("nonce=\"nonce-1234\""));
        assert!(delta.nonce_framed_summary.len() < 4000);

        let _ = std::fs::remove_dir_all(&dir);
        Ok(())
    }
}
