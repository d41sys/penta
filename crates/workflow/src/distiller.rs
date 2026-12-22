//! Context Engineering Boundary (`ToolOutputDistiller`).
//!
//! Directly addresses LLM pentest agent postmortems (Stanford *ARTEMIS*, *EnIGMA*, XBOW):
//! raw scanner logs, HTML responses, and Nmap/ffuf dumps MUST NOT be dumped into the LLM context
//! window. `ToolOutputDistiller` archives full raw bytes into BLAKE3 `BlobStore`, scrubs any
//! leaked secrets/PII via `penta-protect`, extracts high-signal highlights, and emits a strict
//! character-bounded, nonce-framed `DistilledToolDelta`.

use std::sync::OnceLock;

use domain::BlobStore;
use policy::frame_untrusted_output;
use protect::SecretScanner;
use regex::Regex;
use serde::{Deserialize, Serialize};

pub const DEFAULT_MAX_EXCERPT_CHARS: usize = 1600;
pub const DEFAULT_MAX_HIGHLIGHTS: usize = 20;

const TRUNCATION_MARKER: &str = "\n...[truncated]...\n";

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DistilledToolDelta {
    pub tool_name: String,
    pub raw_bytes: usize,
    pub raw_blob_hash: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub blob_store_error: Option<String>,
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
    let (redacted_text, redacted_secrets_count) = SecretScanner::new().redact_http_text(raw_output);
    let (raw_blob_hash, blob_store_error) = match blobs {
        // No row names the archived output, so nothing outlives the put itself.
        Some(b) => match b.put(redacted_text.as_bytes(), &domain::blobs::pin()) {
            Ok(hash) => (Some(hash), None),
            Err(err) => (None, Some(err.to_string())),
        },
        None => (None, None),
    };

    let mut highlights = Vec::new();
    for line in redacted_text.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        if is_high_signal_line(trimmed) {
            let short: String = trimmed.chars().take(180).collect();
            if !highlights.contains(&short) {
                highlights.push(short);
            }
            if highlights.len() >= DEFAULT_MAX_HIGHLIGHTS {
                break;
            }
        }
    }

    let total_cap = max_excerpt_chars.max(256);
    let wrapper_chars = frame_untrusted_output(nonce, tool_name, "").chars().count();
    let inner_budget = total_cap.saturating_sub(wrapper_chars);

    let mut prefix = String::new();
    if let Some(ref err) = blob_store_error {
        let warn = format!(
            "[blob_archive_warning: {}]\n",
            err.chars().take(80).collect::<String>()
        );
        if warn.chars().count() < inner_budget / 2 {
            prefix.push_str(&warn);
        }
    }

    let mut truncated = false;
    let remaining_after_prefix = inner_budget.saturating_sub(prefix.chars().count());

    let compact_body = if highlights.is_empty() || remaining_after_prefix < 48 {
        let (excerpt, was_trunc) = excerpt_head_tail(&redacted_text, remaining_after_prefix);
        truncated = was_trunc;
        format!("{prefix}{excerpt}")
    } else {
        build_bounded_body(
            &prefix,
            &highlights,
            &redacted_text,
            inner_budget,
            &mut truncated,
        )
    };

    // Final hard clamp ensuring inner body never exceeds inner_budget.
    let bounded_body = if compact_body.chars().count() > inner_budget {
        truncated = true;
        compact_body.chars().take(inner_budget).collect()
    } else {
        compact_body
    };

    let nonce_framed_summary = frame_untrusted_output(nonce, tool_name, &bounded_body);

    DistilledToolDelta {
        tool_name: tool_name.to_string(),
        raw_bytes,
        raw_blob_hash,
        blob_store_error,
        redacted_secrets_count,
        truncated,
        highlights,
        nonce_framed_summary,
    }
}

fn build_bounded_body(
    prefix: &str,
    highlights: &[String],
    redacted_text: &str,
    inner_budget: usize,
    truncated: &mut bool,
) -> String {
    let remaining_after_prefix = inner_budget.saturating_sub(prefix.chars().count());
    let sep = "\n\nEXCERPT:\n";
    let highlights_budget = (remaining_after_prefix * 45) / 100;
    let header = format!("HIGHLIGHTS ({}):\n", highlights.len());

    let mut hl_lines: Vec<String> = Vec::new();
    let mut used = header.chars().count();
    for h in highlights {
        let sep_cost = usize::from(!hl_lines.is_empty());
        let cost = h.chars().count() + sep_cost;
        if used + cost <= highlights_budget {
            hl_lines.push(h.clone());
            used += cost;
        } else if hl_lines.is_empty() {
            let avail = highlights_budget.saturating_sub(used);
            if avail > 8 {
                hl_lines.push(h.chars().take(avail).collect());
                *truncated = true;
            }
            break;
        } else {
            *truncated = true;
            break;
        }
    }

    if hl_lines.is_empty() {
        let (excerpt, was_trunc) = excerpt_head_tail(redacted_text, remaining_after_prefix);
        if was_trunc {
            *truncated = true;
        }
        return format!("{prefix}{excerpt}");
    }

    let hl_block = format!("{header}{}", hl_lines.join("\n"));
    let used_total = prefix.chars().count() + hl_block.chars().count() + sep.chars().count();
    let excerpt_budget = inner_budget.saturating_sub(used_total);
    if excerpt_budget == 0 {
        *truncated = true;
        return format!("{prefix}{hl_block}")
            .chars()
            .take(inner_budget)
            .collect();
    }
    let (excerpt, was_trunc) = excerpt_head_tail(redacted_text, excerpt_budget);
    if was_trunc {
        *truncated = true;
    }
    format!("{prefix}{hl_block}{sep}{excerpt}")
}

fn excerpt_head_tail(text: &str, max_chars: usize) -> (String, bool) {
    let total_chars = text.chars().count();
    if total_chars <= max_chars {
        return (text.to_string(), false);
    }
    let marker_len = TRUNCATION_MARKER.chars().count();
    if max_chars <= marker_len + 2 {
        return (text.chars().take(max_chars).collect(), true);
    }
    let avail = max_chars - marker_len;
    let head_len = ((avail * 60) / 100).max(1);
    let tail_len = avail.saturating_sub(head_len);
    let head: String = text.chars().take(head_len).collect();
    let tail: String = text
        .chars()
        .skip(total_chars.saturating_sub(tail_len))
        .collect();
    (format!("{head}{TRUNCATION_MARKER}{tail}"), true)
}

fn is_high_signal_line(line: &str) -> bool {
    static SIGNAL_RE: OnceLock<Option<Regex>> = OnceLock::new();
    let re = SIGNAL_RE.get_or_init(|| {
        Regex::new(concat!(
            r"(?i)(?:",
            r"\b(?:critical|high|vuln\w*|sqli?|sqlmap|xss|ssrf|idor|jwt|error|exception)\b",
            r"|\bcve-\d+",
            r"|\bcwe-\d+",
            r"|\bhttp/\d(?:\.\d)?",
            r"|\b\d+/(?:tcp|udp)\s+open\b",
            r"|\bport\s+\d+\s+open\b",
            r"|\bopen\s+(?:port|redirect)\b",
            r"|(?:status|code|http)\s*[:=]\s*(?:301|302|401|403|404|500|502|503)\b",
            r"|(?:\[|\b)(?:301|302|401|403|404|500|502|503)(?:\]|\s+(?:moved|found|redirect|unauthorized|forbidden|not\s+found|internal\s+server\s+error|bad\s+gateway|service\s+unavailable))",
            r"|^(?:301|302|401|403|404|500|502|503)\b",
            r"|/api/",
            r"|redacted:",
            r")"
        ))
        .ok()
    });
    re.as_ref().is_some_and(|r| r.is_match(line))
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
        assert!(delta.blob_store_error.is_none());
        assert!(delta.redacted_secrets_count >= 1);
        assert!(!delta.nonce_framed_summary.contains(&aws_key));
        assert!(delta.nonce_framed_summary.contains("CVE-2026-9999"));
        assert!(delta.nonce_framed_summary.contains("nonce=\"nonce-1234\""));
        assert!(
            delta.nonce_framed_summary.chars().count() <= 800,
            "summary exceeded strict cap: {} chars",
            delta.nonce_framed_summary.chars().count()
        );
        assert!(delta.nonce_framed_summary.contains("...[truncated]..."));

        let _ = std::fs::remove_dir_all(&dir);
        Ok(())
    }

    #[test]
    fn an_opaque_credential_header_in_tool_output_is_masked() {
        let delta = distill_tool_output(
            "httpx",
            "Authorization: Bearer opaquecredentialvalue",
            "n1",
            None,
            600,
        );
        let summary = delta.nonce_framed_summary;
        assert!(summary.contains("Bearer [REDACTED]"), "{summary}");
        assert!(!summary.contains("opaquecredential"), "{summary}");
    }

    #[test]
    fn enforces_strict_cap_head_tail_and_avoids_false_positive_highlights() {
        let mut raw = String::from("HEADER_START initial banner\n");
        raw.push_str("please highlight this benign note and reopen the ticket\n");
        for i in 0..600 {
            raw.push_str(&format!("noise line {i} benign output\n"));
        }
        raw.push_str("403 Forbidden on /admin\n");
        raw.push_str("Potential SQL injection (CWE-89) and reflected XSS\n");
        raw.push_str("SSRF and IDOR with weak JWT token\n");
        raw.push_str("TRAILING_FATAL_ERROR: unhandled exception at end\n");

        let delta = distill_tool_output("scanner", &raw, "nonce-abcd", None, 600);
        assert!(delta.truncated);
        assert!(delta.nonce_framed_summary.chars().count() <= 600);
        assert!(delta.nonce_framed_summary.contains("HEADER_START"));
        assert!(delta.nonce_framed_summary.contains("...[truncated]..."));
        assert!(delta.nonce_framed_summary.contains("TRAILING_FATAL_ERROR"));

        // False-positive lines must NOT be extracted as highlights
        assert!(
            !delta
                .highlights
                .iter()
                .any(|h| h.contains("highlight") || h.contains("reopen"))
        );
        assert!(
            !delta
                .highlights
                .iter()
                .any(|h| h.starts_with("noise line "))
        );

        // True high-signal security lines ARE extracted
        assert!(delta.highlights.iter().any(|h| h.contains("403 Forbidden")));
        assert!(delta.highlights.iter().any(|h| h.contains("CWE-89")));
        assert!(delta.highlights.iter().any(|h| h.contains("SSRF")));
        assert!(
            delta
                .highlights
                .iter()
                .any(|h| h.contains("TRAILING_FATAL_ERROR"))
        );
    }

    #[test]
    fn enforces_minimum_cap_even_with_many_long_highlights() {
        let mut raw = String::new();
        for i in 0..30 {
            raw.push_str(&format!(
                "CRITICAL CVE-2026-{i:04} vulnerability finding with very long description padding {i} {}\n",
                "x".repeat(160)
            ));
        }
        let delta = distill_tool_output("nuclei", &raw, "n1", None, 400);
        assert!(delta.truncated);
        assert!(
            delta.nonce_framed_summary.chars().count() <= 400,
            "expected <= 400 chars, got {}",
            delta.nonce_framed_summary.chars().count()
        );
    }

    #[test]
    fn records_blob_store_error_metadata_instead_of_swallowing()
    -> Result<(), Box<dyn std::error::Error>> {
        let nanos = SystemTime::now().duration_since(UNIX_EPOCH)?.as_nanos();
        let dir = std::env::temp_dir().join(format!("penta-distill-err-{nanos}"));
        let tiny_blobs = BlobStore::open(&dir)?.with_max_bytes(8);

        let delta = distill_tool_output(
            "ffuf",
            "payload longer than eight bytes triggers BlobError::TooLarge",
            "n-err",
            Some(&tiny_blobs),
            400,
        );
        assert!(delta.raw_blob_hash.is_none());
        assert!(
            delta
                .blob_store_error
                .as_deref()
                .is_some_and(|e| e.contains("exceeds configured limit"))
        );
        assert!(delta.nonce_framed_summary.contains("blob_archive_warning"));
        assert!(delta.nonce_framed_summary.chars().count() <= 400);

        let _ = std::fs::remove_dir_all(&dir);
        Ok(())
    }
}
