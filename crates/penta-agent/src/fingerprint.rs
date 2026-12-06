//! Deterministic SHA-256 deduplication fingerprints for findings
//! inspired by ARTEX (`agent/finding_fingerprint.go`).

use sha2::{Digest, Sha256};
use url::Url;

/// Compute a stable SHA-256 hex fingerprint over `(vuln_class, canonical_asset, normalized_path + sorted_param_names)`.
/// Numeric IDs and UUID-like segments are normalized so `/api/invoices/101` and `/api/invoices/102`
/// deduplicate cleanly under the same root issue.
#[must_use]
pub fn compute_finding_fingerprint(vuln_class: &str, asset: &str, path_or_url: &str) -> String {
    let class_norm = vuln_class.trim().to_ascii_uppercase();
    let asset_norm = asset.trim().to_ascii_lowercase();
    let (norm_path, sorted_params) = normalize_endpoint(path_or_url);

    let canonical = format!("{class_norm}|{asset_norm}|{norm_path}|{sorted_params}");
    let mut hasher = Sha256::new();
    hasher.update(canonical.as_bytes());
    hex::encode(hasher.finalize())
}

fn normalize_endpoint(raw: &str) -> (String, String) {
    let trimmed = raw.trim();
    let (path_part, query_part) = if let Ok(parsed) = Url::parse(trimmed) {
        (
            parsed.path().to_string(),
            parsed.query().unwrap_or_default().to_string(),
        )
    } else if let Some((p, q)) = trimmed.split_once('?') {
        (p.to_string(), q.to_string())
    } else {
        (trimmed.to_string(), String::new())
    };

    let norm_segments: Vec<String> = path_part
        .split('/')
        .filter(|s| !s.is_empty())
        .map(|seg| {
            if is_numeric_or_uuid(seg) {
                "{id}".to_string()
            } else {
                seg.to_ascii_lowercase()
            }
        })
        .collect();
    let norm_path = format!("/{}", norm_segments.join("/"));

    let mut params: Vec<String> = query_part
        .split('&')
        .filter(|pair| !pair.is_empty())
        .map(|pair| pair.split('=').next().unwrap_or(pair).to_ascii_lowercase())
        .collect();
    params.sort();
    params.dedup();

    (norm_path, params.join(","))
}

fn is_numeric_or_uuid(seg: &str) -> bool {
    if seg.is_empty() {
        return false;
    }
    if seg.chars().all(|c| c.is_ascii_digit()) {
        return true;
    }
    // Standard 36-char UUID or >=16-char hex token
    if seg.len() == 36
        && seg.chars().enumerate().all(|(idx, c)| match idx {
            8 | 13 | 18 | 23 => c == '-',
            _ => c.is_ascii_hexdigit(),
        })
    {
        return true;
    }
    seg.len() >= 16 && seg.chars().all(|c| c.is_ascii_hexdigit())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn normalizes_numeric_ids_uuids_and_query_param_order() {
        let fp1 = compute_finding_fingerprint(
            "cwe-639",
            "api.lab.local",
            "https://api.lab.local/api/invoices/101?sort=asc&page=2",
        );
        let fp2 = compute_finding_fingerprint(
            "CWE-639",
            "API.LAB.LOCAL",
            "https://api.lab.local/api/invoices/999?page=1&sort=desc",
        );
        assert_eq!(fp1, fp2);
        assert_eq!(fp1.len(), 64);

        let fp_uuid = compute_finding_fingerprint(
            "CWE-639",
            "api.lab.local",
            "/api/invoices/550e8400-e29b-41d4-a716-446655440000?page=1&sort=asc",
        );
        assert_eq!(fp1, fp_uuid);
    }
}
