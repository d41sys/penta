//! Deterministic deduplication fingerprints for findings,
//! delegating to Penta's canonical `penta_core::compute_finding_fingerprint`.

pub use penta_core::{compute_finding_fingerprint, normalize_vuln_class};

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
