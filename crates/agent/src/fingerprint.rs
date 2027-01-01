//! Deterministic deduplication fingerprints for findings,
//! delegating to Penta's canonical `domain::compute_finding_fingerprint`.

pub use domain::{compute_finding_fingerprint, normalize_vuln_class};
