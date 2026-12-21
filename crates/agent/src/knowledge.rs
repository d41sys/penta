//! Security knowledge for findings and agent guidance: the offline index of public taxonomies
//! (CWE, CAPEC, ATT&CK, D3FEND, ATLAS, OWASP sets) with source and version on every record, the
//! online CVE/KEV/EPSS/exploit lookups behind `policy::IntelEgress`, and the OWASP Top 10 (2021)
//! mapping of CWEs.

mod index;
pub(crate) mod intel;
pub mod snapshot;
mod tool;

pub use index::{
    KbSet, KnowledgeEntry, Relation, RelationKind, SetVersion, knowledge_versions,
    lookup_knowledge, search_knowledge,
};
pub use intel::{
    CveIntel, CveRecord, CvssSummary, Epss, ExploitHit, ExploitRef, IntelClient, IntelError,
    KevCatalog, KevEntry, SourceStatus, classify_status, cve_intel, exploit_search,
    parse_cve_record, parse_epss, parse_exploit_hits, parse_kev, validate_cve_id,
};
pub use tool::{exploit_search_tool, knowledge_lookup_tool};

use serde::{Deserialize, Serialize};

/// A category of the OWASP Top 10 (2021).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum OwaspTop10 {
    A01BrokenAccessControl,
    A02CryptographicFailures,
    A03Injection,
    A04InsecureDesign,
    A05SecurityMisconfiguration,
    A06VulnerableComponents,
    A07AuthenticationFailures,
    A08IntegrityFailures,
    A09LoggingFailures,
    A10Ssrf,
}

impl OwaspTop10 {
    pub const ALL: [OwaspTop10; 10] = [
        OwaspTop10::A01BrokenAccessControl,
        OwaspTop10::A02CryptographicFailures,
        OwaspTop10::A03Injection,
        OwaspTop10::A04InsecureDesign,
        OwaspTop10::A05SecurityMisconfiguration,
        OwaspTop10::A06VulnerableComponents,
        OwaspTop10::A07AuthenticationFailures,
        OwaspTop10::A08IntegrityFailures,
        OwaspTop10::A09LoggingFailures,
        OwaspTop10::A10Ssrf,
    ];

    /// The category's identifier, e.g. `A01:2021`.
    #[must_use]
    pub const fn id(self) -> &'static str {
        match self {
            Self::A01BrokenAccessControl => "A01:2021",
            Self::A02CryptographicFailures => "A02:2021",
            Self::A03Injection => "A03:2021",
            Self::A04InsecureDesign => "A04:2021",
            Self::A05SecurityMisconfiguration => "A05:2021",
            Self::A06VulnerableComponents => "A06:2021",
            Self::A07AuthenticationFailures => "A07:2021",
            Self::A08IntegrityFailures => "A08:2021",
            Self::A09LoggingFailures => "A09:2021",
            Self::A10Ssrf => "A10:2021",
        }
    }

    #[must_use]
    pub const fn title(self) -> &'static str {
        match self {
            Self::A01BrokenAccessControl => "Broken Access Control",
            Self::A02CryptographicFailures => "Cryptographic Failures",
            Self::A03Injection => "Injection",
            Self::A04InsecureDesign => "Insecure Design",
            Self::A05SecurityMisconfiguration => "Security Misconfiguration",
            Self::A06VulnerableComponents => "Vulnerable and Outdated Components",
            Self::A07AuthenticationFailures => "Identification and Authentication Failures",
            Self::A08IntegrityFailures => "Software and Data Integrity Failures",
            Self::A09LoggingFailures => "Security Logging and Monitoring Failures",
            Self::A10Ssrf => "Server-Side Request Forgery",
        }
    }

    /// The CWEs OWASP maps to this category.
    const fn cwes(self) -> &'static [u32] {
        match self {
            Self::A01BrokenAccessControl => &[
                22, 23, 35, 59, 200, 201, 219, 264, 275, 276, 284, 285, 352, 359, 377, 402, 425,
                441, 497, 538, 540, 548, 552, 566, 601, 639, 651, 668, 706, 862, 863, 913, 922,
                1275,
            ],
            Self::A02CryptographicFailures => &[
                261, 296, 310, 319, 321, 322, 323, 324, 325, 326, 327, 328, 329, 330, 331, 335,
                336, 337, 338, 340, 347, 523, 720, 757, 759, 760, 780, 818, 916,
            ],
            Self::A03Injection => &[
                20, 74, 75, 77, 78, 79, 80, 83, 87, 88, 89, 90, 91, 93, 94, 95, 96, 97, 98, 99,
                100, 113, 116, 138, 184, 470, 471, 564, 610, 643, 644, 652, 917,
            ],
            Self::A04InsecureDesign => &[
                73, 183, 209, 213, 235, 256, 257, 266, 269, 280, 311, 312, 313, 316, 419, 430, 434,
                444, 451, 472, 501, 522, 525, 539, 579, 598, 602, 642, 646, 650, 653, 656, 657,
                799, 807, 840, 841, 927, 1021, 1173,
            ],
            Self::A05SecurityMisconfiguration => &[
                2, 11, 13, 15, 16, 260, 315, 520, 526, 537, 541, 547, 611, 614, 756, 776, 942,
                1004, 1032, 1174,
            ],
            Self::A06VulnerableComponents => &[937, 1035, 1104],
            Self::A07AuthenticationFailures => &[
                255, 259, 287, 288, 290, 294, 295, 297, 300, 302, 304, 306, 307, 346, 384, 521,
                613, 620, 640, 798, 940, 1216,
            ],
            Self::A08IntegrityFailures => &[345, 353, 426, 494, 502, 565, 784, 829, 830, 915],
            Self::A09LoggingFailures => &[117, 223, 532, 778],
            Self::A10Ssrf => &[918],
        }
    }
}

impl std::fmt::Display for OwaspTop10 {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{} {}", self.id(), self.title())
    }
}

/// CWEs Penta's own checks emit that OWASP maps to no Top 10 (2021) category. They are listed so
/// that a new check's CWE is a decision (map it or list it here), never an accident.
pub const OWASP_TOP10_UNMAPPED_CWES: &[u32] = &[
    // Resource consumption: OWASP API4:2023, not the web Top 10.
    400, 409, 674, 770, //
    // Timing side channel, buffer clearing, resource reuse.
    208, 14, 226, //
    // Missing documentation; WebSocket origin validation and template injection (both added to
    // CWE too late for the 2021 lists).
    1059, 1385, 1336, //
    // Protection mechanism failure (missing security headers).
    693, //
    // Certificate expiry and revocation checks: children of CWE-295, which OWASP lists under
    // A07, but not themselves in any 2021 list.
    298, 299,
];

/// The OWASP Top 10 (2021) category of `cwe`, from OWASP's published CWE lists
/// (<https://owasp.org/Top10/>, "List of Mapped CWEs" on each category page).
#[must_use]
pub fn owasp_top10_for_cwe(cwe: u32) -> Option<OwaspTop10> {
    OwaspTop10::ALL
        .into_iter()
        .find(|c| c.cwes().contains(&cwe))
}

/// The CWE number in a finding's class: `CWE-639`, `cwe639` or `CWE 79`. A class that names no
/// CWE (a rule id such as `missing-csp`) has none.
#[must_use]
pub fn cwe_number(vuln_class: &str) -> Option<u32> {
    let s = vuln_class.trim();
    let rest = s.get(..3).filter(|p| p.eq_ignore_ascii_case("cwe"))?;
    let digits = s[rest.len()..].trim_start_matches(['-', ' ', ':', '_']);
    let end = digits
        .find(|c: char| !c.is_ascii_digit())
        .unwrap_or(digits.len());
    digits[..end].parse().ok()
}

/// The OWASP Top 10 (2021) category of a finding's class, when it names a mapped CWE.
#[must_use]
pub fn owasp_top10_for_vuln_class(vuln_class: &str) -> Option<OwaspTop10> {
    cwe_number(vuln_class).and_then(owasp_top10_for_cwe)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Every CWE in a `"CWE-<n>"` literal of `penta-proxy`'s sources: what its checks emit.
    fn proxy_source_cwes() -> Vec<u32> {
        let dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../proxy/src");
        let mut out = Vec::new();
        let mut stack = vec![dir];
        while let Some(dir) = stack.pop() {
            let Ok(entries) = std::fs::read_dir(&dir) else {
                continue;
            };
            for entry in entries.flatten() {
                let path = entry.path();
                if path.is_dir() {
                    stack.push(path);
                } else if path.extension().is_some_and(|e| e == "rs")
                    && let Ok(text) = std::fs::read_to_string(&path)
                {
                    for part in text.split("\"CWE-").skip(1) {
                        let end = part.find('"').unwrap_or(0);
                        if let Ok(n) = part[..end].parse() {
                            out.push(n);
                        }
                    }
                }
            }
        }
        out
    }

    #[test]
    fn knowledge_every_cwe_penta_checks_emit_maps_to_owasp_or_is_listed_unmapped() {
        let from_catalog = proxy::issue_defs::catalog().iter().filter_map(|d| d.cwe);
        let from_sources = proxy_source_cwes();
        assert!(from_sources.len() > 20, "the source scan found the checks");
        let mut missing: Vec<u32> = from_catalog
            .chain(from_sources)
            .filter(|&cwe| {
                owasp_top10_for_cwe(cwe).is_none() && !OWASP_TOP10_UNMAPPED_CWES.contains(&cwe)
            })
            .collect();
        missing.sort_unstable();
        missing.dedup();
        assert!(
            missing.is_empty(),
            "map these CWEs to an OWASP Top 10 (2021) class or list them as unmapped: {missing:?}"
        );
    }

    #[test]
    fn knowledge_owasp_mapping_is_unambiguous_and_reads_finding_classes() {
        for cwe in OWASP_TOP10_UNMAPPED_CWES {
            assert_eq!(owasp_top10_for_cwe(*cwe), None, "CWE-{cwe} is mapped");
        }
        for (i, a) in OwaspTop10::ALL.iter().enumerate() {
            for b in &OwaspTop10::ALL[i + 1..] {
                for cwe in a.cwes() {
                    assert!(!b.cwes().contains(cwe), "CWE-{cwe} in {a} and {b}");
                }
            }
        }
        assert_eq!(cwe_number("CWE-639"), Some(639));
        assert_eq!(cwe_number(" cwe79 "), Some(79));
        assert_eq!(cwe_number("CWE: 918"), Some(918));
        assert_eq!(cwe_number("missing-csp"), None);
        assert_eq!(cwe_number("CWE-"), None);
        assert_eq!(
            owasp_top10_for_vuln_class("CWE-639"),
            Some(OwaspTop10::A01BrokenAccessControl)
        );
        assert_eq!(
            owasp_top10_for_vuln_class("CWE-918"),
            Some(OwaspTop10::A10Ssrf)
        );
        assert_eq!(owasp_top10_for_vuln_class("CWE-770"), None);
        assert_eq!(OwaspTop10::A03Injection.to_string(), "A03:2021 Injection");
    }
}
