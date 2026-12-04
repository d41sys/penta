//! Bundled 1-click legal practice labs locked to 127.0.0.1 loopback (zero Docker required).

/// Built-in beginner practice scenario shipped inside Penta.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LabScenario {
    pub id: &'static str,
    pub title: &'static str,
    pub vuln_class: &'static str,
    pub difficulty: &'static str,
    pub goal: &'static str,
}

/// Curated starter labs matching `docs/MVP.md`.
pub const STARTER_LABS: &[LabScenario] = &[
    LabScenario {
        id: "lab-01-idor",
        title: "Lab 1: Broken Object Level Authorization (IDOR)",
        vuln_class: "CWE-639 / OWASP API1",
        difficulty: "Beginner",
        goal: "Inspect authenticated traffic in Penta Proxy and replay an invoice request across user roles.",
    },
    LabScenario {
        id: "lab-02-sqli",
        title: "Lab 2: Search Parameter SQL Injection",
        vuln_class: "CWE-89",
        difficulty: "Beginner",
        goal: "Detect a SQL error signal manually, install a Tier 2 verifier or craft a manual PoC, and confirm cleanly.",
    },
    LabScenario {
        id: "lab-03-jwt",
        title: "Lab 3: Weak JWT Verification",
        vuln_class: "CWE-347",
        difficulty: "Beginner",
        goal: "Decode a bearer token, spot missing algorithm pinning, and verify privilege escalation with a replay PoC.",
    },
    LabScenario {
        id: "lab-04-xss",
        title: "Lab 4: Reflected XSS in Search Preview",
        vuln_class: "CWE-79",
        difficulty: "Beginner",
        goal: "Trace unescaped query reflection in raw HTTP responses and document a safe proof-of-concept.",
    },
];

/// Loopback bind address enforced for all local practice labs.
pub const LOOPBACK_HOST: &str = "127.0.0.1";

#[must_use]
pub fn find_lab(id: &str) -> Option<&'static LabScenario> {
    STARTER_LABS.iter().find(|lab| lab.id == id)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn starter_labs_are_discoverable_by_id() {
        assert_eq!(STARTER_LABS.len(), 4);
        assert!(find_lab("lab-01-idor").is_some());
        assert!(find_lab("nonexistent").is_none());
    }
}
