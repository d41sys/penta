//! Embedded offline security standards reference pack (`CWE`, `OWASP WSTG`, `MITRE ATT&CK`)
//! inspired by ARTEX (`knowledge/knowledge.go`) so findings and Mentor guidance cite
//! verified identifiers instead of hallucinated references.

use std::collections::HashSet;

use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct KnowledgeEntry {
    pub id: String,
    pub framework: String,
    pub title: String,
    pub summary: String,
    pub verification_focus: String,
    pub remediation: String,
    pub tags: Vec<String>,
}

struct StaticEntry {
    id: &'static str,
    framework: &'static str,
    title: &'static str,
    summary: &'static str,
    verification_focus: &'static str,
    remediation: &'static str,
    tags: &'static [&'static str],
}

const TAXONOMY_PACK: &[StaticEntry] = &[
    StaticEntry {
        id: "CWE-639",
        framework: "CWE",
        title: "Authorization Bypass Through User-Controlled Key (IDOR / BOLA)",
        summary: "Application retrieves an object using an identifier supplied by the caller without confirming the caller owns or is authorized for that object.",
        verification_focus: "Compare authenticated responses for the same resource ID across two distinct user roles in Repeater Role Diff.",
        remediation: "Enforce object-level ownership and role checks server-side on every read and write handler; avoid trusting client-supplied IDs alone.",
        tags: &["idor", "bola", "authorization", "access-control", "api"],
    },
    StaticEntry {
        id: "CWE-89",
        framework: "CWE",
        title: "Improper Neutralization of Special Elements in SQL Commands",
        summary: "Untrusted input is concatenated into a database query instead of bound via parameterized statements.",
        verification_focus: "Inspect query handling in authorized lab targets using safe differential checks and verify database error suppression.",
        remediation: "Use prepared statements with bound parameters everywhere, enforce least-privilege DB roles, and validate input schemas.",
        tags: &["sqli", "database", "injection", "input-validation"],
    },
    StaticEntry {
        id: "CWE-79",
        framework: "CWE",
        title: "Improper Neutralization of Input During Web Page Generation (XSS)",
        summary: "Untrusted data is rendered into HTML, attributes, or script contexts without context-appropriate encoding.",
        verification_focus: "Check whether reflected or stored values are HTML-encoded and whether a strict Content-Security-Policy header is present.",
        remediation: "Apply context-aware output encoding, use safe framework templating, avoid raw HTML sinks, and deploy a nonce-based CSP.",
        tags: &["xss", "html", "csp", "encoding", "browser"],
    },
    StaticEntry {
        id: "CWE-347",
        framework: "CWE",
        title: "Improper Verification of Cryptographic Signature (JWT)",
        summary: "Token verification accepts unsigned algorithms, weak secrets, or unvalidated key headers.",
        verification_focus: "Confirm server rejects tokens with modified algorithms or invalid signatures and enforces explicit issuer/audience claims.",
        remediation: "Pin allowed asymmetric algorithms server-side, reject alg=none, validate exp/iss/aud, and never derive verification keys from untrusted headers.",
        tags: &["jwt", "signature", "auth", "token", "crypto"],
    },
    StaticEntry {
        id: "CWE-918",
        framework: "CWE",
        title: "Server-Side Request Forgery (SSRF)",
        summary: "Server fetches a remote URL supplied by a caller without validating resolved IP addresses and redirect destinations.",
        verification_focus: "Verify outbound URL fetchers reject private, loopback, and link-local ranges at dial time and across HTTP redirects.",
        remediation: "Use an allowlist of destinations, resolve and validate destination IPs right before connecting, and block non-HTTP schemes.",
        tags: &["ssrf", "network", "dns", "metadata", "redirect"],
    },
    StaticEntry {
        id: "CWE-287",
        framework: "CWE",
        title: "Improper Authentication",
        summary: "Endpoint fails to reliably verify the identity claimed by a caller before granting access to protected operations.",
        verification_focus: "Verify protected routes reject missing, expired, or malformed credentials consistently across HTTP methods.",
        remediation: "Centralize authentication middleware, fail closed on missing/invalid sessions, and enforce MFA for privileged accounts.",
        tags: &["auth", "session", "middleware", "login"],
    },
    StaticEntry {
        id: "CWE-22",
        framework: "CWE",
        title: "Improper Limitation of a Pathname to a Restricted Directory",
        summary: "File operations resolve user-supplied relative segments outside the intended root directory.",
        verification_focus: "Check whether file download or template routes canonicalize paths and reject parent-directory traversal.",
        remediation: "Use capability-confined directory handles (such as cap-std), map opaque IDs instead of filenames, and validate canonical paths.",
        tags: &["path-traversal", "filesystem", "lfi", "cap-std"],
    },
    StaticEntry {
        id: "CWE-601",
        framework: "CWE",
        title: "URL Redirection to Untrusted Site (Open Redirect)",
        summary: "Application redirects users to a caller-supplied URL without restricting destinations to trusted origins.",
        verification_focus: "Inspect login/logout return URL parameters to ensure external hosts and protocol-relative URLs are rejected.",
        remediation: "Restrict redirects to relative paths or a strict allowlist of trusted origins.",
        tags: &["redirect", "oauth", "phishing", "url"],
    },
    StaticEntry {
        id: "WSTG-ATHZ-04",
        framework: "WSTG",
        title: "Testing for Insecure Direct Object References",
        summary: "OWASP Web Security Testing Guide procedure for verifying object-level authorization across roles and tenants.",
        verification_focus: "Map endpoints accepting resource identifiers and replay requests across baseline and secondary user sessions.",
        remediation: "Implement per-object authorization checks tied to the authenticated principal on every controller action.",
        tags: &["wstg", "idor", "authorization", "owasp"],
    },
    StaticEntry {
        id: "WSTG-SESS-10",
        framework: "WSTG",
        title: "Testing JSON Web Tokens",
        summary: "OWASP WSTG checklist for reviewing JWT signature enforcement, claim validation, key management, and storage.",
        verification_focus: "Check signature enforcement, token expiration, cookie flags (HttpOnly, Secure, SameSite), and secret rotation.",
        remediation: "Enforce strict algorithm allowlists, short access-token TTLs, and secure cookie attributes.",
        tags: &["wstg", "jwt", "session", "cookies", "owasp"],
    },
    StaticEntry {
        id: "WSTG-CONF-07",
        framework: "WSTG",
        title: "Test HTTP Strict Transport Security & Security Headers",
        summary: "OWASP WSTG verification of browser hardening headers including HSTS, CSP, X-Content-Type-Options, and Referrer-Policy.",
        verification_focus: "Inspect captured response headers in HTTP History for missing transport and framing protections.",
        remediation: "Configure HSTS with preload, strict CSP, X-Content-Type-Options: nosniff, and frame-ancestors restrictions.",
        tags: &["wstg", "headers", "hsts", "csp", "config"],
    },
    StaticEntry {
        id: "WSTG-INPV-05",
        framework: "WSTG",
        title: "Testing for Input Validation & Query Safety",
        summary: "OWASP WSTG guidance for verifying query parameterization and structured input validation across API parameters.",
        verification_focus: "Review request parameters, JSON bodies, and headers for strict schema validation and safe error handling.",
        remediation: "Adopt parameterized queries, strict server-side input validation, and generic client-facing error responses.",
        tags: &["wstg", "input-validation", "sqli", "api", "owasp"],
    },
    StaticEntry {
        id: "T1190",
        framework: "ATT&CK",
        title: "Public-Facing Application Exposure Assessment",
        summary: "MITRE ATT&CK technique covering weaknesses in internet-facing web applications, APIs, and gateways.",
        verification_focus: "Inventory exposed origins, versions, and authentication boundaries in the Asset Graph and verify patch posture.",
        remediation: "Patch exposed services promptly, place sensitive admin panels behind VPN/zero-trust, and enforce WAF + least privilege.",
        tags: &["attack", "mitre", "web", "exposure", "initial-access"],
    },
    StaticEntry {
        id: "T1552",
        framework: "ATT&CK",
        title: "Unsecured Credentials Review",
        summary: "MITRE ATT&CK technique addressing credentials inadvertently stored in source, configs, responses, or environment variables.",
        verification_focus: "Check captured responses and workspace artifacts for leaked tokens, API keys, or debug environment dumps.",
        remediation: "Rotate exposed secrets, seal credentials in an encrypted vault, and enable automated secret scanning in CI.",
        tags: &["attack", "mitre", "credentials", "secrets", "vault"],
    },
    StaticEntry {
        id: "T1078",
        framework: "ATT&CK",
        title: "Valid Accounts & Privilege Boundary Review",
        summary: "MITRE ATT&CK technique covering misuse of legitimate user or service credentials across privilege tiers.",
        verification_focus: "Validate role separation between standard users and administrative endpoints using Role Diff.",
        remediation: "Enforce least privilege, MFA, short session lifetimes, and anomaly monitoring on privileged accounts.",
        tags: &["attack", "mitre", "accounts", "auth", "privilege"],
    },
];

/// Search the embedded offline taxonomy pack by exact ID, framework filter (`CWE`, `WSTG`/`OWASP`,
/// `ATT&CK`/`MITRE`), or normalized keyword relevance.
#[must_use]
pub fn search_knowledge(query: &str, framework: Option<&str>, limit: usize) -> Vec<KnowledgeEntry> {
    if limit == 0 {
        return Vec::new();
    }

    let q_raw = query.trim().to_ascii_lowercase();
    let q_norm = normalize_token(&q_raw);
    let fw_filter = framework.and_then(normalize_framework_filter);

    let mut seen_tokens: HashSet<&str> = HashSet::new();
    let tokens: Vec<&str> = q_raw
        .split_whitespace()
        .map(normalize_token)
        .filter(|tok| !tok.is_empty() && seen_tokens.insert(*tok))
        .collect();

    let mut scored: Vec<(i32, KnowledgeEntry)> = TAXONOMY_PACK
        .iter()
        .filter(|entry| {
            fw_filter
                .as_deref()
                .is_none_or(|fw| entry.framework.eq_ignore_ascii_case(fw))
        })
        .filter_map(|entry| {
            let score = if q_raw.is_empty() {
                1
            } else if tokens.is_empty() {
                0
            } else {
                score_entry(entry, q_norm, &tokens)
            };
            if score > 0 {
                Some((
                    score,
                    KnowledgeEntry {
                        id: entry.id.to_string(),
                        framework: entry.framework.to_string(),
                        title: entry.title.to_string(),
                        summary: entry.summary.to_string(),
                        verification_focus: entry.verification_focus.to_string(),
                        remediation: entry.remediation.to_string(),
                        tags: entry.tags.iter().map(|t| (*t).to_string()).collect(),
                    },
                ))
            } else {
                None
            }
        })
        .collect();

    scored.sort_by(|a, b| b.0.cmp(&a.0).then_with(|| a.1.id.cmp(&b.1.id)));
    scored
        .into_iter()
        .take(limit)
        .map(|(_, entry)| entry)
        .collect()
}

fn normalize_token(raw: &str) -> &str {
    raw.trim_matches(|c: char| !c.is_ascii_alphanumeric())
}

fn normalize_framework_filter(raw: &str) -> Option<String> {
    let clean = raw.trim().to_ascii_lowercase();
    if clean.is_empty() || clean == "all" {
        return None;
    }
    let mapped = match clean.as_str() {
        "cwe" => "cwe",
        "wstg" | "owasp" | "owasp wstg" | "owasp-wstg" => "wstg",
        "att&ck" | "attack" | "mitre" | "mitre att&ck" | "mitre-attack" | "mitre attack" => {
            "att&ck"
        }
        other => other,
    };
    Some(mapped.to_string())
}

fn score_entry(entry: &StaticEntry, q_norm: &str, tokens: &[&str]) -> i32 {
    let id_low = entry.id.to_ascii_lowercase();
    if !q_norm.is_empty() && id_low == q_norm {
        return 1000;
    }
    let mut score: i32 = 0;
    if !q_norm.is_empty() && id_low.contains(q_norm) {
        score = score.saturating_add(300);
    }
    let title_low = entry.title.to_ascii_lowercase();
    let summary_low = entry.summary.to_ascii_lowercase();
    let focus_low = entry.verification_focus.to_ascii_lowercase();
    let rem_low = entry.remediation.to_ascii_lowercase();

    for tok in tokens {
        if id_low == *tok {
            score = score.saturating_add(500);
        } else if id_low.contains(tok) {
            score = score.saturating_add(120);
        }
        if entry.tags.iter().any(|t| t.contains(tok)) {
            score = score.saturating_add(80);
        }
        if title_low.contains(tok) {
            score = score.saturating_add(60);
        }
        if focus_low.contains(tok) {
            score = score.saturating_add(30);
        }
        if summary_low.contains(tok) || rem_low.contains(tok) {
            score = score.saturating_add(20);
        }
    }
    score
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn exact_id_and_keyword_search_rank_expected_entries_first() {
        let exact = search_knowledge("CWE-639", None, 5);
        assert_eq!(exact.first().map(|e| e.id.as_str()), Some("CWE-639"));

        let jwt = search_knowledge("jwt", Some("WSTG"), 5);
        assert_eq!(jwt.first().map(|e| e.id.as_str()), Some("WSTG-SESS-10"));

        let all = search_knowledge("", None, 50);
        assert!(all.len() >= 12);
    }

    #[test]
    fn natural_language_punctuation_verification_focus_aliases_and_zero_limit() {
        let q1 = search_knowledge("What is CWE-639?", None, 5);
        assert_eq!(q1.first().map(|e| e.id.as_str()), Some("CWE-639"));

        let q2 = search_knowledge("Explain (XSS)!", None, 5);
        assert_eq!(q2.first().map(|e| e.id.as_str()), Some("CWE-79"));

        let q3 = search_knowledge("cwe-89,", None, 5);
        assert_eq!(q3.first().map(|e| e.id.as_str()), Some("CWE-89"));

        let empty_limit = search_knowledge("jwt", None, 0);
        assert!(empty_limit.is_empty());

        let mitre = search_knowledge("", Some("mitre"), 10);
        assert!(!mitre.is_empty());
        assert!(mitre.iter().all(|e| e.framework == "ATT&CK"));

        let attack = search_knowledge("", Some("attack"), 10);
        assert_eq!(attack.len(), mitre.len());

        let owasp = search_knowledge("", Some("owasp"), 10);
        assert!(!owasp.is_empty());
        assert!(owasp.iter().all(|e| e.framework == "WSTG"));

        let focus = search_knowledge("Repeater Role Diff", None, 5);
        assert_eq!(focus.first().map(|e| e.id.as_str()), Some("CWE-639"));

        let focus_sqli = search_knowledge("database error suppression", None, 5);
        assert_eq!(focus_sqli.first().map(|e| e.id.as_str()), Some("CWE-89"));
    }

    #[test]
    fn repeated_tokens_are_deduplicated_and_cannot_inflate_or_overflow() {
        let repeated_query = "jwt ".repeat(5000);
        let repeated_hits = search_knowledge(&repeated_query, None, 5);
        let single_hits = search_knowledge("jwt", None, 5);
        assert_eq!(repeated_hits, single_hits);

        // Repeated weak token must not outrank exact ID match
        let query = format!("{} CWE-639", "redirect ".repeat(200));
        let hits = search_knowledge(&query, None, 3);
        assert_eq!(hits.first().map(|e| e.id.as_str()), Some("CWE-639"));
    }
}
