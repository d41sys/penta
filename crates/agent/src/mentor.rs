//! Minimal Mentor Lens: event-driven inline teaching cards grounded in OWASP ASVS / PTES,
//! with a local static concept template cache and per-event contextual guidance.

use std::collections::HashMap;

use domain::{EventKind, WorkspaceEvent};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use url::Url;

const DEFAULT_LAB_ORIGIN: &str = "http://127.0.0.1:3000";

/// Compact inline learning card surfaced by the Mentor Lens beside every agent step.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MentorCard {
    pub concept_key: String,
    pub title: String,
    pub asvs_ref: String,
    pub what: String,
    pub why_now: String,
    /// Annotated command pasted into the built-in terminal (never auto-executed).
    pub try_in_terminal: Option<String>,
}

/// Guided Learn Mode proposal pausing before active execution so beginners can choose how to proceed.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GuidedStepProposal {
    pub step_id: String,
    pub summary: String,
    pub command: String,
    pub mentor: MentorCard,
}

#[derive(Debug, Clone)]
struct ConceptTemplate {
    concept_key: String,
    title: String,
    asvs_ref: String,
    what: String,
}

/// Cached, zero-bloat Mentor Lens producing crisp 2-sentence explanations on workspace events.
#[derive(Debug, Default, Clone)]
pub struct MentorLens {
    cache: HashMap<String, ConceptTemplate>,
}

impl MentorLens {
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Generate a `MentorCard` for a workspace event using cached static concept templates
    /// combined with fresh per-event `why_now` and target-origin `try_in_terminal`.
    pub fn explain_event(&mut self, event: &WorkspaceEvent) -> Option<MentorCard> {
        let key = match event.kind {
            EventKind::TrafficExchangeCaptured => {
                let path = event
                    .payload
                    .get("path")
                    .and_then(|v| v.as_str())
                    .unwrap_or("/")
                    .to_ascii_lowercase();
                if path.contains("invoice") {
                    "idor"
                } else if path.contains("token") || path.contains("admin") {
                    "jwt"
                } else if path.contains("search") {
                    "injection_reflection"
                } else {
                    "http_traffic"
                }
            }
            EventKind::PluginSuggested => "jit_plugin",
            EventKind::FindingVerified => "poc_verified",
            _ => return None,
        };

        let template = self
            .cache
            .entry(key.to_string())
            .or_insert_with(|| build_template(key))
            .clone();

        let origin =
            extract_target_origin(&event.payload).unwrap_or_else(|| DEFAULT_LAB_ORIGIN.to_string());

        let (why_now, try_in_terminal) = match key {
            "idor" => (
                format!(
                    "Observed traffic on {} — test replaying another user's ID with your current Bearer token.",
                    event.summary
                ),
                Some(format!(
                    "curl -i -H 'Authorization: Bearer demo-token-alice' '{origin}/api/invoices/102'"
                )),
            ),
            "jwt" => (
                format!(
                    "Observed token/admin activity ({}) — decode the first two base64url segments before testing signature enforcement.",
                    event.summary
                ),
                Some(format!("curl -s '{origin}/api/auth/token'")),
            ),
            "injection_reflection" => (
                format!(
                    "Detected parameterized search endpoint ({}).",
                    event.summary
                ),
                Some(format!("curl -s '{origin}/api/products/search?q=apple%27'")),
            ),
            _ => (event.summary.clone(), None),
        };

        Some(MentorCard {
            concept_key: template.concept_key,
            title: template.title,
            asvs_ref: template.asvs_ref,
            what: template.what,
            why_now,
            try_in_terminal,
        })
    }
}

fn build_template(key: &str) -> ConceptTemplate {
    match key {
        "idor" => ConceptTemplate {
            concept_key: key.to_string(),
            title: "Broken Object Level Authorization (IDOR)".to_string(),
            asvs_ref: "OWASP ASVS v5.0 8.2.2 · API1:2023".to_string(),
            what: "An API exposes numeric or predictable object IDs without checking whether the authenticated caller owns that specific record.".to_string(),
        },
        "jwt" => ConceptTemplate {
            concept_key: key.to_string(),
            title: "JWT Algorithm & Signature Enforcement".to_string(),
            asvs_ref: "OWASP ASVS v5.0 9.1.2 · CWE-347".to_string(),
            what: "JSON Web Tokens carry a header specifying the signing algorithm. Accepting `alg: none` lets anyone forge an admin role without a secret key.".to_string(),
        },
        "injection_reflection" => ConceptTemplate {
            concept_key: key.to_string(),
            title: "Input Reflection & SQL Injection Probes".to_string(),
            asvs_ref: "OWASP ASVS v5.0 1.2.4 / 1.2.1 · CWE-89 / CWE-79".to_string(),
            what: "Search parameters often reach SQL queries or HTML templates directly. A single quote `'` tests SQL parsing; a harmless tag tests HTML escaping.".to_string(),
        },
        "jit_plugin" => ConceptTemplate {
            concept_key: key.to_string(),
            title: "On-Demand Plugin Suggestion (Zero Bloat)".to_string(),
            asvs_ref: "Penta Workflow".to_string(),
            what: "Penta only loads specialized tools when target behavior justifies them—keeping your laptop clean and LLM prompts sharp.".to_string(),
        },
        "poc_verified" => ConceptTemplate {
            concept_key: key.to_string(),
            title: "Verified Proof-of-Concept Receipt".to_string(),
            asvs_ref: "PTES Reporting".to_string(),
            what: "This finding passed an independent replay through Penta's proxy, confirming it is a real vulnerability rather than a scanner false positive.".to_string(),
        },
        _ => ConceptTemplate {
            concept_key: key.to_string(),
            title: "HTTP Traffic Inspection".to_string(),
            asvs_ref: "OWASP WSTG-INFO".to_string(),
            what: "Every manual and automated request passes through Penta's MITM proxy so you can inspect status codes, headers, and bodies in real time.".to_string(),
        },
    }
}

fn extract_target_origin(payload: &Value) -> Option<String> {
    for field in ["origin", "base_url", "target_url", "url"] {
        if let Some(raw) = payload.get(field).and_then(Value::as_str)
            && let Some(origin) = parse_http_origin(raw)
        {
            return Some(origin);
        }
    }

    if let Some(host) = payload
        .get("host")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|h| !h.is_empty())
    {
        if host.contains("://") {
            return parse_http_origin(host);
        }
        let scheme = payload
            .get("scheme")
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| s.eq_ignore_ascii_case("http") || s.eq_ignore_ascii_case("https"))
            .map(str::to_ascii_lowercase)
            .unwrap_or_else(|| {
                if host.ends_with(":443") {
                    "https".to_string()
                } else {
                    "http".to_string()
                }
            });
        return parse_http_origin(&format!("{scheme}://{host}"));
    }

    None
}

fn parse_http_origin(raw: &str) -> Option<String> {
    let parsed = Url::parse(raw.trim()).ok()?;
    if !matches!(parsed.scheme(), "http" | "https") {
        return None;
    }
    parsed.host_str()?;
    let origin = parsed.origin().ascii_serialization();
    if origin == "null" { None } else { Some(origin) }
}

#[cfg(test)]
mod tests {
    use super::*;
    use domain::{Actor, EventBus};
    use serde_json::json;

    #[test]
    fn mentor_updates_why_now_per_event_matches_case_insensitively_and_uses_payload_origin() {
        let mut mentor = MentorLens::new();
        let bus = EventBus::new();

        let ev1 = bus.publish_with_payload(
            Actor::System,
            EventKind::TrafficExchangeCaptured,
            "GET /API/Invoices/101 -> 200",
            json!({ "path": "/API/Invoices/101", "origin": "https://staging.target.test:8443" }),
        );
        let ev2 = bus.publish_with_payload(
            Actor::System,
            EventKind::TrafficExchangeCaptured,
            "GET /API/Invoices/205 -> 200",
            json!({ "path": "/API/Invoices/205", "url": "https://other.target.test/API/Invoices/205" }),
        );

        let c1 = mentor.explain_event(&ev1);
        let c2 = mentor.explain_event(&ev2);
        assert!(c1.is_some());
        assert!(c2.is_some());
        if let (Some(c1), Some(c2)) = (c1, c2) {
            assert_eq!(c1.concept_key, "idor");
            assert_eq!(c2.concept_key, "idor");
            assert_eq!(c1.title, c2.title);
            assert!(c1.why_now.contains("101"));
            assert!(c2.why_now.contains("205"));
            assert!(!c2.why_now.contains("101"));
            assert!(
                c1.try_in_terminal
                    .as_deref()
                    .is_some_and(|cmd| cmd.contains("https://staging.target.test:8443"))
            );
            assert!(
                c2.try_in_terminal
                    .as_deref()
                    .is_some_and(|cmd| cmd.contains("https://other.target.test"))
            );
        }

        let admin_ev = bus.publish_with_payload(
            Actor::System,
            EventKind::TrafficExchangeCaptured,
            "GET /Admin/flag -> 401",
            json!({ "path": "/Admin/flag" }),
        );
        let admin_card = mentor.explain_event(&admin_ev);
        assert_eq!(
            admin_card.as_ref().map(|c| c.concept_key.as_str()),
            Some("jwt")
        );
        assert!(
            admin_card
                .as_ref()
                .and_then(|c| c.try_in_terminal.as_deref())
                .is_some_and(|cmd| cmd.contains("http://127.0.0.1:3000"))
        );

        let search_ev = bus.publish_with_payload(
            Actor::System,
            EventKind::TrafficExchangeCaptured,
            "GET /Search?q=1 -> 200",
            json!({ "path": "/Search?q=1", "host": "lab.internal:9000" }),
        );
        let search_card = mentor.explain_event(&search_ev);
        assert_eq!(
            search_card.as_ref().map(|c| c.concept_key.as_str()),
            Some("injection_reflection")
        );
        assert!(
            search_card
                .as_ref()
                .and_then(|c| c.try_in_terminal.as_deref())
                .is_some_and(|cmd| cmd.contains("http://lab.internal:9000"))
        );
    }

    #[test]
    fn mentor_ignores_non_http_origin_and_falls_back_cleanly() {
        let mut mentor = MentorLens::new();
        let bus = EventBus::new();

        let ev = bus.publish_with_payload(
            Actor::System,
            EventKind::TrafficExchangeCaptured,
            "GET /api/invoices/7 -> 200",
            json!({ "path": "/api/invoices/7", "origin": "javascript:alert(1)" }),
        );
        let card = mentor.explain_event(&ev);
        assert!(
            card.as_ref()
                .and_then(|c| c.try_in_terminal.as_deref())
                .is_some_and(|cmd| cmd.contains("http://127.0.0.1:3000"))
        );
    }
}
