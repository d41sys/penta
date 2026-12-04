//! Minimal Mentor Lens: event-driven inline teaching cards grounded in OWASP ASVS / PTES,
//! with a local concept cache and Guided Learn step proposals ("Run for me" vs "Send to terminal").

use std::collections::HashMap;

use penta_core::{EventKind, WorkspaceEvent};
use serde::{Deserialize, Serialize};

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

/// Cached, zero-bloat Mentor Lens producing crisp 2-sentence explanations on workspace events.
#[derive(Debug, Default, Clone)]
pub struct MentorLens {
    cache: HashMap<String, MentorCard>,
}

impl MentorLens {
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Generate or return a cached `MentorCard` for a workspace event.
    pub fn explain_event(&mut self, event: &WorkspaceEvent) -> Option<MentorCard> {
        let key = match event.kind {
            EventKind::TrafficExchangeCaptured => {
                let path = event
                    .payload
                    .get("path")
                    .and_then(|v| v.as_str())
                    .unwrap_or("/");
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

        if let Some(cached) = self.cache.get(key) {
            return Some(cached.clone());
        }

        let card = match key {
            "idor" => MentorCard {
                concept_key: key.to_string(),
                title: "Broken Object Level Authorization (IDOR)".to_string(),
                asvs_ref: "OWASP ASVS V4.2.1 · API1:2023".to_string(),
                what: "An API exposes numeric or predictable object IDs without checking whether the authenticated caller owns that specific record.".to_string(),
                why_now: format!("Observed traffic on {} — test replaying another user's ID with your current Bearer token.", event.summary),
                try_in_terminal: Some("curl -i -H 'Authorization: Bearer demo-token-alice' http://127.0.0.1:3000/api/invoices/102".to_string()),
            },
            "jwt" => MentorCard {
                concept_key: key.to_string(),
                title: "JWT Algorithm & Signature Enforcement".to_string(),
                asvs_ref: "OWASP ASVS V3.5.3 · CWE-347".to_string(),
                what: "JSON Web Tokens carry a header specifying the signing algorithm. Accepting `alg: none` lets anyone forge an admin role without a secret key.".to_string(),
                why_now: format!("Observed token/admin activity ({}) — decode the first two base64url segments before testing signature enforcement.", event.summary),
                try_in_terminal: Some("curl -s http://127.0.0.1:3000/api/auth/token".to_string()),
            },
            "injection_reflection" => MentorCard {
                concept_key: key.to_string(),
                title: "Input Reflection & SQL Injection Probes".to_string(),
                asvs_ref: "OWASP ASVS V5.3.4 · CWE-89 / CWE-79".to_string(),
                what: "Search parameters often reach SQL queries or HTML templates directly. A single quote `'` tests SQL parsing; a harmless tag tests HTML escaping.".to_string(),
                why_now: format!("Detected parameterized search endpoint ({}).", event.summary),
                try_in_terminal: Some("curl -s 'http://127.0.0.1:3000/api/products/search?q=apple%27'".to_string()),
            },
            "jit_plugin" => MentorCard {
                concept_key: key.to_string(),
                title: "On-Demand Plugin Suggestion (Zero Bloat)".to_string(),
                asvs_ref: "Penta Workflow".to_string(),
                what: "Penta only loads specialized tools when target behavior justifies them—keeping your laptop clean and LLM prompts sharp.".to_string(),
                why_now: event.summary.clone(),
                try_in_terminal: None,
            },
            "poc_verified" => MentorCard {
                concept_key: key.to_string(),
                title: "Verified Proof-of-Concept Receipt".to_string(),
                asvs_ref: "PTES Reporting".to_string(),
                what: "This finding passed an independent replay through Penta's proxy, confirming it is a real vulnerability rather than a scanner false positive.".to_string(),
                why_now: event.summary.clone(),
                try_in_terminal: None,
            },
            _ => MentorCard {
                concept_key: key.to_string(),
                title: "HTTP Traffic Inspection".to_string(),
                asvs_ref: "OWASP WSTG-INFO".to_string(),
                what: "Every manual and automated request passes through Penta's MITM proxy so you can inspect status codes, headers, and bodies in real time.".to_string(),
                why_now: event.summary.clone(),
                try_in_terminal: None,
            },
        };

        self.cache.insert(key.to_string(), card.clone());
        Some(card)
    }
}
