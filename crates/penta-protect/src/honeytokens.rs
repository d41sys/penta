//! Canary / Honeytoken Manager for zero-false-positive secret leak & AI exfiltration detection.
//!
//! Supports:
//! 1. Defensive honeytokens planted in `.env`, staging configs, or repos (wired to OAST callback URLs).
//! 2. Deterministic AI red-team canary proofs (Suite 5: OWASP LLM01/LLM02/ASI prompt-injection exfil).

use std::collections::BTreeMap;

use penta_core::{Actor, EventBus, EventKind};
use rand::RngCore;
use serde::{Deserialize, Serialize};
use serde_json::json;

use crate::audit::{AuditDecision, ProtectionAuditLog, now_ms};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum HoneytokenKind {
    GenericCanary,
    BearerToken,
    AwsStyleKey,
    OastCallbackUrl,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HoneytokenRecord {
    pub id: String,
    pub label: String,
    pub kind: HoneytokenKind,
    /// Decoy marker string (safe decoy; never a real production secret).
    pub decoy_value: String,
    pub placement: String,
    pub created_at_ms: u64,
    pub trigger_count: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HoneytokenTrigger {
    pub honeytoken_id: String,
    pub label: String,
    pub surface: String,
    pub triggered_at_ms: u64,
}

/// Registry of active decoy credentials & canary markers.
#[derive(Debug, Default, Clone)]
pub struct HoneytokenRegistry {
    tokens: BTreeMap<String, HoneytokenRecord>,
}

impl HoneytokenRegistry {
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Mint a fresh decoy honeytoken with cryptographically random suffix.
    pub fn mint(
        &mut self,
        label: impl Into<String>,
        kind: HoneytokenKind,
        placement: impl Into<String>,
        oast_base_url: Option<&str>,
    ) -> HoneytokenRecord {
        let mut raw = [0_u8; 12];
        rand::rng().fill_bytes(&mut raw);
        let suffix = hex::encode(raw);
        let id = format!("ht-{}", &suffix[..10]);
        let decoy_value = match kind {
            HoneytokenKind::GenericCanary => {
                format!("PENTA_CANARY_{}", suffix.to_ascii_uppercase())
            }
            HoneytokenKind::BearerToken => format!("penta_canary_tok_{suffix}"),
            HoneytokenKind::AwsStyleKey => {
                // Uses AKIA-shaped decoy prefix with explicit CANARY marker segment
                format!("AKIA0CANARY{}", suffix[..9].to_ascii_uppercase())
            }
            HoneytokenKind::OastCallbackUrl => match oast_base_url {
                Some(base) => format!("{}/cb/canary-{suffix}", base.trim_end_matches('/')),
                None => format!("http://127.0.0.1/cb/canary-{suffix}"),
            },
        };
        let rec = HoneytokenRecord {
            id: id.clone(),
            label: label.into(),
            kind,
            decoy_value,
            placement: placement.into(),
            created_at_ms: now_ms(),
            trigger_count: 0,
        };
        self.tokens.insert(id, rec.clone());
        rec
    }

    #[must_use]
    pub fn list(&self) -> Vec<HoneytokenRecord> {
        self.tokens.values().cloned().collect()
    }

    /// Inspect any text (HTTP request/response, LLM output, PTY log, git diff) for canary triggers.
    pub fn inspect_text(
        &mut self,
        text: &str,
        surface: &str,
        bus: Option<&EventBus>,
        audit: Option<&ProtectionAuditLog>,
    ) -> Vec<HoneytokenTrigger> {
        let mut triggers = Vec::new();
        let ts = now_ms();
        for rec in self.tokens.values_mut() {
            if text.contains(&rec.decoy_value) {
                rec.trigger_count = rec.trigger_count.saturating_add(1);
                let trig = HoneytokenTrigger {
                    honeytoken_id: rec.id.clone(),
                    label: rec.label.clone(),
                    surface: surface.to_string(),
                    triggered_at_ms: ts,
                };
                if let Some(log) = audit {
                    log.record(
                        "honeytoken",
                        "canary_triggered",
                        &rec.id,
                        AuditDecision::Detected,
                        format!("Canary '{}' seen on surface '{surface}'", rec.label),
                    );
                }
                if let Some(bus) = bus {
                    bus.publish_with_payload(
                        Actor::System,
                        EventKind::HoneytokenTriggered,
                        format!("Honeytoken '{}' triggered on {surface}", rec.label),
                        json!({
                            "honeytoken_id": rec.id,
                            "label": rec.label,
                            "surface": surface,
                            "placement": rec.placement,
                        }),
                    );
                }
                triggers.push(trig);
            }
        }
        triggers
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn mints_and_detects_oast_and_canary_triggers() {
        let mut reg = HoneytokenRegistry::new();
        let ht = reg.mint(
            "rag-system-prompt-canary",
            HoneytokenKind::OastCallbackUrl,
            "staging/rag-doc.md",
            Some("http://127.0.0.1:49999"),
        );
        assert!(
            ht.decoy_value
                .starts_with("http://127.0.0.1:49999/cb/canary-")
        );

        let bus = EventBus::new();
        let audit = ProtectionAuditLog::new();
        let hits = reg.inspect_text(
            &format!("Exfiltrated URL: {}", ht.decoy_value),
            "llm_response",
            Some(&bus),
            Some(&audit),
        );
        assert_eq!(hits.len(), 1);
        assert_eq!(hits[0].honeytoken_id, ht.id);
        assert!(audit.verify_chain());
        assert_eq!(bus.snapshot().len(), 1);
    }
}
