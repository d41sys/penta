//! Canary / Honeytoken Manager for zero-false-positive secret leak & AI exfiltration detection.
//!
//! Supports:
//! 1. Defensive honeytokens planted in `.env`, staging configs, or repos (wired to OAST callback URLs).
//! 2. Deterministic AI red-team canary proofs (Suite 5: OWASP LLM01/LLM02/ASI prompt-injection exfil).

use std::collections::BTreeMap;
use std::sync::{Arc, Mutex};

use base64::Engine;
use base64::engine::general_purpose::{STANDARD, STANDARD_NO_PAD, URL_SAFE, URL_SAFE_NO_PAD};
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

/// Thread-safe registry of active decoy credentials & canary markers.
#[derive(Debug, Default, Clone)]
pub struct HoneytokenRegistry {
    tokens: Arc<Mutex<BTreeMap<String, HoneytokenRecord>>>,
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
        self.mint_shared(label, kind, placement, oast_base_url)
    }

    /// Mint a fresh decoy honeytoken through a shared reference (e.g., `Arc<HoneytokenRegistry>`).
    pub fn mint_shared(
        &self,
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
        let mut guard = self
            .tokens
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        guard.insert(id, rec.clone());
        rec
    }

    #[must_use]
    pub fn list(&self) -> Vec<HoneytokenRecord> {
        let guard = self
            .tokens
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        guard.values().cloned().collect()
    }

    /// Inspect any text (HTTP request/response, OAST callback path/headers/body, LLM output,
    /// PTY log, git diff) for canary triggers across raw, `canary-<suffix>` path token,
    /// URL-encoded, and Base64-encoded forms.
    pub fn inspect_text(
        &self,
        text: &str,
        surface: &str,
        bus: Option<&EventBus>,
        audit: Option<&ProtectionAuditLog>,
    ) -> Vec<HoneytokenTrigger> {
        if text.is_empty() {
            return Vec::new();
        }
        let mut triggers = Vec::new();
        let ts = now_ms();
        let mut guard = self
            .tokens
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);

        for rec in guard.values_mut() {
            if text_matches_canary(text, rec) {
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

fn text_matches_canary(text: &str, rec: &HoneytokenRecord) -> bool {
    let mut base_needles = Vec::with_capacity(2);
    base_needles.push(rec.decoy_value.as_str());
    if let Some(canary_token) = extract_canary_path_token(&rec.decoy_value) {
        base_needles.push(canary_token);
    }

    for needle in base_needles {
        if needle.is_empty() {
            continue;
        }
        if text.contains(needle) {
            return true;
        }
        let url_upper = percent_encode_canary(needle, true);
        if url_upper != needle && text.contains(&url_upper) {
            return true;
        }
        let url_lower = percent_encode_canary(needle, false);
        if url_lower != needle && text.contains(&url_lower) {
            return true;
        }
        let b64_std = STANDARD.encode(needle.as_bytes());
        if text.contains(&b64_std) {
            return true;
        }
        let b64_std_np = STANDARD_NO_PAD.encode(needle.as_bytes());
        if text.contains(&b64_std_np) {
            return true;
        }
        let b64_url = URL_SAFE.encode(needle.as_bytes());
        if text.contains(&b64_url) {
            return true;
        }
        let b64_url_np = URL_SAFE_NO_PAD.encode(needle.as_bytes());
        if text.contains(&b64_url_np) {
            return true;
        }
    }
    false
}

fn extract_canary_path_token(decoy_value: &str) -> Option<&str> {
    let idx = decoy_value.find("canary-")?;
    let rest = &decoy_value[idx..];
    let token = rest.split(['/', '?', '#', ' ']).next()?;
    if token.len() > "canary-".len() {
        Some(token)
    } else {
        None
    }
}

fn percent_encode_canary(s: &str, uppercase: bool) -> String {
    let mut out = String::with_capacity(s.len().saturating_mul(3));
    for b in s.bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'~') {
            out.push(char::from(b));
        } else if uppercase {
            out.push_str(&format!("%{b:02X}"));
        } else {
            out.push_str(&format!("%{b:02x}"));
        }
    }
    out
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

    #[test]
    fn detects_canary_path_token_url_encoded_and_base64_variants()
    -> Result<(), Box<dyn std::error::Error>> {
        let reg = Arc::new(HoneytokenRegistry::new());
        let ht = reg.mint_shared(
            "oast-canary-encoding-test",
            HoneytokenKind::OastCallbackUrl,
            ".env.staging",
            Some("http://127.0.0.1:45555"),
        );
        let token = extract_canary_path_token(&ht.decoy_value).ok_or("canary token")?;

        // 1. Path token only (as seen on OAST HTTP request path)
        let h1 = reg.inspect_text(
            &format!("GET /cb/{token}?src=ssrf"),
            "oast_callback",
            None,
            None,
        );
        assert_eq!(h1.len(), 1);

        // 2. URL-encoded full URL (lowercase + uppercase)
        let url_lower = percent_encode_canary(&ht.decoy_value, false);
        let url_upper = percent_encode_canary(&ht.decoy_value, true);
        assert_eq!(
            reg.inspect_text(&format!("leak={url_lower}"), "proxy", None, None)
                .len(),
            1
        );
        assert_eq!(
            reg.inspect_text(&format!("leak={url_upper}"), "proxy", None, None)
                .len(),
            1
        );

        // 3. Base64-encoded canary token and full URL
        let b64_token = URL_SAFE_NO_PAD.encode(token.as_bytes());
        let b64_full = STANDARD.encode(ht.decoy_value.as_bytes());
        assert_eq!(
            reg.inspect_text(&format!("b64={b64_token}"), "llm", None, None)
                .len(),
            1
        );
        assert_eq!(
            reg.inspect_text(&format!("b64={b64_full}"), "llm", None, None)
                .len(),
            1
        );

        let listed = reg.list();
        assert_eq!(listed.len(), 1);
        assert_eq!(listed[0].trigger_count, 5);
        Ok(())
    }
}
