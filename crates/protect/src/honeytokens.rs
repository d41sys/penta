//! Canary / Honeytoken Manager for zero-false-positive secret leak & AI exfiltration detection.
//!
//! Supports:
//! 1. Defensive honeytokens planted in `.env`, staging configs, or repos (wired to OAST callback URLs).
//! 2. Deterministic AI red-team canary proofs (Suite 5: OWASP LLM01/LLM02/ASI prompt-injection exfil).

use std::collections::{BTreeMap, HashMap};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use base64::Engine;
use base64::engine::general_purpose::{STANDARD, STANDARD_NO_PAD, URL_SAFE, URL_SAFE_NO_PAD};
use domain::{Actor, EventBus, EventKind, HoneytokenRow, ProtectionAuditRow, WorkspaceStore};
use rand::RngCore;
use serde::{Deserialize, Serialize};
use serde_json::json;

use crate::audit::{AuditDecision, ProtectionAuditEntry, ProtectionAuditLog, now_ms};

/// How long after an alarm further hits on the same canary are only counted.
const ALARM_QUIET: Duration = Duration::from_secs(60);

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
            if carries(text, &canary_forms(&rec.decoy_value)) {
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
                        trigger_detail(&rec.label, surface),
                    );
                }
                if let Some(bus) = bus {
                    publish_trigger(bus, &rec.id, &rec.label, &rec.placement, surface);
                }
                triggers.push(trig);
            }
        }
        triggers
    }
}

/// The canaries saved in a workspace, as a listener checks them: read afresh on every call, so
/// one minted meanwhile counts and a deleted one no longer does. Hits are kept in the store.
#[derive(Debug)]
pub struct StoredHoneytokens {
    store: WorkspaceStore,
    bus: EventBus,
    /// When each canary last raised an alarm, and whether its audit entry was written.
    alarmed: Mutex<HashMap<String, (Instant, bool)>>,
}

impl StoredHoneytokens {
    #[must_use]
    pub fn new(store: WorkspaceStore, bus: EventBus) -> Self {
        Self {
            store,
            bus,
            alarmed: Mutex::default(),
        }
    }

    /// The labels of the saved canaries found in `parts`, each masked there so that the value is
    /// not kept or shown. Every call with a canary counts one hit; the event and the audit entry
    /// are written at most once per canary in [`ALARM_QUIET`]. When the canaries cannot be read,
    /// every part is blanked, since any of them may hold one.
    pub fn catch(&self, parts: &mut [&mut String], surface: &str) -> Vec<String> {
        let Ok(rows) = self.store.list_honeytoken_rows() else {
            for part in parts.iter_mut().filter(|part| !part.is_empty()) {
                **part = "[not kept: the honeytokens could not be read]".to_string();
            }
            return Vec::new();
        };
        let mut labels = Vec::new();
        for row in rows {
            let mut forms = canary_forms(&row.decoy_value);
            if !parts.iter().any(|part| carries(part, &forms)) {
                continue;
            }
            // Longest first: the whole URL before the path token inside it.
            forms.sort_by_key(|form| std::cmp::Reverse(form.len()));
            for part in parts.iter_mut() {
                for form in &forms {
                    if part.contains(form.as_str()) {
                        **part = part.replace(form.as_str(), "[canary]");
                    }
                }
            }
            // A store that cannot be written must not hide the hit: the alarm is still raised.
            let _ = self.store.count_honeytoken_hit(&row.id);
            self.alarm(&row, surface);
            labels.push(row.label);
        }
        labels
    }

    fn alarm(&self, row: &HoneytokenRow, surface: &str) {
        let mut alarmed = self
            .alarmed
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let raised = alarmed
            .get(&row.id)
            .copied()
            .filter(|(at, _)| at.elapsed() < ALARM_QUIET);
        if matches!(raised, Some((_, true))) {
            return;
        }
        let audited = self.store.append_protection_audit_row(|last| {
            let tip = last.map(|r| {
                (
                    u64::try_from(r.seq).unwrap_or(0),
                    u64::try_from(r.timestamp_ms).unwrap_or(0),
                    r.entry_hash.as_str(),
                )
            });
            let entry = ProtectionAuditEntry::after(
                tip,
                "honeytoken".to_string(),
                "canary_triggered".to_string(),
                row.id.clone(),
                AuditDecision::Detected,
                trigger_detail(&row.label, surface),
            );
            ProtectionAuditRow {
                seq: i64::try_from(entry.seq).unwrap_or(i64::MAX),
                timestamp_ms: i64::try_from(entry.timestamp_ms).unwrap_or(i64::MAX),
                actor: entry.actor,
                action: entry.action,
                resource: entry.resource,
                decision: entry.decision.as_canonical_str().to_string(),
                detail: entry.detail,
                prev_hash: entry.prev_hash,
                entry_hash: entry.entry_hash,
            }
        });
        // An entry that could not be written is tried again on the next hit; the event is not
        // raised again.
        let at = raised.map_or_else(Instant::now, |(at, _)| at);
        alarmed.insert(row.id.clone(), (at, audited.is_ok()));
        if raised.is_none() {
            publish_trigger(&self.bus, &row.id, &row.label, &row.placement, surface);
        }
    }
}

fn trigger_detail(label: &str, surface: &str) -> String {
    format!("Canary '{label}' seen on surface '{surface}'")
}

fn publish_trigger(bus: &EventBus, id: &str, label: &str, placement: &str, surface: &str) {
    bus.publish_with_payload(
        Actor::System,
        EventKind::HoneytokenTriggered,
        format!("Honeytoken '{label}' triggered on {surface}"),
        json!({
            "honeytoken_id": id,
            "label": label,
            "surface": surface,
            "placement": placement,
        }),
    );
}

/// The forms `decoy_value` may arrive in: itself and its `canary-<suffix>` path token, each raw,
/// URL-encoded and Base64-encoded.
fn canary_forms(decoy_value: &str) -> Vec<String> {
    let mut forms = Vec::new();
    for needle in [Some(decoy_value), extract_canary_path_token(decoy_value)]
        .into_iter()
        .flatten()
        .filter(|needle| !needle.is_empty())
    {
        forms.extend([
            needle.to_string(),
            percent_encode_canary(needle, true),
            percent_encode_canary(needle, false),
            STANDARD.encode(needle),
            STANDARD_NO_PAD.encode(needle),
            URL_SAFE.encode(needle),
            URL_SAFE_NO_PAD.encode(needle),
        ]);
    }
    forms
}

fn carries(text: &str, forms: &[String]) -> bool {
    forms.iter().any(|form| text.contains(form.as_str()))
}

fn extract_canary_path_token(decoy_value: &str) -> Option<&str> {
    let idx = decoy_value.rfind("canary-")?;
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

    /// A store that cannot be written or read neither floods the alarm nor keeps the canary.
    #[test]
    fn a_failing_store_keeps_the_alarm_limit_and_the_mask() -> Result<(), Box<dyn std::error::Error>>
    {
        let dir = tempfile::tempdir()?;
        let path = dir.path().join("workspace.db");
        let store = WorkspaceStore::open(&path)?;
        store.upsert_honeytoken_row(&HoneytokenRow {
            id: "ht-1".to_string(),
            label: "staging".to_string(),
            kind: "generic_canary".to_string(),
            decoy_value: "decoy-value-123".to_string(),
            placement: ".env".to_string(),
            created_at_ms: 1,
            trigger_count: 0,
        })?;
        let bus = EventBus::new();
        let saved = StoredHoneytokens::new(store, bus.clone());
        let breaker = rusqlite::Connection::open(&path)?;

        breaker.execute_batch("ALTER TABLE protection_audit_log RENAME TO gone")?;
        for _ in 0..3 {
            let mut body = "x=decoy-value-123".to_string();
            assert_eq!(saved.catch(&mut [&mut body], "test"), ["staging"]);
            assert_eq!(body, "x=[canary]");
        }
        assert_eq!(bus.snapshot().len(), 1);

        breaker.execute_batch("ALTER TABLE gone RENAME TO protection_audit_log")?;
        let mut body = "decoy-value-123".to_string();
        saved.catch(&mut [&mut body], "test");
        let audited: i64 =
            breaker.query_row("SELECT count(*) FROM protection_audit_log", [], |r| {
                r.get(0)
            })?;
        assert_eq!((audited, bus.snapshot().len()), (1, 1));

        breaker.execute_batch("DROP TABLE honeytokens")?;
        let mut body = "decoy-value-123".to_string();
        assert!(saved.catch(&mut [&mut body], "test").is_empty());
        assert!(!body.contains("decoy"), "{body}");
        Ok(())
    }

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
