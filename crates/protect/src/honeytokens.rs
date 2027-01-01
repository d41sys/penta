//! Canary / Honeytoken Manager for zero-false-positive secret leak & AI exfiltration detection.
//!
//! Supports:
//! 1. Defensive honeytokens planted in `.env`, staging configs, or repos (wired to OAST callback URLs).
//! 2. Deterministic AI red-team canary proofs (Suite 5: OWASP LLM01/LLM02/ASI prompt-injection exfil).

use std::collections::{BTreeSet, HashMap};
use std::sync::Mutex;
use std::time::{Duration, Instant};

use base64::Engine;
use base64::engine::general_purpose::{STANDARD, STANDARD_NO_PAD, URL_SAFE, URL_SAFE_NO_PAD};
use domain::{Actor, EventBus, EventKind, HoneytokenRow, StoreError, WorkspaceStore};
use rand::RngCore;
use serde::{Deserialize, Serialize};
use serde_json::json;

use crate::audit::{AuditDecision, append_to_store, now_ms};

/// What an alarm is called in the audit log.
const CANARY_ACTION: &str = "canary_triggered";

/// The place of a hit that came in as a callback to Penta's collaborator.
pub const CALLBACK_SURFACE: &str = "oast_callback";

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

impl HoneytokenKind {
    /// Its name in the store and in JSON.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::GenericCanary => "generic_canary",
            Self::BearerToken => "bearer_token",
            Self::AwsStyleKey => "aws_style_key",
            Self::OastCallbackUrl => "oast_callback_url",
        }
    }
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

/// As it is saved in a workspace.
impl From<HoneytokenRecord> for HoneytokenRow {
    fn from(minted: HoneytokenRecord) -> Self {
        Self {
            id: minted.id,
            label: minted.label,
            kind: minted.kind.as_str().to_string(),
            decoy_value: minted.decoy_value,
            placement: minted.placement,
            created_at_ms: i64::try_from(minted.created_at_ms).unwrap_or(i64::MAX),
            trigger_count: i64::try_from(minted.trigger_count).unwrap_or(i64::MAX),
        }
    }
}

/// Mints decoy credentials & canary markers.
#[derive(Debug, Default, Clone)]
pub struct HoneytokenRegistry;

impl HoneytokenRegistry {
    #[must_use]
    pub fn new() -> Self {
        Self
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
        HoneytokenRecord {
            id,
            label: label.into(),
            kind,
            decoy_value,
            placement: placement.into(),
            created_at_ms: now_ms(),
            trigger_count: 0,
        }
    }
}

/// A canary saved in a workspace, with every form it may be seen in.
#[derive(Debug)]
pub struct SavedCanary {
    row: HoneytokenRow,
    forms: Vec<String>,
}

impl SavedCanary {
    fn new(row: HoneytokenRow) -> Self {
        let mut forms = canary_forms(&row.decoy_value);
        // Longest first: the whole URL before the path token inside it.
        forms.sort_by_key(|form| std::cmp::Reverse(form.len()));
        Self { row, forms }
    }

    #[must_use]
    pub fn row(&self) -> &HoneytokenRow {
        &self.row
    }

    /// Whether `text` holds the canary: raw, URL-encoded or Base64-encoded on its own.
    #[must_use]
    pub fn is_in(&self, text: &str) -> bool {
        carries(text, &self.forms)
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
    /// are written at most once per canary in [`ALARM_QUIET`].
    ///
    /// # Errors
    /// The canaries cannot be read: nothing was masked, and any part may hold one.
    pub fn catch(
        &self,
        parts: &mut [&mut String],
        surface: &str,
    ) -> Result<Vec<String>, StoreError> {
        let mut labels = Vec::new();
        for canary in self.saved()? {
            if !parts.iter().any(|part| canary.is_in(part)) {
                continue;
            }
            for part in parts.iter_mut() {
                for form in &canary.forms {
                    if part.contains(form.as_str()) {
                        **part = part.replace(form.as_str(), "[canary]");
                    }
                }
            }
            self.hit(&canary.row, surface);
            labels.push(canary.row.label);
        }
        Ok(labels)
    }

    /// The canaries saved now.
    ///
    /// # Errors
    /// They cannot be read.
    pub fn saved(&self) -> Result<Vec<SavedCanary>, StoreError> {
        let rows = self.store.list_honeytoken_rows()?;
        Ok(rows.into_iter().map(SavedCanary::new).collect())
    }

    /// Count one hit on a canary and raise the alarm, as [`Self::catch`] does.
    pub fn hit(&self, row: &HoneytokenRow, surface: &str) {
        // A store that cannot be written must not hide the hit: the alarm is still raised.
        let _ = self.store.count_honeytoken_hit(&row.id);
        self.alarm(row, surface);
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
        let audited = append_to_store(
            &self.store,
            ("honeytoken", CANARY_ACTION, &row.id),
            AuditDecision::Detected,
            &trigger_detail(&row.label, surface),
        );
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
    format!("Canary '{label}' {SEEN_ON}{surface}'")
}

/// What stands before the place in an alarm's audit entry.
const SEEN_ON: &str = "seen on surface '";

/// Where and when one canary was seen.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct CanarySightings {
    pub id: String,
    pub label: String,
    pub placement: String,
    pub hits: i64,
    pub first_ms: Option<i64>,
    pub last_ms: Option<i64>,
    /// The addresses that called back with it and the other places it turned up in.
    pub seen_at: BTreeSet<String>,
}

/// Every saved canary with what the workspace recorded of its hits: callbacks by their sender,
/// alarms by their place. Callbacks are filed by the canary's label, so canaries of one name
/// share them.
///
/// # Errors
/// The workspace cannot be read.
pub fn canary_sightings(store: &WorkspaceStore) -> Result<Vec<CanarySightings>, StoreError> {
    let rows = store.list_honeytoken_rows()?;
    if rows.is_empty() {
        return Ok(Vec::new());
    }
    let callbacks = store.all_oast_callbacks()?;
    let alarms = store.list_protection_audit_rows()?;
    Ok(rows
        .into_iter()
        .map(|row| {
            let called = callbacks
                .iter()
                .filter(|callback| !row.label.is_empty() && callback.label == row.label)
                .map(|callback| {
                    let sender = callback.remote_addr.parse().map_or_else(
                        |_| callback.remote_addr.clone(),
                        |addr: std::net::SocketAddr| addr.ip().to_string(),
                    );
                    (callback.timestamp_ms, Some(sender))
                });
            let alarmed = alarms
                .iter()
                .filter(|entry| entry.action == CANARY_ACTION && entry.resource == row.id)
                .map(|entry| {
                    let place = entry
                        .detail
                        .rsplit_once(SEEN_ON)
                        .map(|(_, place)| place.trim_end_matches('\''))
                        // The callbacks above say who sent it.
                        .filter(|place| *place != CALLBACK_SURFACE);
                    (entry.timestamp_ms, place.map(str::to_string))
                });
            let mut sightings = CanarySightings {
                id: row.id.clone(),
                label: row.label.clone(),
                placement: row.placement.clone(),
                hits: row.trigger_count,
                first_ms: None,
                last_ms: None,
                seen_at: BTreeSet::new(),
            };
            for (at, place) in called.chain(alarmed) {
                sightings.first_ms = Some(sightings.first_ms.map_or(at, |first| first.min(at)));
                sightings.last_ms = sightings.last_ms.max(Some(at));
                sightings.seen_at.extend(place);
            }
            sightings
        })
        .collect())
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

    /// A store that cannot be written or read neither floods the alarm nor passes for one without canaries.
    #[test]
    fn a_failing_store_keeps_the_alarm_limit_and_is_told() -> Result<(), Box<dyn std::error::Error>>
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
            assert_eq!(saved.catch(&mut [&mut body], "test")?, ["staging"]);
            assert_eq!(body, "x=[canary]");
        }
        assert_eq!(bus.snapshot().len(), 1);

        breaker.execute_batch("ALTER TABLE gone RENAME TO protection_audit_log")?;
        let mut body = "decoy-value-123".to_string();
        saved.catch(&mut [&mut body], "test")?;
        let audited: i64 =
            breaker.query_row("SELECT count(*) FROM protection_audit_log", [], |r| {
                r.get(0)
            })?;
        assert_eq!((audited, bus.snapshot().len()), (1, 1));

        breaker.execute_batch("DROP TABLE honeytokens")?;
        assert!(saved.catch(&mut [], "test").is_err());
        Ok(())
    }

    #[test]
    fn mints_and_detects_oast_canary() {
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

        assert!(carries(
            &format!("Exfiltrated URL: {}", ht.decoy_value),
            &canary_forms(&ht.decoy_value)
        ));
    }

    #[test]
    fn detects_canary_path_token_url_encoded_and_base64_variants()
    -> Result<(), Box<dyn std::error::Error>> {
        let ht = HoneytokenRegistry::new().mint_shared(
            "oast-canary-encoding-test",
            HoneytokenKind::OastCallbackUrl,
            ".env.staging",
            Some("http://127.0.0.1:45555"),
        );
        let token = extract_canary_path_token(&ht.decoy_value).ok_or("canary token")?;
        let forms = canary_forms(&ht.decoy_value);

        // 1. Path token only (as seen on OAST HTTP request path)
        assert!(carries(&format!("GET /cb/{token}?src=ssrf"), &forms));

        // 2. URL-encoded full URL (lowercase + uppercase)
        let url_lower = percent_encode_canary(&ht.decoy_value, false);
        let url_upper = percent_encode_canary(&ht.decoy_value, true);
        assert!(carries(&format!("leak={url_lower}"), &forms));
        assert!(carries(&format!("leak={url_upper}"), &forms));

        // 3. Base64-encoded canary token and full URL
        let b64_token = URL_SAFE_NO_PAD.encode(token.as_bytes());
        let b64_full = STANDARD.encode(ht.decoy_value.as_bytes());
        assert!(carries(&format!("b64={b64_token}"), &forms));
        assert!(carries(&format!("b64={b64_full}"), &forms));
        Ok(())
    }
}
