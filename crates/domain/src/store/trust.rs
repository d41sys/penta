//! Which stored settings that let something run or reach out were given on this machine.
//!
//! A workspace is a folder another person can hand over, so nothing in it can vouch for itself.
//! What the person gave is recorded outside it, in `trust.json` of Penta's own folder
//! (`~/.penta`, or `PENTA_HOME`), by the workspace's database path and the exact content
//! granted. A write through [`WorkspaceStore`] is this person's and records itself. A read of
//! anything not recorded answers with it switched off; the stored bytes stay, and
//! [`WorkspaceStore::accept_grant`] switches one on. Deny and ask rules are never switched off.
//!
//! What is read with only part of it switched off is JSON that the app parses into its own
//! types, which take shapes a lookup by field name does not see. Such an entry is parsed here
//! strictly, handed back re-serialised from what was parsed, and otherwise reads as
//! [`UNREADABLE`].

use rusqlite::{TransactionBehavior, params};
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::io::{self, Write as _};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::SystemTime;

use serde::de::{self, Deserializer, MapAccess, SeqAccess, Visitor};
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};

mod local_only;
pub use local_only::{
    LetThrough, LetThroughEntry, LocalOnly, new_workspaces_local_only,
    set_new_workspaces_local_only,
};

use super::{
    ApprovalRuleRecord, AuthMacroRecord, CustomToolRecord, LuauHookRecord, PersistedRewriteRule,
    StoreError, WorkspaceStore,
};

/// What stands for a partly granted entry that cannot be checked: no reader parses it.
const UNREADABLE: &str = "unreadable: not one plain JSON object";
const TRUST_FILE: &str = "trust.json";
const LOCK_FILE: &str = "trust.lock";

/// The key of a saved chat, before its number.
const CHAT_PREFIX: &str = "agent_chat_v1_";

/// What a key-value entry grants.
enum Kv {
    /// Everything in it: untrusted, it reads as absent.
    Whole,
    /// Only these fields, each with the value that grants nothing.
    Fields(&'static [(&'static str, Safe)]),
}

#[derive(Clone, Copy)]
enum Safe {
    EmptyList,
    EmptyObject,
    False,
    Text(&'static str),
}

impl Safe {
    fn value(self) -> Value {
        match self {
            Self::EmptyList => Value::Array(Vec::new()),
            Self::EmptyObject => Value::Object(serde_json::Map::new()),
            Self::False => Value::Bool(false),
            Self::Text(text) => Value::String(text.to_string()),
        }
    }
}

/// The key-value entries that let nothing run or reach out, by name or, ending in `*`, by
/// their start. Every other entry is taken to grant something: a new one reads as absent in a
/// workspace from elsewhere until it is listed here, however it was written or read.
const NOT_GRANTING: &[&str] = &[
    "agent_chats_v1",
    "agent_run_limits_json",
    "agent_staged_lessons_v1",
    "app_log_prefs_v1",
    "assessment_identity_json",
    "authz_results",
    "backup_settings",
    "bench.runs",
    "blue_crypto.coverage.v1",
    "blue_crypto.detection.v1",
    "blue_crypto.tls.targets.v1",
    "blue_crypto.tls.v1:*",
    "blue_incidents_v1",
    "collaborator_comments",
    "dashboard-logger-*",
    "data_local_only",
    "desktop_capture",
    "desktop_scope",
    "diagnostic_assistant_prefs_v1",
    "extensibility_check_results",
    "findings.sla_policy",
    "grc.active",
    "grc.catalogue.*",
    "grc.imported",
    "grc.posture.*",
    "grc.snapshot.*",
    "history-*",
    "honeytokens_planted:*",
    "identity.files.v1",
    "llm_breakers_json",
    "message.wrap",
    "monitor_prefs_v1",
    "noise_profile",
    "privacy.scan.v1",
    "privacy.v1",
    "protect_vault_idle_lock",
    "repeater_tabs_v2",
    "restored_copy",
    "reverse_recent_files",
    "secrets_place",
    "session_lifecycle_prefs_v1",
    "signed_scope",
    "skill_package_records_v1",
    "weft_appearance",
    "workspace_id",
    "weft_files_panel",
    "weft_profile",
    "weft_tabs",
    "weft_tabs_unread",
    "workflows.regression.baseline",
    "workflows.regression.runs",
    "workspace_sessions_v1",
];

/// What a key-value entry grants, if anything.
fn kv_grant(key: &str) -> Option<Kv> {
    Some(match key {
        "proxy_listener_json" => Kv::Fields(&[
            ("/upstream_rules", Safe::EmptyList),
            ("/client_certs", Safe::EmptyList),
            // A name sent to another machine.
            ("/host_overrides", Safe::EmptyList),
            ("/bind_address", Safe::Text("127.0.0.1")),
        ]),
        "authz_settings" => Kv::Fields(&[
            ("/live", Safe::False),
            // Which hosts each role's credential may go to.
            ("/config/roleHosts", Safe::EmptyObject),
            // A check page is fetched with the person's login, and values decide what a check
            // says.
            ("/config/accounts", Safe::EmptyObject),
            ("/config/originalValues", Safe::EmptyList),
        ]),
        "agent_workbench_settings_v1" => Kv::Fields(&[
            ("/mcp_servers", Safe::EmptyList),
            ("/custom_agents", Safe::EmptyList),
        ]),
        key if key.starts_with(CHAT_PREFIX) => Kv::Fields(&[
            ("/setup/approval", Safe::Text("ask_targets")),
            ("/grants", Safe::EmptyList),
        ]),
        key if NOT_GRANTING
            .iter()
            .any(|name| match name.strip_suffix('*') {
                Some(start) => key.starts_with(start),
                None => key == *name,
            }) =>
        {
            return None;
        }
        _ => Kv::Whole,
    })
}

/// JSON as every reader takes it: a key given twice is refused, since two parsers may keep
/// different ones.
struct Strict(Value);

impl<'de> Deserialize<'de> for Strict {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        deserializer.deserialize_any(StrictVisitor).map(Strict)
    }
}

struct StrictVisitor;

impl<'de> Visitor<'de> for StrictVisitor {
    type Value = Value;

    fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("JSON with each key once")
    }

    fn visit_bool<E>(self, v: bool) -> Result<Value, E> {
        Ok(Value::Bool(v))
    }

    fn visit_i64<E>(self, v: i64) -> Result<Value, E> {
        Ok(Value::from(v))
    }

    fn visit_u64<E>(self, v: u64) -> Result<Value, E> {
        Ok(Value::from(v))
    }

    fn visit_f64<E>(self, v: f64) -> Result<Value, E> {
        Ok(Value::from(v))
    }

    fn visit_str<E>(self, v: &str) -> Result<Value, E> {
        Ok(Value::from(v))
    }

    fn visit_string<E>(self, v: String) -> Result<Value, E> {
        Ok(Value::String(v))
    }

    fn visit_unit<E>(self) -> Result<Value, E> {
        Ok(Value::Null)
    }

    fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<Value, A::Error> {
        let mut items = Vec::new();
        while let Some(Strict(item)) = seq.next_element()? {
            items.push(item);
        }
        Ok(Value::Array(items))
    }

    fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<Value, A::Error> {
        let mut entries = Map::new();
        while let Some((key, Strict(value))) = map.next_entry::<String, Strict>()? {
            if entries.insert(key, value).is_some() {
                return Err(de::Error::custom("a key is given twice"));
            }
        }
        Ok(Value::Object(entries))
    }
}

/// `json` when it is one object with each key once.
fn strict_object(json: &str) -> Option<Value> {
    serde_json::from_str::<Strict>(json)
        .ok()
        .map(|Strict(value)| value)
        .filter(Value::is_object)
}

/// [`strict_object`], with an object at every step on the way to each of `fields`.
/// Whether the list or table `next` has every item of `stored`.
fn holds_all(next: Option<&Value>, stored: Option<&Value>) -> bool {
    match (next, stored) {
        (Some(Value::Array(next)), Some(Value::Array(stored))) => {
            stored.iter().all(|item| next.contains(item))
        }
        (Some(Value::Object(next)), Some(Value::Object(stored))) => stored
            .iter()
            .all(|(name, item)| next.get(name) == Some(item)),
        _ => false,
    }
}

fn settings_object(json: &str, fields: &[(&str, Safe)]) -> Option<Value> {
    let stored = strict_object(json)?;
    let reachable = fields.iter().all(|(field, _)| {
        field
            .rmatch_indices('/')
            .all(|(at, _)| stored.pointer(&field[..at]).is_none_or(Value::is_object))
    });
    reachable.then_some(stored)
}

/// One stored setting that could run or reach out.
pub(super) struct Grant {
    id: String,
    what: String,
    /// Everything the digest covers, for the person to read.
    content: String,
    digest: String,
}

/// `parts` are named pieces of what is granted.
fn grant(id: String, what: String, parts: &[(&str, &str)]) -> Grant {
    let mut hasher = blake3::Hasher::new();
    let mut content = String::new();
    for part in std::iter::once(id.as_str()).chain(parts.iter().map(|(_, part)| *part)) {
        hasher.update(&(part.len() as u64).to_le_bytes());
        hasher.update(part.as_bytes());
    }
    for (name, part) in parts.iter().filter(|(_, part)| !part.is_empty()) {
        // JSON reads best indented; anything else is shown as it is.
        let pretty = serde_json::from_str::<Value>(part)
            .ok()
            .filter(|v| v.is_object() || v.is_array())
            .and_then(|v| serde_json::to_string_pretty(&v).ok());
        content.push_str(name);
        content.push_str(": ");
        content.push_str(pretty.as_deref().unwrap_or(part));
        content.push('\n');
    }
    Grant {
        id,
        what,
        content,
        digest: hasher.finalize().to_hex().to_string(),
    }
}

/// A grant whose id is made unique by what it holds: the id comes from the workspace, and two
/// entries may claim one.
fn keyed_grant(kind: &str, claimed: &str, what: String, parts: &[(&str, &str)]) -> Grant {
    let mut hasher = blake3::Hasher::new();
    for (_, part) in parts {
        hasher.update(&(part.len() as u64).to_le_bytes());
        hasher.update(part.as_bytes());
    }
    let hash = hasher.finalize().to_hex();
    grant(format!("{kind}:{claimed}#{}", &hash[..12]), what, parts)
}

/// `text` with nothing in it that could move the cursor, recolour, reorder or hide what is
/// around it.
fn escaped(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    for c in text.chars() {
        if c.is_control()
            || matches!(c, '\u{200b}'..='\u{200f}' | '\u{2028}'..='\u{202e}' | '\u{2060}'..='\u{2069}' | '\u{feff}')
        {
            out.extend(c.escape_unicode());
        } else {
            out.push(c);
        }
    }
    out
}

/// A row that grants something while enabled.
pub(super) trait GrantRow {
    fn grant(&self) -> Option<Grant>;
    fn switch_off(&mut self);
}

impl GrantRow for ApprovalRuleRecord {
    fn grant(&self) -> Option<Grant> {
        let restricts = matches!(
            self.action.trim().to_ascii_lowercase().as_str(),
            "deny" | "ask"
        );
        (self.enabled && !restricts).then(|| {
            grant(
                format!("rule:{}", self.id),
                format!("approval rule '{}'", self.name),
                &[
                    ("action", &self.action),
                    ("matches", &self.match_kind),
                    ("pattern", &self.pattern),
                ],
            )
        })
    }
    fn switch_off(&mut self) {
        self.enabled = false;
    }
}

impl GrantRow for CustomToolRecord {
    fn grant(&self) -> Option<Grant> {
        self.enabled.then(|| {
            grant(
                format!("tool:{}", self.id),
                format!("custom {} tool '{}'", self.kind, self.name),
                &[
                    ("name", &self.name),
                    ("kind", &self.kind),
                    ("parameters", &self.schema_json),
                    ("runs", &self.template_json),
                ],
            )
        })
    }
    fn switch_off(&mut self) {
        self.enabled = false;
    }
}

impl GrantRow for LuauHookRecord {
    fn grant(&self) -> Option<Grant> {
        self.enabled.then(|| {
            grant(
                format!("hook:{}", self.id),
                format!("{} hook '{}'", self.phase, self.name),
                &[("phase", &self.phase), ("script", &self.script)],
            )
        })
    }
    fn switch_off(&mut self) {
        self.enabled = false;
    }
}

impl GrantRow for AuthMacroRecord {
    fn grant(&self) -> Option<Grant> {
        self.enabled.then(|| {
            grant(
                format!("macro:{}", self.id),
                format!("login macro '{}'", self.name),
                &[
                    ("method", &self.login_method),
                    ("url", &self.login_url),
                    ("body", &self.login_body),
                    ("extracts", &self.extract_kind),
                    ("pattern", &self.extract_pattern),
                    ("into header", &self.inject_header),
                    ("after", &self.inject_prefix),
                ],
            )
        })
    }
    fn switch_off(&mut self) {
        self.enabled = false;
    }
}

/// The proxy and the editors take whether a rewrite rule is on from its JSON, not its row.
impl GrantRow for PersistedRewriteRule {
    fn grant(&self) -> Option<Grant> {
        let rule = strict_object(&self.rule_json)?;
        (rule.get("enabled") != Some(&Value::Bool(false))).then(|| {
            grant(
                format!("rewrite:{}", self.id),
                format!("traffic rewrite rule '{}'", self.name),
                &[("rule", &self.rule_json)],
            )
        })
    }
    fn switch_off(&mut self) {
        self.enabled = false;
        if let Some(mut rule) = strict_object(&self.rule_json) {
            if let Some(entries) = rule.as_object_mut() {
                entries.insert("enabled".to_string(), Value::Bool(false));
            }
            self.rule_json = rule.to_string();
        }
    }
}

fn row_grant<R: GrantRow>(row: &R) -> Option<Grant> {
    row.grant()
}

/// A rule kept as one JSON document: a session handling rule or a WebSocket rewrite rule.
#[derive(Clone, Copy)]
pub(super) enum JsonRule {
    Session,
    WebSocket,
}

impl JsonRule {
    fn grant(self, json: &str) -> Option<Grant> {
        let rule = strict_object(json)?;
        if rule.get("enabled") == Some(&Value::Bool(false)) {
            return None;
        }
        let text = |field: &str| rule.get(field).and_then(Value::as_str).unwrap_or_default();
        let (kind, what) = match self {
            Self::Session => (
                "session-rule",
                format!("session handling rule '{}'", text("name")),
            ),
            Self::WebSocket => (
                "ws-rewrite",
                format!("WebSocket rewrite rule '{}'", text("comment")),
            ),
        };
        Some(keyed_grant(kind, text("id"), what, &[("rule", json)]))
    }
}

/// A finding's stored retest request, which Retest sends.
fn retest_grant(finding_id: &str, spec: &str) -> Option<Grant> {
    (!spec.is_empty()).then(|| {
        grant(
            format!("retest:{finding_id}"),
            format!("retest request of finding '{finding_id}'"),
            &[("request", spec)],
        )
    })
}

fn kv_whole_grant(key: &str, value: &str) -> Option<Grant> {
    (!value.is_empty()).then(|| {
        grant(
            format!("kv:{key}"),
            format!("saved setting '{key}'"),
            &[("value", value)],
        )
    })
}

/// The grant of one field of a JSON entry; `None` when the field grants nothing.
fn kv_field_grant(key: &str, stored: &Value, field: &str, safe: Safe) -> Option<Grant> {
    let value = stored.pointer(field)?;
    (*value != safe.value() && !value.is_null()).then(|| {
        grant(
            format!("kv:{key}#{field}"),
            format!("saved setting '{key}' {field}"),
            &[(field.trim_start_matches('/'), &value.to_string())],
        )
    })
}

fn kv_grants(key: &str, value: &str) -> Vec<Grant> {
    match kv_grant(key) {
        None => Vec::new(),
        Some(Kv::Whole) => kv_whole_grant(key, value).into_iter().collect(),
        Some(Kv::Fields(fields)) => {
            let Some(stored) = settings_object(value, fields) else {
                return Vec::new();
            };
            fields
                .iter()
                .filter_map(|(field, safe)| kv_field_grant(key, &stored, field, *safe))
                .collect()
        }
    }
}

#[derive(Debug, Default, Serialize, Deserialize)]
#[serde(default)]
struct TrustFile {
    /// Database path, then grant id, then the digest of the content granted.
    workspaces: BTreeMap<String, BTreeMap<String, String>>,
    /// Database path, then whether its data stays local and what is let through. Never
    /// pruned: a restriction must not go away with a file that is missing for a moment.
    local_only: BTreeMap<String, local_only::Kept>,
    new_workspaces_local_only: bool,
}

fn trust_dir() -> Option<PathBuf> {
    os::penta_home()
}

/// The record; empty when there is none yet. One that cannot be read, or that other users
/// could have written, is refused: nothing in it is trusted and it is not overwritten.
fn read_trust(dir: &Path) -> Result<TrustFile, String> {
    let path = dir.join(TRUST_FILE);
    let refused = |why: String| {
        format!(
            "the permission record {} cannot be used ({why}), so every stored permission is off and \
             every workspace keeps its data local. \
             Delete that file to start again: everything you had allowed is then off until you \
             allow it again",
            path.display()
        )
    };
    let meta = match fs::symlink_metadata(&path) {
        Ok(meta) => meta,
        Err(err) if err.kind() == io::ErrorKind::NotFound => return Ok(TrustFile::default()),
        Err(err) => return Err(refused(err.to_string())),
    };
    if !meta.is_file() {
        return Err(refused("it is not a plain file".to_string()));
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        if meta.permissions().mode() & 0o022 != 0 {
            return Err(refused("other users can write to it".to_string()));
        }
    }
    let raw = fs::read(&path).map_err(|err| refused(err.to_string()))?;
    serde_json::from_slice(&raw).map_err(|err| refused(err.to_string()))
}

type Record = Arc<Result<TrustFile, String>>;

/// The record file as it is on disk: when it was written, its length and its mode.
pub type TrustStamp = Option<(SystemTime, u64, u32)>;

fn stamp_of(path: &Path) -> TrustStamp {
    let m = fs::metadata(path).ok()?;
    #[cfg(unix)]
    let mode = std::os::unix::fs::PermissionsExt::mode(&m.permissions());
    #[cfg(not(unix))]
    let mode = 0;
    Some((m.modified().ok()?, m.len(), mode))
}

/// Changes when a permission is given or taken back, here or by another process: it is one
/// `stat`, for a watcher to ask.
#[must_use]
pub fn trust_stamp() -> TrustStamp {
    stamp_of(&trust_dir()?.join(TRUST_FILE))
}

/// [`read_trust`], parsing again only when the file changed: rows are filtered on paths as
/// busy as one per proxied request.
fn cached_trust(dir: &Path) -> Record {
    static SEEN: Mutex<Option<(PathBuf, TrustStamp, Record)>> = Mutex::new(None);
    let path = dir.join(TRUST_FILE);
    let stamp = stamp_of(&path);
    let mut seen = SEEN
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    if let Some((at, was, trust)) = seen.as_ref()
        && *at == path
        && *was == stamp
    {
        return Arc::clone(trust);
    }
    let trust = Arc::new(read_trust(dir));
    *seen = Some((path, stamp, Arc::clone(&trust)));
    trust
}

/// Why no stored permission is in force, when the record of them cannot be used.
#[must_use]
pub fn trust_problem() -> Option<String> {
    cached_trust(&trust_dir()?).as_ref().as_ref().err().cloned()
}

/// Change the record under an exclusive lock and replace it atomically, readable by its
/// owner only.
fn update_trust(dir: &Path, change: impl FnOnce(&mut TrustFile)) -> io::Result<()> {
    let mut builder = fs::DirBuilder::new();
    builder.recursive(true);
    let mut options = fs::OpenOptions::new();
    options.write(true).create(true).truncate(false);
    #[cfg(unix)]
    {
        use std::os::unix::fs::{DirBuilderExt as _, OpenOptionsExt as _};
        builder.mode(0o700);
        options.mode(0o600);
    }
    builder.create(dir)?;
    let lock = options.open(dir.join(LOCK_FILE))?;
    lock.lock()?;
    let mut trust = read_trust(dir).map_err(io::Error::other)?;
    change(&mut trust);
    trust
        .workspaces
        .retain(|db, _| Path::new(db).try_exists().unwrap_or(true));
    let tmp = dir.join(format!("{TRUST_FILE}.tmp"));
    let mut file = options.truncate(true).open(&tmp)?;
    file.write_all(&serde_json::to_vec_pretty(&trust)?)?;
    file.sync_all()?;
    fs::rename(tmp, dir.join(TRUST_FILE))
}

/// What this person granted in one workspace.
pub(super) enum Trusted {
    /// A database that lives only in this process: everything in it was put there here.
    All,
    Recorded(BTreeMap<String, String>),
}

impl Trusted {
    fn holds(&self, grant: &Grant) -> bool {
        match self {
            Self::All => true,
            Self::Recorded(digests) => digests.get(&grant.id) == Some(&grant.digest),
        }
    }

    /// Switch off the rows that grant something this person did not give.
    fn filter_rows<R: GrantRow>(&self, rows: &mut [R]) {
        for row in rows {
            if row_grant(row).is_some_and(|g| !self.holds(&g)) {
                row.switch_off();
            }
        }
    }

    /// Rules that are not one object are dropped; the rest are handed back re-serialised.
    fn filter_json_rules(&self, kind: JsonRule, rules: &mut Vec<String>) {
        rules.retain_mut(|json| {
            let Some(mut rule) = strict_object(json) else {
                return false;
            };
            // A grant is over the canonical text, which the stored one need not be.
            let canonical = rule.to_string();
            *json = if kind.grant(&canonical).is_some_and(|g| !self.holds(&g))
                && let Some(entries) = rule.as_object_mut()
            {
                entries.insert("enabled".to_string(), Value::Bool(false));
                rule.to_string()
            } else {
                canonical
            };
            true
        });
    }

    fn filter_kv(&self, key: &str, value: String) -> Option<String> {
        match kv_grant(key) {
            None => Some(value),
            Some(Kv::Whole) => kv_whole_grant(key, &value)
                .is_none_or(|g| self.holds(&g))
                .then_some(value),
            Some(Kv::Fields(fields)) => {
                // Not absent: a reader takes absent settings for the defaults, and would send
                // straight out what unreadable proxy settings must stop.
                let Some(mut stored) = settings_object(&value, fields) else {
                    return Some(UNREADABLE.to_string());
                };
                for (field, safe) in fields {
                    if kv_field_grant(key, &stored, field, *safe).is_some_and(|g| !self.holds(&g))
                        && let Some(slot) = stored.pointer_mut(field)
                    {
                        *slot = safe.value();
                    }
                }
                Some(stored.to_string())
            }
        }
    }
}

/// A stored permission that was not given on this machine, and so does nothing.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InactiveGrant {
    /// Passed back to [`WorkspaceStore::accept_grant`], control characters escaped.
    pub id: String,
    /// What it is, for the person deciding.
    pub what: String,
    /// All of what would be allowed, one line each, with control characters escaped.
    pub content: Vec<String>,
    /// The content that was shown, passed back with the id.
    pub digest: String,
}

/// The key the desktop keeps its saved Luau scripts under.
const SCRIPTS_KEY: &str = "extensibility_scripts";

impl WorkspaceStore {
    /// What is stored in `field` of the setting `key` while it is off here, for a reader that
    /// holds back what it would have covered. `None` when it is in force or grants nothing.
    ///
    /// # Errors
    /// The workspace cannot be read.
    pub fn inactive_kv_field(&self, key: &str, field: &str) -> Result<Option<Value>, StoreError> {
        let Some(Kv::Fields(fields)) = kv_grant(key) else {
            return Ok(None);
        };
        let Some(safe) = fields
            .iter()
            .find_map(|(f, safe)| (*f == field).then_some(*safe))
        else {
            return Ok(None);
        };
        // One that is not read strictly reads as unreadable, whole.
        let Some(stored) = self
            .stored_kv(key)?
            .and_then(|raw| settings_object(&raw, fields))
        else {
            return Ok(None);
        };
        Ok(kv_field_grant(key, &stored, field, safe)
            .filter(|g| !self.trusted().holds(g))
            .and_then(|_| stored.pointer(field).cloned()))
    }

    /// The saved scripts as stored, and whether they may run here. Ones that came with a
    /// workspace from elsewhere can be read, so a person can judge them, and nothing more.
    ///
    /// # Errors
    /// The workspace cannot be read.
    pub fn saved_scripts_with_trust(&self) -> Result<Option<(String, bool)>, StoreError> {
        Ok(self.stored_kv(SCRIPTS_KEY)?.map(|value| {
            let allowed = self.filter_kv(SCRIPTS_KEY, value.clone()).is_some();
            (value, allowed)
        }))
    }

    /// Delete the saved script `id`, whether or not the list may run here: removing what is
    /// unwanted needs no permission and gives none. What is left of a list that is off stays
    /// off. Returns whether there was such a script.
    ///
    /// # Errors
    /// The stored list cannot be read or written, or changed meanwhile.
    pub fn delete_saved_script(&self, id: &str, now_ms: i64) -> Result<bool, StoreError> {
        let Some((stored, allowed)) = self.saved_scripts_with_trust()? else {
            return Ok(false);
        };
        let mut scripts: Vec<Value> = serde_json::from_str(&stored)
            .map_err(|e| StoreError::InvalidInput(format!("saved scripts: {e}")))?;
        let before = scripts.len();
        scripts.retain(|script| script.get("id").and_then(Value::as_str) != Some(id));
        if scripts.len() == before {
            return Ok(false);
        }
        // With nothing left there is nothing to be off: a list kept empty would refuse the
        // next save.
        if scripts.is_empty() {
            self.delete_kv(SCRIPTS_KEY)?;
            return Ok(true);
        }
        let left = Value::Array(scripts).to_string();
        if allowed {
            self.set_kv(SCRIPTS_KEY, &left, now_ms)?;
            return Ok(true);
        }
        // Written beside `set_kv`, which refuses to replace what is off and would record the
        // new value as given here.
        let conn = self
            .conn
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let written = conn.execute(
            "UPDATE workspace_kv SET value = ?2, updated_at_ms = ?3 WHERE key = ?1 AND value = ?4",
            params![SCRIPTS_KEY, left, now_ms, stored],
        )?;
        if written == 0 {
            return Err(StoreError::InvalidInput(
                "the saved scripts changed meanwhile".to_string(),
            ));
        }
        Ok(true)
    }

    /// Session rules as stored, not as they read: each with whether what it allows was given on
    /// this machine. To rewrite them without giving or taking away anything.
    pub fn stored_session_rules_with_trust(&self) -> Result<Vec<(String, bool)>, StoreError> {
        let rules = self.stored_session_rules()?;
        let trusted = self.trusted();
        Ok(rules
            .into_iter()
            .map(|json| {
                // One that does not parse strictly is never held, so nothing rewrites it.
                let held = strict_object(&json).is_some_and(|rule| {
                    JsonRule::Session
                        .grant(&rule.to_string())
                        .is_none_or(|grant| trusted.holds(&grant))
                });
                (json, held)
            })
            .collect())
    }

    /// Replace the text of each stored rule that still is `old` with `new`, in one transaction:
    /// a rule saved, switched off or deleted since it was read is left as it is now. What is
    /// replaced stays given on this machine. Returns how many were replaced.
    pub fn replace_session_rules_text(
        &self,
        rules: &[(String, String)],
    ) -> Result<usize, StoreError> {
        let replaced = {
            let mut conn = self
                .conn
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
            let mut replaced = Vec::new();
            for (old, new) in rules {
                let changed = tx.execute(
                    "UPDATE session_rules SET rule_json = ?2 WHERE rule_json = ?1",
                    params![old, new],
                )?;
                if changed > 0 {
                    replaced.push(new.clone());
                }
            }
            tx.commit()?;
            replaced
        };
        self.record_json_rules(JsonRule::Session, &replaced)?;
        Ok(replaced.len())
    }

    /// What this computer keeps about the workspace outside its folder is filed under this: the
    /// database's canonical path. `None` for one that is not a file.
    #[must_use]
    pub fn local_key(&self) -> Option<String> {
        let conn = self
            .conn
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let path = conn.path().filter(|p| !p.is_empty())?;
        let path = fs::canonicalize(path).unwrap_or_else(|_| PathBuf::from(path));
        Some(path.to_string_lossy().into_owned())
    }

    /// Switch off the rows that grant something not given on this machine.
    pub(super) fn filter_rows<R: GrantRow>(&self, rows: &mut [R]) {
        // Nothing to ask the record about unless a row grants something.
        if rows.iter().any(|row| row_grant(row).is_some()) {
            self.trusted().filter_rows(rows);
        }
    }

    /// Rows that grant something not given on this machine are switched off, and ones whose
    /// JSON is not one object are dropped.
    pub(super) fn filter_rewrite_rules(&self, rows: &mut Vec<PersistedRewriteRule>) {
        rows.retain_mut(|row| match strict_object(&row.rule_json) {
            Some(rule) => {
                row.rule_json = rule.to_string();
                true
            }
            None => false,
        });
        self.filter_rows(rows);
    }

    pub(super) fn filter_json_rules(&self, kind: JsonRule, rules: &mut Vec<String>) {
        if !rules.is_empty() {
            self.trusted().filter_json_rules(kind, rules);
        }
    }

    pub(super) fn filter_retest_check(&self, finding_id: &str, spec: String) -> Option<String> {
        retest_grant(finding_id, &spec)
            .is_none_or(|g| self.trusted().holds(&g))
            .then_some(spec)
    }

    pub(super) fn filter_kv(&self, key: &str, value: String) -> Option<String> {
        if kv_grant(key).is_none() {
            return Some(value);
        }
        self.trusted().filter_kv(key, value)
    }

    fn trusted(&self) -> Trusted {
        let Some(key) = self.local_key() else {
            return Trusted::All;
        };
        let recorded = trust_dir().and_then(|dir| {
            let record = cached_trust(&dir);
            record.as_ref().as_ref().ok()?.workspaces.get(&key).cloned()
        });
        Trusted::Recorded(recorded.unwrap_or_default())
    }

    fn record(&self, grants: Vec<Grant>) -> Result<(), StoreError> {
        let Some(key) = self.local_key() else {
            return Ok(());
        };
        if grants.is_empty() {
            return Ok(());
        }
        if let Trusted::Recorded(known) = self.trusted()
            && grants.iter().all(|g| known.get(&g.id) == Some(&g.digest))
        {
            return Ok(());
        }
        // A record that cannot be used stays as it is: what is written is kept and reads as
        // off, rather than the save failing and losing it.
        if trust_problem().is_some() {
            return Ok(());
        }
        let Some(dir) = trust_dir() else {
            return Err(StoreError::InvalidInput(
                "no home folder to record this permission in".to_string(),
            ));
        };
        update_trust(&dir, |trust| {
            let digests = trust.workspaces.entry(key).or_default();
            digests.extend(grants.into_iter().map(|g| (g.id, g.digest)));
        })
        .map_err(|e| StoreError::InvalidInput(format!("cannot record this permission: {e}")))
    }

    pub(super) fn record_row<R: GrantRow>(&self, row: &R) -> Result<(), StoreError> {
        self.record(row_grant(row).into_iter().collect())
    }

    pub(super) fn record_rewrite_rule(&self, row: &PersistedRewriteRule) -> Result<(), StoreError> {
        let mut read_back = row.clone();
        if let Some(rule) = strict_object(&row.rule_json) {
            read_back.rule_json = rule.to_string();
        }
        self.record_row(&read_back)
    }

    pub(super) fn record_json_rules(
        &self,
        kind: JsonRule,
        rules: &[String],
    ) -> Result<(), StoreError> {
        self.record(
            rules
                .iter()
                .filter_map(|json| strict_object(json))
                .filter_map(|rule| kind.grant(&rule.to_string()))
                .collect(),
        )
    }

    pub(super) fn record_retest_check(
        &self,
        finding_id: &str,
        spec: &str,
    ) -> Result<(), StoreError> {
        self.record(retest_grant(finding_id, spec).into_iter().collect())
    }

    /// Refuse a write that would lose something that is off, which the writer was never shown:
    /// another value over an entry that is off as a whole, or a list without all of the items
    /// of a stored one. A chat is more than its "Always allow" answers, so for one the rest of
    /// `value` comes back, to be written before the refusal is returned.
    pub(super) fn refuse_over_inactive(
        &self,
        key: &str,
        value: &str,
    ) -> Result<Option<(String, StoreError)>, StoreError> {
        let Some(kv) = kv_grant(key) else {
            return Ok(None);
        };
        let refusal = || {
            StoreError::InvalidInput(format!(
                "`{key}` holds what was not allowed on this computer, so it is off and was not \
                 replaced: allow it first (Settings > Agents, or `penta-cli trust`)"
            ))
        };
        let Some(stored) = self.stored_kv(key)? else {
            return Ok(None);
        };
        let fields = match kv {
            Kv::Whole => {
                return if stored == value || self.filter_kv(key, stored).is_some() {
                    Ok(None)
                } else {
                    Err(refusal())
                };
            }
            Kv::Fields(fields) => fields,
        };
        let (Some(stored), Some(mut next)) = (
            settings_object(&stored, fields),
            settings_object(value, fields),
        ) else {
            return Ok(None);
        };
        let trusted = self.trusted();
        let mut dropped = false;
        for (field, safe) in fields {
            if !matches!(safe, Safe::EmptyList | Safe::EmptyObject)
                || kv_field_grant(key, &stored, field, *safe).is_none_or(|g| trusted.holds(&g))
                // Written back empty, the stored list is kept.
                || next.pointer(field) == Some(&safe.value())
                || holds_all(next.pointer(field), stored.pointer(field))
            {
                continue;
            }
            let Some(slot) = next
                .pointer_mut(field)
                .filter(|_| key.starts_with(CHAT_PREFIX))
            else {
                return Err(refusal());
            };
            *slot = safe.value();
            dropped = true;
        }
        Ok(dropped.then(|| (next.to_string(), refusal())))
    }

    /// Ask before writing anything that goes with `value`, such as its secrets: refused as
    /// [`WorkspaceStore::set_kv`] would refuse it, and otherwise whether part of what is stored
    /// under `key` is off, so that what belongs to that part is left alone.
    ///
    /// # Errors
    /// When the write would be refused or the workspace cannot be read.
    pub fn check_kv_write(&self, key: &str, value: &str) -> Result<bool, StoreError> {
        if let Some((_, refusal)) = self.refuse_over_inactive(key, value)? {
            return Err(refusal);
        }
        let Some(stored) = self.stored_kv(key)? else {
            return Ok(false);
        };
        let trusted = self.trusted();
        Ok(kv_grants(key, &stored).iter().any(|g| !trusted.holds(g)))
    }

    /// Record what `value` grants beyond what the writer was shown: a field handed back as it
    /// was read is not this person giving it. Call before `value` is written.
    pub(super) fn record_kv(&self, key: &str, value: &str) -> Result<(), StoreError> {
        let mut grants = kv_grants(key, value);
        if grants.is_empty() {
            return Ok(());
        }
        if let Some(shown) = self.get_kv(key)? {
            let shown = kv_grants(key, &shown);
            grants.retain(|g| !shown.iter().any(|s| s.digest == g.digest));
        }
        self.record(grants)
    }

    /// What to store for `key` when `value` is written: a field written back as "nothing"
    /// keeps the stored permission the writer was never shown, so it can still be accepted.
    pub(super) fn keep_inactive(&self, key: &str, value: &str) -> Result<String, StoreError> {
        let Some(Kv::Fields(fields)) = kv_grant(key) else {
            return Ok(value.to_string());
        };
        let (Some(stored), Some(mut next)) = (
            self.stored_kv(key)?
                .and_then(|raw| settings_object(&raw, fields)),
            settings_object(value, fields),
        ) else {
            return Ok(value.to_string());
        };
        let trusted = self.trusted();
        let mut changed = false;
        for (field, safe) in fields {
            if kv_field_grant(key, &stored, field, *safe).is_some_and(|g| !trusted.holds(&g))
                && let (Some(slot), Some(old)) = (next.pointer_mut(field), stored.pointer(field))
                && *slot == safe.value()
            {
                *slot = old.clone();
                changed = true;
            }
        }
        Ok(if changed {
            next.to_string()
        } else {
            value.to_string()
        })
    }

    /// Every stored grant, trusted or not. With `lenient`, a kind that cannot be read (a
    /// table an older version did not have) holds none instead of failing the whole.
    fn stored_grants(&self, lenient: bool) -> Result<Vec<Grant>, StoreError> {
        fn read<T>(
            result: Result<Vec<T>, StoreError>,
            lenient: bool,
        ) -> Result<Vec<T>, StoreError> {
            match result {
                Err(_) if lenient => Ok(Vec::new()),
                other => other,
            }
        }
        let mut grants: Vec<Grant> = Vec::new();
        grants.extend(
            read(self.stored_approval_rules(), lenient)?
                .iter()
                .filter_map(row_grant),
        );
        grants.extend(
            read(self.stored_custom_tools(), lenient)?
                .iter()
                .filter_map(row_grant),
        );
        grants.extend(
            read(self.stored_luau_hooks(), lenient)?
                .iter()
                .filter_map(row_grant),
        );
        grants.extend(
            read(self.stored_auth_macros(), lenient)?
                .iter()
                .filter_map(row_grant),
        );
        let mut rewrites = read(self.stored_rewrite_rules(), lenient)?;
        for row in &mut rewrites {
            if let Some(rule) = strict_object(&row.rule_json) {
                row.rule_json = rule.to_string();
            }
        }
        grants.extend(rewrites.iter().filter_map(row_grant));
        for (kind, rules) in [
            (JsonRule::Session, self.stored_session_rules()),
            (JsonRule::WebSocket, self.stored_ws_rewrite_rules()),
        ] {
            grants.extend(
                read(rules, lenient)?
                    .iter()
                    .filter_map(|json| strict_object(json))
                    .filter_map(|rule| kind.grant(&rule.to_string())),
            );
        }
        grants.extend(
            read(self.stored_retest_checks(), lenient)?
                .iter()
                .filter_map(|(finding, spec)| retest_grant(finding, spec)),
        );
        for key in read(self.stored_kv_keys(), lenient)? {
            if kv_grant(&key).is_some()
                && let Some(value) = self.stored_kv(&key)?
            {
                grants.extend(kv_grants(&key, &value));
            }
        }
        Ok(grants)
    }

    fn stored_kv_keys(&self) -> Result<Vec<String>, StoreError> {
        let conn = self
            .conn
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let mut stmt = conn.prepare("SELECT key FROM workspace_kv ORDER BY key")?;
        let rows = stmt.query_map([], |row| row.get(0))?;
        rows.collect::<Result<_, _>>().map_err(StoreError::from)
    }

    /// The stored permissions that do nothing because they were not given on this machine.
    ///
    /// # Errors
    /// When the workspace cannot be read.
    pub fn inactive_grants(&self) -> Result<Vec<InactiveGrant>, StoreError> {
        let trusted = self.trusted();
        let mut seen = BTreeSet::new();
        Ok(self
            .stored_grants(false)?
            .into_iter()
            .filter(|g| !trusted.holds(g) && seen.insert((g.id.clone(), g.digest.clone())))
            .map(|g| InactiveGrant {
                id: escaped(&g.id),
                what: escaped(&g.what),
                content: g.content.trim_end().split('\n').map(escaped).collect(),
                digest: g.digest,
            })
            .collect())
    }

    /// The person allows, on this machine, the stored permission as it was shown to them:
    /// `digest` is its digest, which covers its id, or at least the first sixteen characters.
    /// `false` when nothing stored has it.
    ///
    /// # Errors
    /// When the workspace cannot be read or the record cannot be written.
    pub fn accept_grant(&self, digest: &str) -> Result<bool, StoreError> {
        if let Some(problem) = trust_problem() {
            return Err(StoreError::InvalidInput(problem));
        }
        let found: Vec<Grant> = self
            .stored_grants(false)?
            .into_iter()
            .filter(|g| digest.len() >= 16 && g.digest.starts_with(digest))
            .collect();
        let any = !found.is_empty();
        self.record(found)?;
        Ok(any)
    }
}

/// Take the permissions already stored in `databases` as given by this person: the
/// workspaces they had open before what is allowed was recorded. The caller does this once and
/// remembers it outside the record, so that a lost record allows nothing again.
///
/// # Errors
/// When the record cannot be used or written.
pub fn adopt_used_workspaces(databases: &[PathBuf]) -> Result<(), StoreError> {
    match trust_dir() {
        Some(dir) => adopt_in(&dir, databases),
        None => Ok(()),
    }
}

fn adopt_in(dir: &Path, databases: &[PathBuf]) -> Result<(), StoreError> {
    let mut taken = Vec::new();
    for db in databases.iter().filter(|db| db.is_file()) {
        // Read only: taking a permission changes nothing in a workspace, its schema included.
        // One that cannot be read now starts with nothing, as an unseen one does.
        let Ok(store) = WorkspaceStore::open_to_read(db) else {
            continue;
        };
        if let (Some(key), Ok(grants)) = (store.local_key(), store.stored_grants(true)) {
            taken.push((key, grants));
        }
    }
    update_trust(dir, |trust| {
        for (key, grants) in taken {
            let digests = trust.workspaces.entry(key).or_default();
            digests.extend(grants.into_iter().map(|g| (g.id, g.digest)));
        }
    })
    .map_err(|e| StoreError::InvalidInput(format!("cannot record earlier permissions: {e}")))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn allow_rule(store: &WorkspaceStore, id: &str) {
        let rule = ApprovalRuleRecord {
            id: id.to_string(),
            name: id.to_string(),
            enabled: true,
            match_kind: "tool".to_string(),
            pattern: "send_http".to_string(),
            action: "allow".to_string(),
            created_at_ms: 1,
        };
        assert!(store.upsert_approval_rule(&rule).is_ok());
    }

    #[test]
    fn a_record_that_is_lost_or_unusable_allows_nothing() {
        let root = std::env::temp_dir().join(format!("penta-adopt-{}", std::process::id()));
        assert!(fs::create_dir_all(&root).is_ok());
        let (used, later) = (root.join("used.sqlite"), root.join("later.sqlite"));
        let mut keys = Vec::new();
        for db in [&used, &later] {
            let Ok(store) = WorkspaceStore::open(db) else {
                unreachable!("a fresh database opens");
            };
            allow_rule(&store, "r");
            keys.push(store.local_key().unwrap_or_default());
        }
        let home = root.join("home");
        assert!(adopt_in(&home, std::slice::from_ref(&used)).is_ok());
        let trust = read_trust(&home).unwrap_or_default();
        assert_eq!(trust.workspaces.keys().collect::<Vec<_>>(), [&keys[0]]);
        assert!(trust.workspaces[&keys[0]].contains_key("rule:r"));
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            let file = home.join(TRUST_FILE);
            let mode = fs::metadata(&file).map(|m| m.permissions().mode() & 0o777);
            assert_eq!(mode.ok(), Some(0o600));
            // A record other users could have written vouches for nothing.
            assert!(fs::set_permissions(&file, fs::Permissions::from_mode(0o666)).is_ok());
            assert!(read_trust(&home).is_err());
            assert!(adopt_in(&home, std::slice::from_ref(&later)).is_err());
            assert_eq!(
                fs::metadata(&file)
                    .map(|m| m.permissions().mode() & 0o777)
                    .ok(),
                Some(0o666)
            );
        }
        // Nor does one that does not parse, and it is left as it is.
        let file = home.join(TRUST_FILE);
        assert!(fs::write(&file, "not json").is_ok());
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            assert!(fs::set_permissions(&file, fs::Permissions::from_mode(0o600)).is_ok());
        }
        assert!(read_trust(&home).is_err());
        assert!(update_trust(&home, |trust| trust.workspaces.clear()).is_err());
        assert_eq!(fs::read_to_string(&file).ok().as_deref(), Some("not json"));
        // Cut short, it is unusable too; deleted, it is empty.
        assert!(fs::write(&file, "{\"workspaces\": {").is_ok());
        assert!(read_trust(&home).is_err());
        assert!(fs::remove_file(&file).is_ok());
        assert!(read_trust(&home).is_ok_and(|trust| trust.workspaces.is_empty()));
        let _ = fs::remove_dir_all(root);
    }
}
