//! Authorization (Authz Matrix) pane: replay captured scoped proxied requests as other
//! identities (custom headers/cookies and Vault roles) or unauthenticated, classify responses as
//! Bypass / Enforced / Inconclusive / Error, inspect Baseline vs Replayed responses side-by-side,
//! and optionally auto-check new proxied exchanges live.

use std::collections::{BTreeMap, HashSet};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex as StdMutex};

use penta_agent::AuthRole;
use penta_core::store::{TrafficPage, TrafficQueryFilter, TrafficSort};
use penta_core::{
    BlobStore, EventKind, HeaderList, TrafficRecord, TrafficTool, WorkspaceEvent, WorkspaceStore,
};
use penta_proxy::authz::{
    AuthzConfig, AuthzIdentity, AuthzOriginal, AuthzResult, AuthzVariant, AuthzVerdict,
    DEFAULT_SESSION_HEADERS, DEFAULT_SIMILARITY_THRESHOLD, check_authorization,
};
use penta_proxy::intruder::{AttackContext, AttackControl};
use penta_proxy::{ReplayRequest, decode_body_for_text};
use serde::{Deserialize, Serialize};
use weft::kit::{Banner, Checkbox, CodeEditor, MenuOption, ProgressBar, Tone};
use weft::{
    Act, Align, Builtin, Cx, El, Family, Proxy, Role, TextAlign, col, row, text_area, wrap_row,
};

use crate::App;
use crate::host::{Detail, Host, record_url};
use crate::panes::{Pane, repeater};
use crate::theme;
use crate::ui::{self, Item, Kind, Size, Tokens, grid, space, text as role};

const SETTINGS_KV: &str = "authz_settings";
const RESULTS_KV: &str = "authz_results";
const MAX_RESULTS: usize = 2_000;
const MAX_RUN_EXCHANGES: usize = 5_000;
const PAGE: usize = 200;

const VAULT_ROLES: [&str; 4] = ["user_a", "user_b", "admin", "anon"];

const STATIC_EXTENSIONS: &[&str] = &[
    "js", "css", "png", "jpg", "jpeg", "gif", "svg", "ico", "woff", "woff2", "ttf", "map", "webp",
];

const SKIPPED_REQUEST_HEADERS: &[&str] = &[
    "host",
    "content-length",
    "transfer-encoding",
    "connection",
    "content-encoding",
];

static NEXT_RUN_ID: AtomicU64 = AtomicU64::new(1);
static RESULTS_WRITE_LOCK: StdMutex<()> = StdMutex::new(());

fn now_ms() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| i64::try_from(d.as_millis()).unwrap_or(i64::MAX))
}

fn parse_auth_role(raw: &str) -> Result<AuthRole, String> {
    match raw.trim().to_ascii_lowercase().as_str() {
        "user_a" => Ok(AuthRole::UserA),
        "user_b" => Ok(AuthRole::UserB),
        "admin" => Ok(AuthRole::Admin),
        "anon" => Ok(AuthRole::Anon),
        other => Err(format!("Unknown vault role '{other}'.")),
    }
}

fn format_bytes(len: usize) -> String {
    if len < 1024 {
        format!("{len} B")
    } else if len < 1024 * 1024 {
        format!("{:.1} KB", len as f64 / 1024.0)
    } else {
        format!("{:.1} MB", len as f64 / (1024.0 * 1024.0))
    }
}

// ---- Persisted settings & run models ------------------------------------------------------

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct AuthzSettings {
    pub config: AuthzConfig,
    /// Vault-stored identities added at run time; their secrets never leave the vault.
    pub vault_roles: Vec<String>,
    pub live: bool,
    /// Optional host filter persisted for batch runs (extra field ignored by older readers).
    #[serde(default)]
    pub host_filter: String,
}

impl Default for AuthzSettings {
    fn default() -> Self {
        Self {
            config: AuthzConfig {
                identities: Vec::new(),
                test_unauthenticated: false,
                session_headers: Vec::new(),
                enforced_markers: Vec::new(),
                similarity_threshold: DEFAULT_SIMILARITY_THRESHOLD,
                include_unsafe_methods: false,
            },
            vault_roles: Vec::new(),
            live: false,
            host_filter: String::new(),
        }
    }
}

#[derive(Debug, Clone, Default)]
pub struct AuthzRunSpec {
    pub traffic_ids: Vec<i64>,
    pub hosts: Vec<String>,
    pub limit: usize,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AuthzRunState {
    Running,
    Finished,
    Stopped,
}

#[derive(Debug, Clone)]
pub struct AuthzRunSummary {
    pub id: u64,
    pub state: AuthzRunState,
    pub total: usize,
    pub done: usize,
    pub tested: usize,
    pub errors: usize,
}

#[derive(Debug, Clone)]
pub struct AuthzLoaded {
    pub settings: AuthzSettings,
    pub results: Vec<AuthzResult>,
    pub stored_roles: Vec<String>,
}

// ---- Filtering, sorting, validation & matrix row model ------------------------------------

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum VerdictFilter {
    #[default]
    All,
    Bypass,
    Enforced,
    Inconclusive,
    Error,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum AuthzSort {
    #[default]
    Newest,
    Verdict,
    Host,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MatrixVerdict {
    Bypass,
    Enforced,
    Inconclusive,
    Error,
}

impl MatrixVerdict {
    fn label(self) -> &'static str {
        match self {
            MatrixVerdict::Bypass => "Bypass",
            MatrixVerdict::Enforced => "Enforced",
            MatrixVerdict::Inconclusive => "Inconclusive",
            MatrixVerdict::Error => "Error",
        }
    }

    fn tone(self) -> Tone {
        match self {
            MatrixVerdict::Bypass | MatrixVerdict::Error => Tone::Danger,
            MatrixVerdict::Enforced => Tone::Success,
            MatrixVerdict::Inconclusive => Tone::Warning,
        }
    }

    fn rank(self) -> u8 {
        match self {
            MatrixVerdict::Bypass => 3,
            MatrixVerdict::Error => 2,
            MatrixVerdict::Inconclusive => 1,
            MatrixVerdict::Enforced => 0,
        }
    }

    fn matches_filter(self, filter: VerdictFilter) -> bool {
        match filter {
            VerdictFilter::All => true,
            VerdictFilter::Bypass => self == MatrixVerdict::Bypass,
            VerdictFilter::Enforced => self == MatrixVerdict::Enforced,
            VerdictFilter::Inconclusive => self == MatrixVerdict::Inconclusive,
            VerdictFilter::Error => self == MatrixVerdict::Error,
        }
    }
}

#[derive(Debug, Clone, PartialEq)]
pub struct MatrixRow {
    pub row_key: String,
    pub method: String,
    pub url: String,
    pub original_traffic_id: Option<i64>,
    pub original_status: u16,
    pub original_length: usize,
    pub identity: String,
    pub replay_traffic_id: Option<i64>,
    pub replay_status: u16,
    pub replay_length: usize,
    pub similarity: f64,
    pub verdict: MatrixVerdict,
    pub checked_at_ms: i64,
    pub error_detail: Option<String>,
}

fn classify_variant(v: &AuthzVariant) -> MatrixVerdict {
    if v.status == 0 || v.status >= 500 {
        MatrixVerdict::Error
    } else {
        match v.verdict {
            AuthzVerdict::Bypassed => MatrixVerdict::Bypass,
            AuthzVerdict::Enforced => MatrixVerdict::Enforced,
            AuthzVerdict::Uncertain => MatrixVerdict::Inconclusive,
        }
    }
}

pub fn build_matrix_rows(results: &[AuthzResult], session_errors: &[MatrixRow]) -> Vec<MatrixRow> {
    let mut rows = Vec::new();
    for res in results {
        if res.variants.is_empty() {
            rows.push(MatrixRow {
                row_key: format!(
                    "err:{}:{}:{}",
                    res.checked_at_ms,
                    res.original_traffic_id.unwrap_or(0),
                    res.url
                ),
                method: res.method.clone(),
                url: res.url.clone(),
                original_traffic_id: res.original_traffic_id,
                original_status: res.original_status,
                original_length: res.original_length,
                identity: "—".to_string(),
                replay_traffic_id: None,
                replay_status: 0,
                replay_length: 0,
                similarity: 0.0,
                verdict: MatrixVerdict::Error,
                checked_at_ms: res.checked_at_ms,
                error_detail: Some("No variants completed for this exchange.".to_string()),
            });
            continue;
        }
        for v in &res.variants {
            let verdict = classify_variant(v);
            rows.push(MatrixRow {
                row_key: format!(
                    "{}:{}:{}:{}",
                    res.checked_at_ms,
                    res.original_traffic_id.unwrap_or(0),
                    v.traffic_id,
                    v.identity
                ),
                method: res.method.clone(),
                url: res.url.clone(),
                original_traffic_id: res.original_traffic_id,
                original_status: res.original_status,
                original_length: res.original_length,
                identity: v.identity.clone(),
                replay_traffic_id: Some(v.traffic_id),
                replay_status: v.status,
                replay_length: v.length,
                similarity: v.similarity,
                verdict,
                checked_at_ms: res.checked_at_ms,
                error_detail: (verdict == MatrixVerdict::Error)
                    .then(|| format!("Replay returned status {}", v.status)),
            });
        }
    }
    rows.extend(session_errors.iter().cloned());
    rows
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct VerdictCounts {
    pub all: usize,
    pub bypass: usize,
    pub enforced: usize,
    pub inconclusive: usize,
    pub error: usize,
}

pub fn count_verdicts(rows: &[MatrixRow]) -> VerdictCounts {
    let mut counts = VerdictCounts {
        all: rows.len(),
        ..VerdictCounts::default()
    };
    for row in rows {
        match row.verdict {
            MatrixVerdict::Bypass => counts.bypass += 1,
            MatrixVerdict::Enforced => counts.enforced += 1,
            MatrixVerdict::Inconclusive => counts.inconclusive += 1,
            MatrixVerdict::Error => counts.error += 1,
        }
    }
    counts
}

fn url_host(url: &str) -> &str {
    let rest = url.split_once("://").map_or(url, |(_, after)| after);
    rest.split('/').next().unwrap_or("")
}

pub fn filter_and_sort_rows(
    rows: &[MatrixRow],
    filter: VerdictFilter,
    query: &str,
    sort: AuthzSort,
) -> Vec<MatrixRow> {
    let needle = query.trim().to_ascii_lowercase();
    let mut kept: Vec<MatrixRow> = rows
        .iter()
        .filter(|row| {
            row.verdict.matches_filter(filter)
                && (needle.is_empty()
                    || format!("{} {} {}", row.method, row.url, row.identity)
                        .to_ascii_lowercase()
                        .contains(&needle))
        })
        .cloned()
        .collect();
    match sort {
        AuthzSort::Newest => kept.sort_by_key(|a| std::cmp::Reverse(a.checked_at_ms)),
        AuthzSort::Verdict => kept.sort_by(|a, b| {
            b.verdict
                .rank()
                .cmp(&a.verdict.rank())
                .then_with(|| b.checked_at_ms.cmp(&a.checked_at_ms))
        }),
        AuthzSort::Host => kept.sort_by(|a, b| {
            url_host(&a.url)
                .cmp(url_host(&b.url))
                .then_with(|| b.checked_at_ms.cmp(&a.checked_at_ms))
        }),
    }
    kept
}

// ---- Settings form parsing & validation ---------------------------------------------------

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct IdentityDraft {
    pub name: String,
    pub headers_text: String,
    pub cookies_text: String,
}

#[derive(Debug, Clone, PartialEq)]
pub struct AuthzForm {
    pub identities: Vec<IdentityDraft>,
    pub vault_roles: Vec<String>,
    pub test_unauthenticated: bool,
    pub session_headers_text: String,
    pub markers_text: String,
    pub similarity_text: String,
    pub include_unsafe_methods: bool,
    pub live: bool,
    pub host_filter: String,
}

impl Default for AuthzForm {
    fn default() -> Self {
        Self::from_settings(&AuthzSettings::default())
    }
}

pub fn parse_lines(text: &str) -> Vec<String> {
    text.lines()
        .map(str::trim)
        .filter(|line| !line.is_empty())
        .map(str::to_string)
        .collect()
}

pub fn parse_hosts(text: &str) -> Vec<String> {
    text.split(|c: char| c == ',' || c.is_whitespace())
        .map(str::trim)
        .filter(|h| !h.is_empty())
        .map(str::to_string)
        .collect()
}

pub fn parse_header_lines(text: &str) -> (BTreeMap<String, String>, Vec<String>) {
    let mut headers = BTreeMap::new();
    let mut rejected = Vec::new();
    for line in parse_lines(text) {
        let Some((name, value)) = line.split_once(':') else {
            rejected.push(line);
            continue;
        };
        let name = name.trim();
        if name.is_empty() || name.contains(char::is_whitespace) {
            rejected.push(line);
            continue;
        }
        headers.insert(name.to_string(), value.trim().to_string());
    }
    (headers, rejected)
}

impl AuthzForm {
    pub fn from_settings(settings: &AuthzSettings) -> Self {
        let identities = settings
            .config
            .identities
            .iter()
            .map(|id| {
                let mut cookies = String::new();
                let mut other_lines = Vec::new();
                for (k, v) in &id.headers {
                    if k.eq_ignore_ascii_case("cookie") {
                        if !cookies.is_empty() {
                            cookies.push_str("; ");
                        }
                        cookies.push_str(v);
                    } else {
                        other_lines.push(format!("{k}: {v}"));
                    }
                }
                IdentityDraft {
                    name: id.name.clone(),
                    headers_text: other_lines.join("\n"),
                    cookies_text: cookies,
                }
            })
            .collect();
        Self {
            identities,
            vault_roles: settings.vault_roles.clone(),
            test_unauthenticated: settings.config.test_unauthenticated,
            session_headers_text: settings.config.session_headers.join("\n"),
            markers_text: settings.config.enforced_markers.join("\n"),
            similarity_text: format!("{:.2}", settings.config.similarity_threshold),
            include_unsafe_methods: settings.config.include_unsafe_methods,
            live: settings.live,
            host_filter: settings.host_filter.clone(),
        }
    }

    pub fn to_settings(&self) -> Result<AuthzSettings, Vec<String>> {
        let mut errors = Vec::new();
        let mut seen = HashSet::new();
        let mut identities = Vec::with_capacity(self.identities.len());

        for (index, draft) in self.identities.iter().enumerate() {
            let trimmed_name = draft.name.trim();
            let label = if trimmed_name.is_empty() {
                format!("Identity {}", index + 1)
            } else {
                trimmed_name.to_string()
            };
            if trimmed_name.is_empty() {
                errors.push(format!("{label} needs a name."));
            } else {
                let key = trimmed_name.to_ascii_lowercase();
                if !seen.insert(key) {
                    errors.push(format!("{label} is listed twice."));
                }
            }
            let (mut headers, rejected) = parse_header_lines(&draft.headers_text);
            // One Cookie header: "cookie:" lines in the headers box join the Cookie field,
            // so no case variant of the name is sent twice or lost on the next load.
            let mut cookies: Vec<String> = Vec::new();
            headers.retain(|name, value| {
                if name.eq_ignore_ascii_case("cookie") {
                    cookies.push(value.clone());
                    false
                } else {
                    true
                }
            });
            let cookie = draft.cookies_text.trim();
            if !cookie.is_empty() {
                cookies.push(cookie.to_string());
            }
            cookies.retain(|c| !c.is_empty());
            if !cookies.is_empty() {
                headers.insert("Cookie".to_string(), cookies.join("; "));
            }
            if headers.is_empty() {
                errors.push(format!("{label} needs at least one header or cookie."));
            }
            for bad in rejected {
                errors.push(format!("{label}: \"{bad}\" is not a Name: value header."));
            }
            identities.push(AuthzIdentity {
                name: trimmed_name.to_string(),
                headers,
            });
        }

        let threshold = match self.similarity_text.trim().parse::<f64>() {
            Ok(v) if v.is_finite() && (0.0..=1.0).contains(&v) => v,
            _ => {
                errors
                    .push("Similarity threshold must be a number between 0.0 and 1.0.".to_string());
                DEFAULT_SIMILARITY_THRESHOLD
            }
        };

        if !errors.is_empty() {
            return Err(errors);
        }

        Ok(AuthzSettings {
            config: AuthzConfig {
                identities,
                test_unauthenticated: self.test_unauthenticated,
                session_headers: parse_lines(&self.session_headers_text),
                enforced_markers: parse_lines(&self.markers_text),
                similarity_threshold: threshold,
                include_unsafe_methods: self.include_unsafe_methods,
            },
            vault_roles: self.vault_roles.clone(),
            live: self.live,
            host_filter: self.host_filter.trim().to_string(),
        })
    }
}

pub fn validate_settings(settings: &AuthzSettings) -> Result<(), String> {
    if !settings.config.similarity_threshold.is_finite()
        || !(0.0..=1.0).contains(&settings.config.similarity_threshold)
    {
        return Err("Similarity threshold must be between 0.0 and 1.0.".to_string());
    }
    let mut seen = HashSet::new();
    for identity in &settings.config.identities {
        let name = identity.name.trim();
        if name.is_empty() || identity.headers.is_empty() {
            return Err(format!(
                "Identity \"{}\" needs a name and at least one header.",
                identity.name
            ));
        }
        if !seen.insert(name.to_ascii_lowercase()) {
            return Err(format!("Identity \"{name}\" is listed twice."));
        }
    }
    Ok(())
}

// ---- Storage & backend helpers ------------------------------------------------------------

fn load_settings(store: &WorkspaceStore) -> AuthzSettings {
    store
        .get_kv(SETTINGS_KV)
        .ok()
        .flatten()
        .and_then(|raw| serde_json::from_str(&raw).ok())
        .unwrap_or_default()
}

fn save_settings_kv(store: &WorkspaceStore, settings: &AuthzSettings) -> Result<(), String> {
    validate_settings(settings)?;
    let raw = serde_json::to_string(settings).map_err(|e| e.to_string())?;
    store
        .set_kv(SETTINGS_KV, &raw, now_ms())
        .map_err(|e| e.to_string())
}

fn load_results(store: &WorkspaceStore) -> Vec<AuthzResult> {
    store
        .get_kv(RESULTS_KV)
        .ok()
        .flatten()
        .and_then(|raw| serde_json::from_str(&raw).ok())
        .unwrap_or_default()
}

fn store_result(store: &WorkspaceStore, result: &AuthzResult) {
    let _guard = RESULTS_WRITE_LOCK
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let mut all = load_results(store);
    if result.original_traffic_id.is_some() {
        all.retain(|r| r.original_traffic_id != result.original_traffic_id);
    }
    all.insert(0, result.clone());
    all.truncate(MAX_RESULTS);
    if let Ok(raw) = serde_json::to_string(&all) {
        let _ = store.set_kv(RESULTS_KV, &raw, now_ms());
    }
}

fn is_static(path: &str) -> bool {
    let path = path.split(['?', '#']).next().unwrap_or_default();
    path.rsplit_once('.').is_some_and(|(_, ext)| {
        STATIC_EXTENSIONS
            .iter()
            .any(|s| s.eq_ignore_ascii_case(ext))
    })
}

fn build_original(blobs: &BlobStore, record: TrafficRecord) -> (ReplayRequest, u16, Vec<u8>, i64) {
    let url = record_url(&record);
    let req_headers = HeaderList::from_json(&record.request_headers_json).unwrap_or_default();
    let resp_headers = HeaderList::from_json(&record.response_headers_json).unwrap_or_default();
    let request_body = record
        .request_blob_hash
        .as_deref()
        .and_then(|h| blobs.get(h).ok())
        .unwrap_or_default();
    let response_raw = record
        .response_blob_hash
        .as_deref()
        .and_then(|h| blobs.get(h).ok())
        .unwrap_or_default();
    let response_body = decode_body_for_text(
        resp_headers.get_joined("content-encoding").as_deref(),
        &response_raw,
    )
    .into_bytes();
    let headers = req_headers
        .into_iter()
        .filter(|(k, _)| {
            !SKIPPED_REQUEST_HEADERS
                .iter()
                .any(|skip| k.eq_ignore_ascii_case(skip))
        })
        .collect();
    let request = ReplayRequest {
        method: record.method,
        url,
        headers,
        body: request_body,
    };
    (request, record.status_code, response_body, record.id)
}

fn run_records(
    store: &WorkspaceStore,
    spec: &AuthzRunSpec,
    config: &AuthzConfig,
) -> Result<Vec<TrafficRecord>, String> {
    let filter = if spec.traffic_ids.is_empty() {
        TrafficQueryFilter {
            hosts: (!spec.hosts.is_empty()).then(|| spec.hosts.clone()),
            tools: vec![TrafficTool::Proxy],
            status_classes: vec![2],
            hide_extensions: STATIC_EXTENSIONS.iter().map(|s| (*s).to_string()).collect(),
            methods: if config.include_unsafe_methods {
                Vec::new()
            } else {
                vec!["GET".into(), "HEAD".into(), "OPTIONS".into()]
            },
            ..TrafficQueryFilter::default()
        }
    } else {
        TrafficQueryFilter {
            ids: Some(spec.traffic_ids.clone()),
            ..TrafficQueryFilter::default()
        }
    };
    let limit = if spec.traffic_ids.is_empty() {
        spec.limit.clamp(1, MAX_RUN_EXCHANGES)
    } else {
        spec.traffic_ids.len().min(MAX_RUN_EXCHANGES)
    };
    let mut out = Vec::new();
    while out.len() < limit {
        let page = store
            .query_traffic(
                &filter,
                TrafficSort::default(),
                TrafficPage {
                    offset: out.len() as u64,
                    limit: PAGE.min(limit - out.len()),
                },
            )
            .map_err(|e| e.to_string())?;
        if page.rows.is_empty() {
            break;
        }
        out.extend(page.rows.into_iter().map(|row| row.record));
    }
    Ok(out)
}

async fn resolve_identities(
    vault: &tokio::sync::Mutex<penta_agent::CredentialVault>,
    settings: &AuthzSettings,
) -> Vec<AuthzIdentity> {
    let guard = vault.lock().await;
    let mut out = settings.config.identities.clone();
    for role in &settings.vault_roles {
        if let Ok((name, value)) =
            parse_auth_role(role).and_then(|r| guard.header_for_role(r).map_err(|e| e.to_string()))
        {
            out.push(AuthzIdentity {
                name: role.clone(),
                headers: BTreeMap::from([(name, value)]),
            });
        }
    }
    out
}

fn list_stored_roles(vault: &penta_agent::CredentialVault) -> Vec<String> {
    VAULT_ROLES
        .iter()
        .filter_map(|role_name| {
            let role = parse_auth_role(role_name).ok()?;
            vault.header_for_role(role).ok()?;
            Some((*role_name).to_string())
        })
        .collect()
}

// ---- Host backend wiring ------------------------------------------------------------------

impl Host {
    pub(crate) fn load_authz(&self) -> impl Future<Output = AuthzLoaded> + Send + 'static {
        let store = self.store.clone();
        let vault = Arc::clone(&self.vault);
        let authz_live = Arc::clone(&self.authz_live);
        async move {
            let settings = load_settings(&store);
            authz_live.store(settings.live, Ordering::Relaxed);
            let results = load_results(&store);
            let stored_roles = {
                let guard = vault.lock().await;
                list_stored_roles(&guard)
            };
            AuthzLoaded {
                settings,
                results,
                stored_roles,
            }
        }
    }

    pub(crate) fn save_authz_settings(
        &self,
        settings: AuthzSettings,
    ) -> impl Future<Output = Result<AuthzSettings, String>> + Send + 'static {
        let store = self.store.clone();
        let authz_live = Arc::clone(&self.authz_live);
        async move {
            save_settings_kv(&store, &settings)?;
            authz_live.store(settings.live, Ordering::Relaxed);
            Ok(settings)
        }
    }

    pub(crate) fn set_authz_live(
        &self,
        live: bool,
    ) -> impl Future<Output = Result<AuthzSettings, String>> + Send + 'static {
        let store = self.store.clone();
        let authz_live = Arc::clone(&self.authz_live);
        async move {
            let mut settings = load_settings(&store);
            settings.live = live;
            save_settings_kv(&store, &settings)?;
            authz_live.store(live, Ordering::Relaxed);
            Ok(settings)
        }
    }

    pub(crate) fn store_authz_vault_secret(
        &self,
        role_str: String,
        header_name: String,
        secret_value: String,
    ) -> impl Future<Output = Result<Vec<String>, String>> + Send + 'static {
        let vault = Arc::clone(&self.vault);
        async move {
            let role = parse_auth_role(&role_str)?;
            let header = header_name.trim().to_string();
            let secret = secret_value.trim().to_string();
            if header.is_empty() {
                return Err(
                    "Enter a header name (for example Authorization or Cookie).".to_string()
                );
            }
            if secret.is_empty() {
                return Err("Enter a secret value to seal in the Vault.".to_string());
            }
            let mut guard = vault.lock().await;
            guard
                .store_role_secret(format!("authz-{}", role.as_str()), role, header, &secret)
                .map_err(|e| e.to_string())?;
            Ok(list_stored_roles(&guard))
        }
    }

    pub(crate) fn clear_authz_results(
        &self,
    ) -> impl Future<Output = Result<(), String>> + Send + 'static {
        let store = self.store.clone();
        async move {
            let _guard = RESULTS_WRITE_LOCK
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            store
                .set_kv(RESULTS_KV, "[]", now_ms())
                .map_err(|e| e.to_string())
        }
    }

    pub(crate) fn run_authz_batch(
        &self,
        spec: AuthzRunSpec,
        control: Arc<AttackControl>,
        ui: Option<Proxy<App>>,
    ) -> impl Future<Output = Result<AuthzRunSummary, String>> + Send + 'static {
        let store = self.store.clone();
        let blobs = self.blobs.clone();
        let bus = self.bus.clone();
        let scope = Arc::clone(&self.scope);
        let pacer = Arc::clone(&self.pacer);
        let vault = Arc::clone(&self.vault);
        async move {
            let settings = load_settings(&store);
            let identities = resolve_identities(&vault, &settings).await;
            if identities.is_empty() && !settings.config.test_unauthenticated {
                return Err(
                    "Add an identity, select a Vault role with a stored secret, or enable unauthenticated checks first."
                        .to_string(),
                );
            }
            let policy = scope.lock().await.for_operator();
            let raw_records = run_records(&store, &spec, &settings.config)?;
            let records: Vec<TrafficRecord> = raw_records
                .into_iter()
                .filter(|r| !is_static(&r.path) && policy.url_in_scope(&record_url(r)))
                .collect();
            if records.is_empty() {
                return Err("No matching in-scope 2xx proxied requests in history.".to_string());
            }

            let run_id = NEXT_RUN_ID.fetch_add(1, Ordering::Relaxed);
            let mut summary = AuthzRunSummary {
                id: run_id,
                state: AuthzRunState::Running,
                total: records.len(),
                done: 0,
                tested: 0,
                errors: 0,
            };
            if let Some(ref proxy) = ui {
                let snap = summary.clone();
                proxy.send(move |app: &mut App, _| {
                    app.authz.latest_run = Some(snap);
                });
            }

            let pacer_snap = pacer.lock().await.clone();
            for record in records {
                if control.is_stopped() {
                    break;
                }
                let rec_method = record.method.clone();
                let rec_url = record_url(&record);
                let rec_status = record.status_code;
                let rec_id = record.id;
                let (request, status, body, id) = build_original(&blobs, record);
                let orig_len = body.len();
                let ctx = AttackContext {
                    policy: &policy,
                    pacer: &pacer_snap,
                    store: &store,
                    blobs: Some(&blobs),
                    bus: Some(&bus),
                };
                let outcome = check_authorization(
                    AuthzOriginal {
                        request: &request,
                        status,
                        body: &body,
                        traffic_id: Some(id),
                    },
                    &identities,
                    &settings.config,
                    ctx,
                    &control,
                )
                .await;
                summary.done += 1;
                match outcome {
                    Some(result) => {
                        store_result(&store, &result);
                        summary.tested += 1;
                        if let Some(ref proxy) = ui {
                            let snap = summary.clone();
                            proxy.send(move |app: &mut App, _| {
                                app.authz.upsert_result(result);
                                app.authz.latest_run = Some(snap);
                            });
                        }
                    }
                    None if !control.is_stopped() => {
                        summary.errors += 1;
                        let err_row = MatrixRow {
                            row_key: format!("err:{}:{rec_id}:{rec_url}", now_ms()),
                            method: rec_method,
                            url: rec_url,
                            original_traffic_id: Some(rec_id),
                            original_status: rec_status,
                            original_length: orig_len,
                            identity: "Replay failed".to_string(),
                            replay_traffic_id: None,
                            replay_status: 0,
                            replay_length: 0,
                            similarity: 0.0,
                            verdict: MatrixVerdict::Error,
                            checked_at_ms: now_ms(),
                            error_detail: Some(
                                "Replay failed or was skipped by scope/network policy.".to_string(),
                            ),
                        };
                        if let Some(ref proxy) = ui {
                            let snap = summary.clone();
                            proxy.send(move |app: &mut App, _| {
                                app.authz.session_errors.insert(0, err_row);
                                app.authz.session_errors.truncate(200);
                                app.authz.latest_run = Some(snap);
                            });
                        }
                    }
                    None => {}
                }
            }

            summary.state = if control.is_stopped() {
                AuthzRunState::Stopped
            } else {
                AuthzRunState::Finished
            };
            Ok(summary)
        }
    }

    pub(crate) fn check_authz_live_exchange(
        &self,
        traffic_id: i64,
    ) -> impl Future<Output = Option<AuthzResult>> + Send + 'static {
        let store = self.store.clone();
        let blobs = self.blobs.clone();
        let bus = self.bus.clone();
        let scope = Arc::clone(&self.scope);
        let pacer = Arc::clone(&self.pacer);
        let vault = Arc::clone(&self.vault);
        let authz_live = Arc::clone(&self.authz_live);
        async move {
            if !authz_live.load(Ordering::Relaxed) {
                return None;
            }
            let record = store.get_traffic_by_id(traffic_id).ok().flatten()?;
            if record.tool != TrafficTool::Proxy || is_static(&record.path) {
                return None;
            }
            let policy = scope.lock().await.for_operator();
            if !policy.url_in_scope(&record_url(&record)) {
                return None;
            }
            let settings = load_settings(&store);
            let identities = resolve_identities(&vault, &settings).await;
            if identities.is_empty() && !settings.config.test_unauthenticated {
                return None;
            }
            let (request, status, body, id) = build_original(&blobs, record);
            let pacer_snap = pacer.lock().await.clone();
            let control = AttackControl::default();
            let ctx = AttackContext {
                policy: &policy,
                pacer: &pacer_snap,
                store: &store,
                blobs: Some(&blobs),
                bus: Some(&bus),
            };
            let result = check_authorization(
                AuthzOriginal {
                    request: &request,
                    status,
                    body: &body,
                    traffic_id: Some(id),
                },
                &identities,
                &settings.config,
                ctx,
                &control,
            )
            .await?;
            store_result(&store, &result);
            Some(result)
        }
    }
}

// ---- Pane UI state & actions --------------------------------------------------------------

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
enum SubTab {
    #[default]
    Matrix,
    Settings,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
enum InspectorSide {
    #[default]
    Response,
    Request,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum OpenMenu {
    Tab,
    Sort,
    VaultRole,
    InspectorSide,
}

pub struct State {
    loaded: bool,
    tab: SubTab,
    open_menu: Option<OpenMenu>,
    // Saved settings & editable form
    saved: AuthzSettings,
    form: AuthzForm,
    form_errors: Vec<String>,
    stored_roles: Vec<String>,
    saving: bool,
    // Inline vault secret store helper
    vault_role_idx: usize,
    vault_header_name: String,
    vault_secret_value: String,
    vault_busy: bool,
    // Batch run state
    limit_text: String,
    active_control: Option<Arc<AttackControl>>,
    latest_run: Option<AuthzRunSummary>,
    // Results matrix & filters
    results: Vec<AuthzResult>,
    session_errors: Vec<MatrixRow>,
    verdict_filter: VerdictFilter,
    filter_text: String,
    sort: AuthzSort,
    // Inspector selection & loaded details
    selected_row_key: Option<String>,
    inspector_side: InspectorSide,
    baseline_detail: Option<(i64, Detail)>,
    replay_detail: Option<(i64, Detail)>,
}

impl Default for State {
    fn default() -> Self {
        let saved = AuthzSettings::default();
        let form = AuthzForm::from_settings(&saved);
        Self {
            loaded: false,
            tab: SubTab::Matrix,
            open_menu: None,
            saved,
            form,
            form_errors: Vec::new(),
            stored_roles: Vec::new(),
            saving: false,
            vault_role_idx: 0,
            vault_header_name: "Authorization".to_string(),
            vault_secret_value: String::new(),
            vault_busy: false,
            limit_text: "50".to_string(),
            active_control: None,
            latest_run: None,
            results: Vec::new(),
            session_errors: Vec::new(),
            verdict_filter: VerdictFilter::All,
            filter_text: String::new(),
            sort: AuthzSort::Newest,
            selected_row_key: None,
            inspector_side: InspectorSide::Response,
            baseline_detail: None,
            replay_detail: None,
        }
    }
}

impl State {
    fn configured(&self) -> bool {
        let has_stored_vault = self
            .saved
            .vault_roles
            .iter()
            .any(|r| self.stored_roles.contains(r));
        !self.saved.config.identities.is_empty()
            || has_stored_vault
            || self.saved.config.test_unauthenticated
    }

    fn is_dirty(&self) -> bool {
        match self.form.to_settings() {
            Ok(draft) => draft != self.saved,
            Err(_) => true,
        }
    }

    fn upsert_result(&mut self, result: AuthzResult) {
        if result.original_traffic_id.is_some() {
            self.results
                .retain(|r| r.original_traffic_id != result.original_traffic_id);
        }
        self.results.insert(0, result);
        self.results.truncate(MAX_RESULTS);
    }
}

pub fn opened(app: &mut App, _act: &mut Act) {
    if app.authz.loaded {
        return;
    }
    let Some(host) = app.host.clone() else { return };
    app.spawn(host.load_authz(), |app, _, loaded| {
        let configured = !loaded.settings.config.identities.is_empty()
            || !loaded.settings.vault_roles.is_empty()
            || loaded.settings.config.test_unauthenticated;
        app.authz.form = AuthzForm::from_settings(&loaded.settings);
        app.authz.saved = loaded.settings;
        app.authz.results = loaded.results;
        app.authz.stored_roles = loaded.stored_roles;
        app.authz.loaded = true;
        if !configured && app.authz.results.is_empty() {
            app.authz.tab = SubTab::Settings;
        }
    });
}

pub fn on_event(app: &mut App, _act: &mut Act, ev: &WorkspaceEvent) {
    if ev.kind != EventKind::TrafficExchangeCaptured {
        return;
    }
    let Some(host) = app.host.clone() else { return };
    if !host.authz_live.load(Ordering::Relaxed) {
        return;
    }
    let Some(traffic_id) = ev.payload.get("traffic_id").and_then(|v| v.as_i64()) else {
        return;
    };
    app.spawn(
        host.check_authz_live_exchange(traffic_id),
        |app, _, outcome| {
            if let Some(result) = outcome {
                app.authz.upsert_result(result);
            }
        },
    );
}

fn toggle_live(app: &mut App, live: bool) {
    let Some(host) = app.host.clone() else { return };
    app.spawn(host.set_authz_live(live), move |app, _, res| match res {
        Ok(settings) => {
            app.authz.saved.live = settings.live;
            app.authz.form.live = settings.live;
            app.toast(
                Tone::Neutral,
                if settings.live {
                    "Live authorization auto-check enabled."
                } else {
                    "Live authorization auto-check paused."
                },
            );
        }
        Err(e) => app.toast(Tone::Danger, format!("Could not update live mode: {e}")),
    });
}

fn save_settings(app: &mut App) {
    let Some(host) = app.host.clone() else { return };
    if app.authz.saving {
        return;
    }
    let settings = match app.authz.form.to_settings() {
        Ok(s) => {
            app.authz.form_errors.clear();
            s
        }
        Err(errs) => {
            app.authz.form_errors = errs;
            app.toast(
                Tone::Danger,
                "Fix the highlighted authorization settings first.",
            );
            return;
        }
    };
    app.authz.saving = true;
    app.spawn(host.save_authz_settings(settings), |app, _, res| {
        app.authz.saving = false;
        match res {
            Ok(stored) => {
                app.authz.form = AuthzForm::from_settings(&stored);
                app.authz.saved = stored;
                app.authz.form_errors.clear();
                app.toast(Tone::Success, "Authorization settings saved.");
            }
            Err(e) => {
                app.authz.form_errors = vec![e.clone()];
                app.toast(Tone::Danger, format!("Settings not saved: {e}"));
            }
        }
    });
}

fn store_vault_secret(app: &mut App) {
    let Some(host) = app.host.clone() else { return };
    if app.authz.vault_busy {
        return;
    }
    let role_str = VAULT_ROLES
        .get(app.authz.vault_role_idx)
        .copied()
        .unwrap_or("user_a")
        .to_string();
    let header = app.authz.vault_header_name.clone();
    let secret = app.authz.vault_secret_value.clone();
    app.authz.vault_busy = true;
    app.spawn(
        host.store_authz_vault_secret(role_str.clone(), header, secret),
        move |app, _, res| {
            app.authz.vault_busy = false;
            match res {
                Ok(roles) => {
                    app.authz.stored_roles = roles;
                    app.authz.vault_secret_value.clear();
                    if !app.authz.form.vault_roles.contains(&role_str) {
                        app.authz.form.vault_roles.push(role_str.clone());
                    }
                    app.toast(
                        Tone::Success,
                        format!("Sealed secret for Vault role '{role_str}'."),
                    );
                }
                Err(e) => app.toast(Tone::Danger, format!("Vault secret not stored: {e}")),
            }
        },
    );
}

fn start_batch_check(app: &mut App) {
    let Some(host) = app.host.clone() else { return };
    if app.authz.active_control.is_some() {
        return;
    }
    let limit = app
        .authz
        .limit_text
        .trim()
        .parse::<usize>()
        .map_or(50, |n| n.clamp(1, MAX_RUN_EXCHANGES));
    app.authz.limit_text = limit.to_string();
    let hosts = parse_hosts(&app.authz.saved.host_filter);
    let spec = AuthzRunSpec {
        traffic_ids: Vec::new(),
        hosts,
        limit,
    };
    let control = Arc::new(AttackControl::default());
    app.authz.active_control = Some(Arc::clone(&control));
    let ui = app.ui.clone();
    app.spawn(host.run_authz_batch(spec, control, ui), |app, _, res| {
        app.authz.active_control = None;
        match res {
            Ok(summary) => {
                let tested = summary.tested;
                let total = summary.total;
                let stopped = summary.state == AuthzRunState::Stopped;
                app.authz.latest_run = Some(summary);
                let msg = if stopped {
                    format!("Authorization batch stopped ({tested}/{total} replayed).")
                } else {
                    format!("Authorization batch finished ({tested}/{total} replayed).")
                };
                let tone = if stopped || tested < total {
                    Tone::Warning
                } else {
                    Tone::Success
                };
                app.toast(tone, msg);
            }
            Err(e) => app.toast(Tone::Danger, format!("Batch check did not run: {e}")),
        }
    });
}

fn stop_batch_check(app: &mut App) {
    if let Some(control) = &app.authz.active_control {
        control.stop();
        app.toast(Tone::Neutral, "Stopping authorization batch…");
    }
}

fn clear_results(app: &mut App) {
    let Some(host) = app.host.clone() else { return };
    app.spawn(host.clear_authz_results(), |app, _, res| match res {
        Ok(()) => {
            app.authz.results.clear();
            app.authz.session_errors.clear();
            app.authz.selected_row_key = None;
            app.authz.baseline_detail = None;
            app.authz.replay_detail = None;
            app.toast(Tone::Neutral, "Cleared authorization results.");
        }
        Err(e) => app.toast(Tone::Danger, format!("Could not clear results: {e}")),
    });
}

fn select_row(app: &mut App, row: &MatrixRow) {
    app.authz.selected_row_key = Some(row.row_key.clone());
    let Some(host) = app.host.clone() else { return };

    // A detail lands only while its row is still the selected one: an older, slower load
    // must not replace the one for the row now shown.
    if let Some(orig_id) = row.original_traffic_id {
        if app.authz.baseline_detail.as_ref().map(|(id, _)| *id) != Some(orig_id) {
            app.authz.baseline_detail = None;
            let key = row.row_key.clone();
            app.spawn(host.traffic_detail(orig_id), move |app, _, res| {
                if app.authz.selected_row_key.as_deref() != Some(key.as_str()) {
                    return;
                }
                match res {
                    Ok(detail) => app.authz.baseline_detail = Some((orig_id, detail)),
                    Err(e) => app.toast(
                        Tone::Danger,
                        format!("Could not load baseline exchange #{orig_id}: {e}"),
                    ),
                }
            });
        }
    } else {
        app.authz.baseline_detail = None;
    }

    if let Some(rep_id) = row.replay_traffic_id {
        if app.authz.replay_detail.as_ref().map(|(id, _)| *id) != Some(rep_id) {
            app.authz.replay_detail = None;
            let key = row.row_key.clone();
            app.spawn(host.traffic_detail(rep_id), move |app, _, res| {
                if app.authz.selected_row_key.as_deref() != Some(key.as_str()) {
                    return;
                }
                match res {
                    Ok(detail) => app.authz.replay_detail = Some((rep_id, detail)),
                    Err(e) => app.toast(
                        Tone::Danger,
                        format!("Could not load replayed exchange #{rep_id}: {e}"),
                    ),
                }
            });
        }
    } else {
        app.authz.replay_detail = None;
    }
}

fn open_in_repeater(app: &mut App, _act: &mut Act, traffic_id: i64) {
    let Some(host) = app.host.clone() else { return };
    app.spawn(host.traffic_detail(traffic_id), |app, act, res| match res {
        Ok(detail) => repeater::load_from_history(app, act, &detail),
        Err(e) => app.toast(Tone::Danger, format!("Could not open in Repeater: {e}")),
    });
}

// ---- View rendering -----------------------------------------------------------------------

fn btn_w(cx: &Cx, label: &str, with_icon: bool) -> f32 {
    let tk = Tokens::of(cx.theme());
    ui::text_w(tk.text.label.size, label)
        + space::XL
        + if with_icon { tk.icon + space::XS } else { 0.0 }
}

fn top_toolbar(app: &App, cx: &Cx, width: f32, size: Size) -> El<App> {
    let s = &app.authz;
    let running = s.active_control.is_some();
    let configured = s.configured();
    let has_results = !s.results.is_empty() || !s.session_errors.is_empty();
    let tab_idx = match s.tab {
        SubTab::Matrix => 0,
        SubTab::Settings => 1,
    };

    let tabs = ui::segmented(
        "authz-tab",
        "Authorization section",
        ["Results Matrix", "Identities & Settings"],
    )
    .selected(Some(tab_idx))
    .fold(size, s.open_menu == Some(OpenMenu::Tab), |app, open| {
        app.authz.open_menu = open.then_some(OpenMenu::Tab);
    })
    .on_select(|app: &mut App, _, idx| {
        app.authz.tab = if idx == 0 {
            SubTab::Matrix
        } else {
            SubTab::Settings
        };
        app.authz.open_menu = None;
    })
    .build(cx);

    let tabs_w = if size == Size::Compact { 170.0 } else { 290.0 };

    let mut tb = ui::toolbar("authz-toolbar", width).start(Item::new(tabs, tabs_w));

    if s.tab == SubTab::Matrix {
        let run_btn = ui::button(cx, "authz-run-batch", "Run Batch Check", Kind::Primary)
            .icon(Builtin::Play)
            .disabled(!configured || running)
            .on_press(|app: &mut App, _| start_batch_check(app))
            .build(cx);
        tb = tb.start(Item::new(run_btn, btn_w(cx, "Run Batch Check", true)));

        if running {
            let stop_btn = ui::button(cx, "authz-stop-batch", "Stop", Kind::Danger)
                .on_press(|app: &mut App, _| stop_batch_check(app))
                .build(cx);
            tb = tb.start(Item::new(stop_btn, btn_w(cx, "Stop", false)));
        }
    }

    let live_on = s.saved.live;
    let live_chip = ui::chip_toggle(cx, "authz-live-toggle", "Live Auto-Check", live_on)
        .on_change(|app: &mut App, _, on| toggle_live(app, on))
        .build(cx);

    let clear_btn = ui::button(cx, "authz-clear", "Clear Results", Kind::Ghost)
        .disabled(!has_results)
        .on_press(|app: &mut App, _| clear_results(app))
        .build(cx);

    tb = tb
        .end(
            Item::new(live_chip, btn_w(cx, "Live Auto-Check", false)).fold(
                1,
                MenuOption::new("Live Auto-Check")
                    .checked(live_on)
                    .on_press(move |app: &mut App, _| toggle_live(app, !live_on)),
            ),
        )
        .end(
            Item::new(clear_btn, btn_w(cx, "Clear Results", false)).fold(
                0,
                MenuOption::new("Clear Results")
                    .disabled(!has_results)
                    .on_press(|app: &mut App, _| clear_results(app)),
            ),
        );

    tb.build(app, cx)
}

fn matrix_tab(app: &App, cx: &Cx, size: Size) -> El<App> {
    let t = cx.theme();
    let tk = Tokens::of(t);
    let s = &app.authz;
    let all_rows = build_matrix_rows(&s.results, &s.session_errors);
    let counts = count_verdicts(&all_rows);
    let visible = filter_and_sort_rows(&all_rows, s.verdict_filter, &s.filter_text, s.sort);

    let selected_row = s
        .selected_row_key
        .as_deref()
        .and_then(|key| visible.iter().find(|r| r.row_key == key));

    let chip = |key: &str, label: String, target: VerdictFilter| {
        ui::chip_toggle(cx, key, label.as_str(), s.verdict_filter == target)
            .on_change(move |app: &mut App, _, _| app.authz.verdict_filter = target)
            .build(cx)
    };

    let sort_idx = match s.sort {
        AuthzSort::Newest => 0,
        AuthzSort::Verdict => 1,
        AuthzSort::Host => 2,
    };
    let sort_select = ui::select("authz-sort", "Sort")
        .options(["Newest", "Most serious", "Host"])
        .selected(Some(sort_idx))
        .open(s.open_menu == Some(OpenMenu::Sort))
        .on_open(|app, open| {
            app.authz.open_menu = open.then_some(OpenMenu::Sort);
        })
        .on_choose(|app, idx| {
            app.authz.sort = match idx {
                1 => AuthzSort::Verdict,
                2 => AuthzSort::Host,
                _ => AuthzSort::Newest,
            };
        })
        .build(cx);

    let filters_bar = wrap_row()
        .key("authz-filters")
        .w_full()
        .shrink(0.0)
        .pad_xy(tk.inset, space::SM)
        .gap(tk.gap)
        .align(Align::Center)
        .child(chip(
            "authz-filter-all",
            format!("All ({})", counts.all),
            VerdictFilter::All,
        ))
        .child(chip(
            "authz-filter-bypass",
            format!("Bypass ({})", counts.bypass),
            VerdictFilter::Bypass,
        ))
        .child(chip(
            "authz-filter-enforced",
            format!("Enforced ({})", counts.enforced),
            VerdictFilter::Enforced,
        ))
        .child(chip(
            "authz-filter-inconclusive",
            format!("Inconclusive ({})", counts.inconclusive),
            VerdictFilter::Inconclusive,
        ))
        .child(chip(
            "authz-filter-error",
            format!("Error ({})", counts.error),
            VerdictFilter::Error,
        ))
        .child(
            ui::field(cx, "authz-search", "Filter matrix", &s.filter_text)
                .placeholder("Filter by method, URL or identity…")
                .on_change(|app: &mut App, _, v: String| app.authz.filter_text = v)
                .build(cx)
                .w(240.0)
                .min_w(240.0)
                .grow(1.0),
        )
        .child(sort_select);

    let mut top = col().w_full().shrink(0.0).child(filters_bar);

    if let Some(run) = &s.latest_run {
        let frac = if run.total == 0 {
            0.0_f64
        } else {
            run.done as f64 / run.total as f64
        };
        let (label, tone) = match run.state {
            AuthzRunState::Running => (
                format!(
                    "Run #{} · Checking {}/{} ({} replayed)",
                    run.id, run.done, run.total, run.tested
                ),
                Tone::Neutral,
            ),
            AuthzRunState::Finished => (
                format!(
                    "Run #{} finished · {} of {} replayed",
                    run.id, run.tested, run.total
                ),
                if run.tested < run.total {
                    Tone::Warning
                } else {
                    Tone::Success
                },
            ),
            AuthzRunState::Stopped => (
                format!(
                    "Run #{} stopped · {} of {} replayed",
                    run.id, run.tested, run.total
                ),
                Tone::Warning,
            ),
        };
        top = top.child(ui::divider(t)).child(
            row()
                .key("authz-run-progress-bar")
                .w_full()
                .shrink(0.0)
                .pad_xy(tk.inset, space::XS)
                .gap(tk.gap)
                .align(Align::Center)
                .child(
                    ProgressBar::new("authz-progress", "Batch check progress")
                        .value(Some(frac))
                        .value_text(label.clone())
                        .tone(tone)
                        .build(cx)
                        .w(0.0)
                        .grow(1.0),
                )
                .child(ui::tag(cx, label, tone)),
        );
    }

    if visible.is_empty() {
        let (title, msg, action) = if all_rows.is_empty() {
            let act = (!s.configured()).then(|| {
                ui::button(
                    cx,
                    "authz-go-settings",
                    "Configure Identities & Settings",
                    Kind::Quiet,
                )
                .on_press(|app: &mut App, _| app.authz.tab = SubTab::Settings)
                .build(cx)
            });
            (
                "No authorization checks yet",
                "Configure at least one custom identity, Vault role, or unauthenticated check, then click Run Batch Check or toggle Live Auto-Check.",
                act,
            )
        } else {
            (
                "No results match the filter",
                "Try choosing All verdicts or clearing the search query.",
                None,
            )
        };
        return col()
            .key("authz-matrix-root")
            .w_full()
            .grow(1.0)
            .h(0.0)
            .child(top)
            .child(ui::divider(t))
            .child(ui::empty_state(
                cx,
                "authz-matrix-empty",
                title,
                Some(msg),
                action,
            ));
    }

    let ink = grid::Ink::of(t);
    let compact = size == Size::Compact;

    let mut head = row()
        .key("authz-matrix-head")
        .role(Role::Row)
        .w_full()
        .shrink(0.0)
        .h(tk.row_h)
        .pad_xy(tk.inset, 0.0)
        .gap(tk.gap)
        .align(Align::Center)
        .child(role::label(t, "Method").w(60.0).shrink(0.0))
        .child(role::label(t, "URL").w(0.0).grow(2.2).min_w(0.0));
    if !compact {
        head = head.child(role::label(t, "Baseline").w(104.0).shrink(0.0));
    }
    head = head
        .child(
            role::label(t, "Identity / Role")
                .w(0.0)
                .grow(1.0)
                .min_w(80.0),
        )
        .child(role::label(t, "Replay").w(104.0).shrink(0.0));
    if !compact {
        head = head.child(
            role::label(t, "Similarity")
                .w(72.0)
                .shrink(0.0)
                .text_align(TextAlign::End),
        );
    }
    head = head.child(role::label(t, "Verdict").w(96.0).shrink(0.0));

    let mut table_rows = col()
        .key("authz-matrix-rows")
        .w_full()
        .grow(1.0)
        .h(0.0)
        .scroll_y();

    for (idx, item) in visible.iter().enumerate() {
        let is_selected = selected_row.is_some_and(|sel| sel.row_key == item.row_key);
        let baseline_str = format!(
            "{} · {}",
            item.original_status,
            format_bytes(item.original_length)
        );
        let replay_str = if item.replay_status == 0 {
            "ERR".to_string()
        } else {
            format!(
                "{} · {}",
                item.replay_status,
                format_bytes(item.replay_length)
            )
        };
        let sim_str = if item.replay_status == 0 {
            "—".to_string()
        } else {
            format!("{}%", (item.similarity * 100.0).round() as u32)
        };
        let row_clone = item.clone();

        let mut r = row()
            .key(format!("authz-matrix-row-{idx}"))
            .role(Role::Row)
            .selected(is_selected)
            .w_full()
            .h(tk.row_h)
            .pad_xy(tk.inset, 0.0)
            .gap(tk.gap)
            .align(Align::Center)
            .hover_fill(if is_selected {
                ink.selection
            } else {
                ink.hover
            })
            .on_press(move |app: &mut App| select_row(app, &row_clone))
            .child(role::method(t, &item.method).w(60.0).shrink(0.0))
            .child(
                role::data(t, item.url.clone())
                    .w(0.0)
                    .grow(2.2)
                    .min_w(0.0)
                    .tooltip(item.url.clone()),
            );

        if is_selected {
            r = r.fill(ink.selection);
        }

        if !compact {
            r = r.child(
                role::data(t, baseline_str.clone())
                    .color(theme::status_color(t, Some(item.original_status)))
                    .w(104.0)
                    .shrink(0.0)
                    .tooltip(baseline_str),
            );
        }

        let replay_color = if item.replay_status == 0 {
            t.colors.danger
        } else {
            theme::status_color(t, Some(item.replay_status))
        };

        r = r
            .child(
                role::data(t, item.identity.clone())
                    .w(0.0)
                    .grow(1.0)
                    .min_w(80.0)
                    .tooltip(item.identity.clone()),
            )
            .child(
                role::data(t, replay_str.clone())
                    .color(replay_color)
                    .w(104.0)
                    .shrink(0.0)
                    .tooltip(replay_str),
            );

        if !compact {
            r = r.child(role::figure(t, sim_str).w(72.0).shrink(0.0));
        }

        r = r.child(
            row()
                .w(96.0)
                .shrink(0.0)
                .align(Align::Center)
                .child(ui::tag(cx, item.verdict.label(), item.verdict.tone())),
        );

        table_rows = table_rows.child(r).child(ui::divider(t));
    }

    let table_region = col()
        .key("authz-table-region")
        .w_full()
        .grow(1.0)
        .h(0.0)
        .child(head)
        .child(ui::divider(t))
        .child(table_rows);

    let mut out = col()
        .key("authz-matrix-root")
        .w_full()
        .grow(1.0)
        .h(0.0)
        .child(top)
        .child(ui::divider(t))
        .child(table_region);

    if let Some(sel) = selected_row {
        out = out
            .child(ui::divider(t))
            .child(comparison_inspector(app, cx, sel, size));
    }
    out
}

fn comparison_inspector(app: &App, cx: &Cx, row_item: &MatrixRow, size: Size) -> El<App> {
    let t = cx.theme();
    let s = &app.authz;
    let side_idx = match s.inspector_side {
        InspectorSide::Response => 0,
        InspectorSide::Request => 1,
    };

    let side_seg = ui::segmented(
        "authz-inspector-side",
        "Inspector view",
        ["Response", "Request"],
    )
    .selected(Some(side_idx))
    .fold(
        size,
        s.open_menu == Some(OpenMenu::InspectorSide),
        |app, open| {
            app.authz.open_menu = open.then_some(OpenMenu::InspectorSide);
        },
    )
    .on_select(|app: &mut App, _, idx| {
        app.authz.inspector_side = if idx == 0 {
            InspectorSide::Response
        } else {
            InspectorSide::Request
        };
        app.authz.open_menu = None;
    })
    .build(cx);

    let mut trailing = vec![
        ui::tag(
            cx,
            format!(
                "{} · {}%",
                row_item.verdict.label(),
                (row_item.similarity * 100.0).round() as u32
            ),
            row_item.verdict.tone(),
        ),
        side_seg,
    ];

    if let Some(orig_id) = row_item.original_traffic_id {
        trailing.push(
            ui::button(cx, "authz-open-repeater", "Open in Repeater", Kind::Quiet)
                .on_press(move |app: &mut App, act| open_in_repeater(app, act, orig_id))
                .build(cx),
        );
    }
    if let Some(rep_id) = row_item.replay_traffic_id
        && size != Size::Compact
    {
        trailing.push(
            ui::button(
                cx,
                "authz-open-replay-repeater",
                "Replay in Repeater",
                Kind::Ghost,
            )
            .on_press(move |app: &mut App, act| open_in_repeater(app, act, rep_id))
            .build(cx),
        );
    }

    let baseline_text = match (row_item.original_traffic_id, &s.baseline_detail) {
        (Some(id), Some((loaded_id, d))) if *loaded_id == id => match s.inspector_side {
            InspectorSide::Response => {
                if d.response_text.is_empty() {
                    "(no response recorded)".to_string()
                } else {
                    d.response_text.clone()
                }
            }
            InspectorSide::Request => d.request_text.clone(),
        },
        (Some(_), _) => "Loading baseline exchange…".to_string(),
        (None, _) => "Baseline exchange not recorded in history.".to_string(),
    };

    let replay_text = if let Some(err) = &row_item.error_detail
        && row_item.replay_traffic_id.is_none()
    {
        err.clone()
    } else {
        match (row_item.replay_traffic_id, &s.replay_detail) {
            (Some(id), Some((loaded_id, d))) if *loaded_id == id => match s.inspector_side {
                InspectorSide::Response => {
                    if d.response_text.is_empty() {
                        "(no response recorded)".to_string()
                    } else {
                        d.response_text.clone()
                    }
                }
                InspectorSide::Request => d.request_text.clone(),
            },
            (Some(_), _) => "Loading replayed exchange…".to_string(),
            (None, _) => "No replayed exchange recorded.".to_string(),
        }
    };

    let baseline_title = match row_item.original_traffic_id {
        Some(id) => format!("Baseline (#{id})"),
        None => "Baseline".to_string(),
    };
    let replay_title = match row_item.replay_traffic_id {
        Some(id) => format!("As {} (#{id})", row_item.identity),
        None => format!("As {}", row_item.identity),
    };

    let baseline_panel = col()
        .w_full()
        .grow(1.0)
        .h(0.0)
        .child(ui::section_header(
            cx,
            "authz-baseline-head",
            &baseline_title,
            [],
        ))
        .child(ui::code_editor(
            cx,
            &format!("authz-baseline-ed-{}", row_item.row_key),
            CodeEditor::new(
                format!("authz-baseline-code-{}", row_item.row_key),
                "Baseline HTTP message",
                role::sanitize_display(baseline_text),
            )
            .language("http")
            .read_only(true),
        ));

    let replay_panel = col()
        .w_full()
        .grow(1.0)
        .h(0.0)
        .child(ui::section_header(
            cx,
            "authz-replay-head",
            &replay_title,
            [],
        ))
        .child(ui::code_editor(
            cx,
            &format!("authz-replay-ed-{}", row_item.row_key),
            CodeEditor::new(
                format!("authz-replay-code-{}", row_item.row_key),
                "Replayed HTTP message",
                role::sanitize_display(replay_text),
            )
            .language("http")
            .read_only(true),
        ));

    let split = if size == Size::Compact {
        col()
            .w_full()
            .grow(1.0)
            .h(0.0)
            .child(baseline_panel)
            .child(ui::divider(t))
            .child(replay_panel)
    } else {
        row()
            .w_full()
            .grow(1.0)
            .h(0.0)
            .child(col().w(0.0).grow(1.0).h_full().child(baseline_panel))
            .child(ui::vdivider(t))
            .child(col().w(0.0).grow(1.0).h_full().child(replay_panel))
    };

    col()
        .key("authz-inspector")
        .w_full()
        .grow(1.0)
        .h(0.0)
        .child(ui::section_header(
            cx,
            "authz-inspector-head",
            "Baseline vs Replayed",
            trailing,
        ))
        .child(split)
}

fn settings_tab(app: &App, cx: &Cx) -> El<App> {
    let t = cx.theme();
    let tk = Tokens::of(t);
    let s = &app.authz;
    let dirty = s.is_dirty();

    // 1. Vault Roles section + inline role-secret store helper
    let mut vault_checks = wrap_row()
        .key("authz-vault-roles")
        .w_full()
        .gap(tk.gap)
        .align(Align::Center);

    for role_name in VAULT_ROLES {
        let checked = s.form.vault_roles.iter().any(|r| r == role_name);
        let stored = s.stored_roles.iter().any(|r| r == role_name);
        let rn = role_name.to_string();
        vault_checks = vault_checks.child(
            row()
                .h(tk.control_h)
                .gap(space::XS)
                .align(Align::Center)
                .child(
                    Checkbox::new(format!("authz-vault-role-{role_name}"), role_name)
                        .state(checked)
                        .on_change(move |app: &mut App, _, c| {
                            if c.is_on() {
                                if !app.authz.form.vault_roles.contains(&rn) {
                                    app.authz.form.vault_roles.push(rn.clone());
                                }
                            } else {
                                app.authz.form.vault_roles.retain(|r| r != &rn);
                            }
                        })
                        .build(cx),
                )
                .child(ui::tag(
                    cx,
                    if stored { "Stored" } else { "No secret" },
                    if stored { Tone::Success } else { Tone::Neutral },
                )),
        );
    }

    let vault_role_select = ui::select("authz-vault-store-role", "Vault role")
        .options(VAULT_ROLES)
        .selected(Some(s.vault_role_idx))
        .open(s.open_menu == Some(OpenMenu::VaultRole))
        .on_open(|app, open| {
            app.authz.open_menu = open.then_some(OpenMenu::VaultRole);
        })
        .on_choose(|app, idx| {
            app.authz.vault_role_idx = idx;
        })
        .build(cx);

    let vault_store_row = wrap_row()
        .key("authz-vault-store-row")
        .w_full()
        .gap(tk.gap)
        .align(Align::Center)
        .child(vault_role_select)
        .child(ui::labeled_field(
            cx,
            "Header",
            ui::field(
                cx,
                "authz-vault-header",
                "Vault header name",
                &s.vault_header_name,
            )
            .placeholder("Authorization")
            .on_change(|app: &mut App, _, v: String| {
                app.authz.vault_header_name = v;
            })
            .build(cx)
            .w(140.0),
        ))
        .child(
            ui::labeled_field(
                cx,
                "Secret",
                ui::field(
                    cx,
                    "authz-vault-secret",
                    "Vault secret value",
                    &s.vault_secret_value,
                )
                .placeholder("Bearer <token> or sid=<cookie>")
                .on_change(|app: &mut App, _, v: String| {
                    app.authz.vault_secret_value = v;
                })
                .build(cx)
                .w(0.0)
                .min_w(220.0)
                .grow(1.0),
            )
            .w(300.0)
            .min_w(272.0)
            .grow(1.0),
        )
        .child(
            ui::button(cx, "authz-vault-store-btn", "Store in Vault", Kind::Quiet)
                .disabled(s.vault_busy)
                .on_press(|app: &mut App, _| store_vault_secret(app))
                .build(cx),
        );

    let vault_section = col()
        .key("authz-vault-section")
        .w_full()
        .shrink(0.0)
        .child(ui::section_header(
            cx,
            "authz-vault-head",
            "Vault Roles",
            [ui::tag(
                cx,
                format!("{} sealed", s.stored_roles.len()),
                Tone::Neutral,
            )],
        ))
        .child(
            col()
                .w_full()
                .pad_xy(tk.inset, tk.block)
                .gap(tk.block)
                .child(
                    role::body(
                        t,
                        "Secrets sealed in the AES-256-GCM Credential Vault stay in memory and are injected at replay time.",
                    )
                    .color(t.colors.text_muted),
                )
                .child(vault_checks)
                .child(vault_store_row),
        );

    // 2. Custom Identities editor
    let mut id_list = col()
        .key("authz-identities-list")
        .w_full()
        .pad_xy(tk.inset, tk.block)
        .gap(tk.block);

    if s.form.identities.is_empty() {
        id_list = id_list.child(
            role::body(
                t,
                "No custom identities yet. Add an identity to replay requests with another user's headers or cookies.",
            )
            .color(t.colors.text_muted),
        );
    }

    for (idx, draft) in s.form.identities.iter().enumerate() {
        let header_row = wrap_row()
            .w_full()
            .gap(tk.gap)
            .align(Align::Center)
            .child(
                ui::labeled_field(
                    cx,
                    "Name",
                    ui::field(
                        cx,
                        &format!("authz-id-{idx}-name"),
                        "Identity name",
                        &draft.name,
                    )
                    .placeholder("Low-privilege user")
                    .on_change(move |app: &mut App, _, v: String| {
                        if let Some(id) = app.authz.form.identities.get_mut(idx) {
                            id.name = v;
                        }
                    })
                    .build(cx)
                    .w(0.0)
                    .min_w(160.0)
                    .grow(1.0),
                )
                .w(220.0)
                .min_w(208.0)
                .grow(1.0),
            )
            .child(
                ui::labeled_field(
                    cx,
                    "Cookie",
                    ui::field(
                        cx,
                        &format!("authz-id-{idx}-cookie"),
                        "Cookies",
                        &draft.cookies_text,
                    )
                    .placeholder("sid=user_b_session; role=viewer")
                    .on_change(move |app: &mut App, _, v: String| {
                        if let Some(id) = app.authz.form.identities.get_mut(idx) {
                            id.cookies_text = v;
                        }
                    })
                    .build(cx)
                    .w(0.0)
                    .min_w(220.0)
                    .grow(1.0),
                )
                .w(300.0)
                .min_w(272.0)
                .grow(1.4),
            )
            .child(
                ui::button(cx, &format!("authz-id-{idx}-remove"), "Remove", Kind::Ghost)
                    .on_press(move |app: &mut App, _| {
                        if idx < app.authz.form.identities.len() {
                            app.authz.form.identities.remove(idx);
                        }
                    })
                    .build(cx),
            );

        let headers_area = col()
            .w_full()
            .gap(space::XS)
            .child(role::label(
                t,
                "Additional headers (Name: Value, one per line)",
            ))
            .child(
                text_area(format!("authz-id-{idx}-headers"))
                    .label(format!("Headers for identity {}", idx + 1))
                    .value(&draft.headers_text)
                    .placeholder("Authorization: Bearer eyJ...\nX-Tenant-Id: 42")
                    .family(Family::Mono)
                    .font_size(ui::text::data_size(t))
                    .color(t.colors.text_body)
                    .spellcheck(false)
                    .on_change(move |app: &mut App, _, v: &str| {
                        if let Some(id) = app.authz.form.identities.get_mut(idx) {
                            id.headers_text = v.to_string();
                        }
                    })
                    .w_full()
                    .h(72.0)
                    .pad_xy(space::MD, space::SM)
                    .fill(ui::color::well(t))
                    .radius(tk.radius.control),
            );

        id_list = id_list
            .child(
                col()
                    .key(format!("authz-id-card-{idx}"))
                    .w_full()
                    .gap(space::SM)
                    .child(header_row)
                    .child(headers_area),
            )
            .child(ui::divider(t));
    }

    id_list = id_list.child(
        row().w_full().align(Align::Center).child(
            ui::button(cx, "authz-add-identity", "Add Identity", Kind::Quiet)
                .icon(Builtin::Plus)
                .on_press(|app: &mut App, _| {
                    app.authz.form.identities.push(IdentityDraft::default());
                })
                .build(cx),
        ),
    );

    let identities_section = col()
        .key("authz-identities-section")
        .w_full()
        .shrink(0.0)
        .child(ui::section_header(
            cx,
            "authz-identities-head",
            "Custom Identities",
            [ui::tag(
                cx,
                format!("{} configured", s.form.identities.len()),
                Tone::Neutral,
            )],
        ))
        .child(id_list);

    // 3. Options & thresholds section
    let toggles = wrap_row()
        .key("authz-option-toggles")
        .w_full()
        .gap(tk.inset)
        .align(Align::Center)
        .child(
            row().h(tk.control_h).align(Align::Center).child(
                Checkbox::new(
                    "authz-opt-unauth",
                    "Include unauthenticated check (strip session headers)",
                )
                .state(s.form.test_unauthenticated)
                .on_change(|app: &mut App, _, c| app.authz.form.test_unauthenticated = c.is_on())
                .build(cx),
            ),
        )
        .child(
            row().h(tk.control_h).align(Align::Center).child(
                Checkbox::new(
                    "authz-opt-unsafe",
                    "Replay POST, PUT, PATCH and DELETE requests",
                )
                .state(s.form.include_unsafe_methods)
                .on_change(|app: &mut App, _, c| app.authz.form.include_unsafe_methods = c.is_on())
                .build(cx),
            ),
        )
        .child(
            row().h(tk.control_h).align(Align::Center).child(
                Checkbox::new(
                    "authz-opt-live",
                    "Live auto-check newly proxied in-scope requests",
                )
                .state(s.form.live)
                .on_change(|app: &mut App, _, c| app.authz.form.live = c.is_on())
                .build(cx),
            ),
        );

    let params_row = wrap_row()
        .key("authz-option-params")
        .w_full()
        .gap(tk.gap)
        .align(Align::Center)
        .child(ui::labeled_field(
            cx,
            "Similarity",
            ui::field(
                cx,
                "authz-similarity",
                "Similarity threshold (0.0..=1.0)",
                &s.form.similarity_text,
            )
            .placeholder("0.90")
            .on_change(|app: &mut App, _, v: String| {
                app.authz.form.similarity_text = v.trim().to_string();
            })
            .build(cx)
            .w(88.0),
        ))
        .child(
            ui::labeled_field(
                cx,
                "Hosts",
                ui::field(cx, "authz-host-filter", "Host filter", &s.form.host_filter)
                    .placeholder("All in scope (comma or space separated)")
                    .on_change(|app: &mut App, _, v: String| app.authz.form.host_filter = v)
                    .build(cx)
                    .w(0.0)
                    .min_w(270.0)
                    .grow(1.0),
            )
            .w(330.0)
            .min_w(320.0)
            .grow(1.0),
        )
        .child(ui::labeled_field(
            cx,
            "Newest",
            ui::field(cx, "authz-batch-limit", "Batch limit", &s.limit_text)
                .placeholder("50")
                .on_change(|app: &mut App, _, v: String| {
                    app.authz.limit_text = v.trim().to_string()
                })
                .build(cx)
                .w(80.0),
        ));

    let session_placeholder = DEFAULT_SESSION_HEADERS.join("\n");
    let session_headers_area = col()
        .w_full()
        .gap(space::XS)
        .child(
            role::label(
                t,
                "Session headers to strip / replace (one per line; empty defaults to Cookie, Authorization)",
            )
            .tooltip(
                "Session headers to strip / replace (one per line; empty defaults to Cookie, Authorization)",
            ),
        )
        .child(
            text_area("authz-session-headers")
                .label("Session headers to replace")
                .value(&s.form.session_headers_text)
                .placeholder(&session_placeholder)
                .family(Family::Mono)
                .font_size(ui::text::data_size(t))
                .color(t.colors.text_body)
                .spellcheck(false)
                .on_change(|app: &mut App, _, v: &str| app.authz.form.session_headers_text = v.to_string())
                .w_full()
                .h(64.0)
                .pad_xy(space::MD, space::SM)
                .fill(ui::color::well(t))
                .radius(tk.radius.control),
        );

    let markers_area = col()
        .w_full()
        .gap(space::XS)
        .child(
            role::label(
                t,
                "Enforced refusal markers (one per line; matched case-insensitively in body or Location)",
            )
            .tooltip(
                "Enforced refusal markers (one per line; matched case-insensitively in body or Location)",
            ),
        )
        .child(
            text_area("authz-markers")
                .label("Enforced refusal markers")
                .value(&s.form.markers_text)
                .placeholder("Access denied\nUnauthorized\n/login")
                .family(Family::Mono)
                .font_size(ui::text::data_size(t))
                .color(t.colors.text_body)
                .spellcheck(false)
                .on_change(|app: &mut App, _, v: &str| app.authz.form.markers_text = v.to_string())
                .w_full()
                .h(72.0)
                .pad_xy(space::MD, space::SM)
                .fill(ui::color::well(t))
                .radius(tk.radius.control),
        );

    let mut options_body = col()
        .w_full()
        .pad_xy(tk.inset, tk.block)
        .gap(tk.block)
        .child(toggles);

    if s.form.include_unsafe_methods {
        options_body = options_body.child(
            Banner::callout(
                "authz-unsafe-warning",
                Tone::Warning,
                "Replaying POST, PUT, PATCH, and DELETE requests can create, modify, or delete state on the target as other identities.",
            )
            .title("State-changing methods enabled")
            .build(cx),
        );
    }

    options_body = options_body
        .child(params_row)
        .child(session_headers_area)
        .child(markers_area);

    if !s.form_errors.is_empty() {
        options_body = options_body.child(
            // One wrapping line per problem, so a long identity name cannot hide the rest.
            Banner::callout("authz-form-errors", Tone::Danger, "")
                .title("Settings validation failed")
                .children(s.form_errors.iter().map(|e| role::body(t, e.as_str())))
                .build(cx),
        );
    }

    let save_row = row()
        .key("authz-save-footer")
        .w_full()
        .gap(tk.gap)
        .align(Align::Center)
        .child(
            ui::button(cx, "authz-save-settings", "Save Settings", Kind::Primary)
                .disabled(s.saving)
                .on_press(|app: &mut App, _| save_settings(app))
                .build(cx),
        )
        .children(dirty.then(|| ui::tag(cx, "Unsaved changes", Tone::Warning)));

    options_body = options_body.child(save_row);

    let options_section = col()
        .key("authz-options-section")
        .w_full()
        .shrink(0.0)
        .child(ui::section_header(
            cx,
            "authz-options-head",
            "Detection & Scope Settings",
            [],
        ))
        .child(options_body);

    col()
        .key("authz-settings-scroll")
        .w_full()
        .grow(1.0)
        .h(0.0)
        .scroll_y()
        .child(vault_section)
        .child(ui::divider(t))
        .child(identities_section)
        .child(ui::divider(t))
        .child(options_section)
}

pub fn view(app: &App, cx: &Cx) -> El<App> {
    let t = cx.theme();
    let width = app.pane_width(cx, Pane::Authz);
    let size = Size::of(width);

    let body = match app.authz.tab {
        SubTab::Matrix => matrix_tab(app, cx, size),
        SubTab::Settings => settings_tab(app, cx),
    };

    col()
        .key("authz-pane")
        .w_full()
        .h_full()
        .child(top_toolbar(app, cx, width, size))
        .child(ui::divider(t))
        .child(body)
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::expect_used)]

    use super::*;
    use penta_core::TrafficScheme;
    use std::path::PathBuf;

    static TEST_SEQ: AtomicU64 = AtomicU64::new(1);

    fn temp_workspace(label: &str) -> PathBuf {
        let seq = TEST_SEQ.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!(
            "penta-weft-authz-{label}-{}-{seq}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    async fn open_host(dir: &std::path::Path) -> Host {
        let d = dir.to_path_buf();
        tokio::task::spawn_blocking(move || Host::open(&d))
            .await
            .unwrap()
            .unwrap()
    }

    #[test]
    fn settings_validation_and_config_roundtrip() {
        let mut form = AuthzForm::default();
        form.identities.push(IdentityDraft {
            name: "LowPriv".to_string(),
            headers_text: "Authorization: Bearer tok_low\nX-Role: viewer".to_string(),
            cookies_text: "sid=low123".to_string(),
        });
        form.vault_roles = vec!["user_b".to_string()];
        form.test_unauthenticated = true;
        form.similarity_text = "0.85".to_string();
        form.markers_text = "Access denied\n/login".to_string();
        form.session_headers_text = "Cookie\nAuthorization\nX-Session".to_string();
        form.host_filter = "api.example.test, app.example.test".to_string();
        form.live = true;

        let settings = form.to_settings().unwrap();
        assert_eq!(settings.config.identities.len(), 1);
        assert_eq!(
            settings.config.identities[0]
                .headers
                .get("Cookie")
                .map(String::as_str),
            Some("sid=low123")
        );
        assert_eq!(
            settings.config.identities[0]
                .headers
                .get("Authorization")
                .map(String::as_str),
            Some("Bearer tok_low")
        );
        assert_eq!(settings.config.similarity_threshold, 0.85);
        assert_eq!(
            settings.config.enforced_markers,
            vec!["Access denied", "/login"]
        );
        assert_eq!(
            parse_hosts(&settings.host_filter),
            vec!["api.example.test", "app.example.test"]
        );

        let store = WorkspaceStore::open_in_memory().unwrap();
        save_settings_kv(&store, &settings).unwrap();
        let reloaded = load_settings(&store);
        assert_eq!(reloaded, settings);

        let roundtripped_form = AuthzForm::from_settings(&reloaded);
        assert_eq!(roundtripped_form.identities[0].cookies_text, "sid=low123");
        assert_eq!(roundtripped_form.to_settings().unwrap(), settings);

        // Invalid similarity threshold and duplicate identity names are rejected.
        let mut bad = form.clone();
        bad.similarity_text = "1.5".to_string();
        bad.identities.push(IdentityDraft {
            name: "lowpriv".to_string(),
            headers_text: "Authorization: Bearer x".to_string(),
            cookies_text: String::new(),
        });
        let errs = bad.to_settings().unwrap_err();
        assert!(errs.iter().any(|e| e.contains("listed twice")));
        assert!(errs.iter().any(|e| e.contains("between 0.0 and 1.0")));
    }

    #[test]
    fn cookie_header_line_joins_the_cookie_field_and_survives_a_reload() {
        let mut form = AuthzForm::default();
        form.identities.push(IdentityDraft {
            name: "LowPriv".to_string(),
            headers_text: "cookie: a=b\nX-Role: viewer".to_string(),
            cookies_text: "c=d".to_string(),
        });
        let settings = form.to_settings().unwrap();
        let headers = &settings.config.identities[0].headers;
        let cookie_keys: Vec<&String> = headers
            .keys()
            .filter(|k| k.eq_ignore_ascii_case("cookie"))
            .collect();
        assert_eq!(cookie_keys, vec!["Cookie"]);
        assert_eq!(headers.get("Cookie").map(String::as_str), Some("a=b; c=d"));

        let reloaded = AuthzForm::from_settings(&settings);
        assert_eq!(reloaded.identities[0].cookies_text, "a=b; c=d");
        assert_eq!(reloaded.identities[0].headers_text, "X-Role: viewer");
        assert_eq!(reloaded.to_settings().unwrap(), settings);
    }

    #[test]
    fn verdict_filtering_and_sorting_work() {
        let results = vec![
            AuthzResult {
                original_traffic_id: Some(10),
                method: "GET".to_string(),
                url: "https://b.test/api/admin".to_string(),
                original_status: 200,
                original_length: 100,
                checked_at_ms: 2_000,
                variants: vec![
                    AuthzVariant {
                        identity: "user_b".to_string(),
                        status: 200,
                        length: 100,
                        similarity: 0.99,
                        verdict: AuthzVerdict::Bypassed,
                        traffic_id: 11,
                    },
                    AuthzVariant {
                        identity: "Unauthenticated".to_string(),
                        status: 401,
                        length: 20,
                        similarity: 0.05,
                        verdict: AuthzVerdict::Enforced,
                        traffic_id: 12,
                    },
                ],
            },
            AuthzResult {
                original_traffic_id: Some(20),
                method: "GET".to_string(),
                url: "https://a.test/api/profile".to_string(),
                original_status: 200,
                original_length: 80,
                checked_at_ms: 3_000,
                variants: vec![
                    AuthzVariant {
                        identity: "user_b".to_string(),
                        status: 200,
                        length: 40,
                        similarity: 0.45,
                        verdict: AuthzVerdict::Uncertain,
                        traffic_id: 21,
                    },
                    AuthzVariant {
                        identity: "anon".to_string(),
                        status: 500,
                        length: 10,
                        similarity: 0.0,
                        verdict: AuthzVerdict::Uncertain,
                        traffic_id: 22,
                    },
                ],
            },
        ];

        let rows = build_matrix_rows(&results, &[]);
        let counts = count_verdicts(&rows);
        assert_eq!(counts.all, 4);
        assert_eq!(counts.bypass, 1);
        assert_eq!(counts.enforced, 1);
        assert_eq!(counts.inconclusive, 1);
        assert_eq!(counts.error, 1);

        assert_eq!(
            filter_and_sort_rows(&rows, VerdictFilter::Bypass, "", AuthzSort::Newest).len(),
            1
        );
        assert_eq!(
            filter_and_sort_rows(&rows, VerdictFilter::Enforced, "", AuthzSort::Newest).len(),
            1
        );
        assert_eq!(
            filter_and_sort_rows(&rows, VerdictFilter::Inconclusive, "", AuthzSort::Newest).len(),
            1
        );
        assert_eq!(
            filter_and_sort_rows(&rows, VerdictFilter::Error, "", AuthzSort::Newest).len(),
            1
        );

        let by_verdict = filter_and_sort_rows(&rows, VerdictFilter::All, "", AuthzSort::Verdict);
        assert_eq!(by_verdict[0].verdict, MatrixVerdict::Bypass);
        assert_eq!(by_verdict[1].verdict, MatrixVerdict::Error);
        assert_eq!(by_verdict[2].verdict, MatrixVerdict::Inconclusive);
        assert_eq!(by_verdict[3].verdict, MatrixVerdict::Enforced);

        let by_host = filter_and_sort_rows(&rows, VerdictFilter::All, "", AuthzSort::Host);
        assert!(by_host[0].url.contains("a.test"));
    }

    #[tokio::test]
    async fn host_vault_secret_live_flag_and_run_records() {
        let dir = temp_workspace("host-flow");
        let host = open_host(&dir).await;

        let roles = host
            .store_authz_vault_secret(
                "user_b".to_string(),
                "Authorization".to_string(),
                "Bearer secret_b".to_string(),
            )
            .await
            .unwrap();
        assert_eq!(roles, vec!["user_b"]);

        let settings = AuthzSettings {
            vault_roles: vec!["user_b".to_string()],
            live: true,
            ..AuthzSettings::default()
        };
        host.save_authz_settings(settings.clone()).await.unwrap();
        assert!(host.authz_live.load(Ordering::Relaxed));

        let loaded = host.load_authz().await;
        assert_eq!(loaded.settings, settings);
        assert_eq!(loaded.stored_roles, vec!["user_b"]);

        let resolved = resolve_identities(&host.vault, &loaded.settings).await;
        assert_eq!(resolved.len(), 1);
        assert_eq!(resolved[0].name, "user_b");
        assert_eq!(
            resolved[0].headers.get("Authorization").map(String::as_str),
            Some("Bearer secret_b")
        );

        // Verify run_records filters 2xx proxied non-static GETs by default.
        let mk = |method: &str, path: &str, status: u16, tool: TrafficTool| TrafficRecord {
            id: 0,
            timestamp_ms: 1,
            method: method.into(),
            host: "shop.test:443".into(),
            path: path.into(),
            status_code: status,
            request_blob_hash: None,
            response_blob_hash: None,
            request_headers_json: "{}".into(),
            response_headers_json: "{}".into(),
            scheme: TrafficScheme::Https,
            tool,
            http_version: String::new(),
            state: penta_core::TrafficState::Complete,
            state_reason: String::new(),
        };
        for rec in [
            mk("GET", "/api/orders/1", 200, TrafficTool::Proxy),
            mk("POST", "/api/orders", 201, TrafficTool::Proxy),
            mk("GET", "/bundle.js", 200, TrafficTool::Proxy),
            mk("GET", "/login", 302, TrafficTool::Proxy),
            mk("GET", "/api/orders/2", 200, TrafficTool::Scanner),
        ] {
            host.store.record_traffic(&rec).unwrap();
        }
        let spec = AuthzRunSpec {
            traffic_ids: Vec::new(),
            hosts: Vec::new(),
            limit: 50,
        };
        let picked = run_records(&host.store, &spec, &AuthzConfig::default()).unwrap();
        assert_eq!(picked.len(), 1);
        assert_eq!(picked[0].path, "/api/orders/1");

        host.set_authz_live(false).await.unwrap();
        assert!(!host.authz_live.load(Ordering::Relaxed));

        tokio::task::spawn_blocking(move || drop(host))
            .await
            .unwrap();
        let _ = std::fs::remove_dir_all(&dir);
    }
}
