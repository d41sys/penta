//! Authorization (Authz Matrix) pane: replay captured scoped proxied requests as other
//! identities (custom headers/cookies and Vault roles) or unauthenticated, classify responses as
//! Bypass / Enforced / Inconclusive / Error, inspect Baseline vs Replayed responses side-by-side,
//! and optionally auto-check new proxied exchanges live.

mod identities;
mod live;
mod matrix;
mod options;
mod role_hosts;

use std::collections::{BTreeMap, HashSet};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex as StdMutex};

use domain::store::{TrafficPage, TrafficQueryFilter, TrafficSort};
use domain::{BlobStore, HeaderList, TrafficRecord, TrafficTool, WorkspaceStore};
use protect::{AgentVaultBroker, AuthRole};
use proxy::authz::{
    AccountUse, AuthzAccount, AuthzConfig, AuthzIdentity, AuthzOriginal, AuthzResult, AuthzVariant,
    AuthzVerdict, DEFAULT_SIMILARITY_THRESHOLD, check_authorization,
};
use proxy::intruder::{AttackContext, AttackControl};
use proxy::session_rules::load_session_rules;
use proxy::{
    AccountRule, Caller, DEFAULT_MAX_DECODED_BYTES, LoginState, ReplayError, ReplayRequest,
    SignInMode, account_rules, decode_http_body, login_state,
};
use serde::{Deserialize, Serialize};
use weft::kit::{ContextMenuModel, Tone};
use weft::{Act, Builtin, Color, ContextEvent, Cx, El, Proxy, Theme, col};

pub(crate) use live::{LiveAuthz, follow as follow_live};

use crate::App;
use crate::host::{Host, record_url};
use crate::panes::Pane;
use crate::panes::editor::pair;
use crate::panes::history::HistoryDetail;
use crate::panes::message::Message;
use ui::theme;
use ui::{self, Size};

const RESULTS_KV: &str = "authz_results";
const MAX_RESULTS: usize = 2_000;
const MAX_RUN_EXCHANGES: usize = 5_000;
const PAGE: usize = 200;

const VAULT_ROLES: [&str; 4] = ["user_a", "user_b", "admin", "anon"];
/// The words a person reads for [`VAULT_ROLES`].
const VAULT_ROLE_KEYS: [&str; 4] = [
    "authz.role.user_a",
    "authz.role.user_b",
    "authz.role.admin",
    "authz.role.anon",
];

/// The window's words for what a run or a live check refused with. Both run off the window's
/// thread, so they say it in English; anything else is the store's or the network's own words.
pub(super) fn say(err: &str) -> String {
    let key = match err {
        UNSCOPED => "authz.live.unscoped",
        CANNOT_KEEP_UP => "authz.live.cannot_keep_up",
        HEADER_NEEDED => "authz.vault.need_header",
        SECRET_NEEDED => "authz.vault.need_secret",
        NOTHING_TO_RUN => "authz.run.nothing_to_run",
        NO_HISTORY_MATCH => "authz.run.no_history",
        REPLAY_SKIPPED => "authz.run.replay_skipped",
        _ => {
            return err.strip_prefix(IDENTITY_UNUSABLE).map_or_else(
                || err.to_string(),
                |why| crate::i18n::format("authz.identity_unusable", &[("error", &why)]),
            );
        }
    };
    crate::i18n::text(key)
}

const UNSCOPED: &str = "Live authorization checks need a target scope. Add the hosts to test.";
const CANNOT_KEEP_UP: &str =
    "Live authorization checks cannot keep up: some requests are not checked.";
const HEADER_NEEDED: &str = "Enter a header name (for example Authorization or Cookie).";
const SECRET_NEEDED: &str = "Enter a secret value to seal in the Vault.";
const NOTHING_TO_RUN: &str = "Add an identity, select a Vault role with a stored secret, or enable unauthenticated checks first.";
const NO_HISTORY_MATCH: &str = "No matching in-scope 2xx proxied requests in history.";
const REPLAY_SKIPPED: &str = "The replay failed or was skipped.";
const IDENTITY_UNUSABLE: &str = "A saved identity cannot be used: ";
/// The identity a request that could not be replayed is filed under.
const REPLAY_FAILED: &str = "Replay failed";
/// The identity the replay with the session removed goes under.
const UNAUTHENTICATED: &str = "Unauthenticated";

/// An identity as the matrix shows it: the two names the runs give are worded.
pub(super) fn identity_words(name: &str) -> String {
    match name {
        REPLAY_FAILED => crate::i18n::text("authz.identity.replay_failed"),
        UNAUTHENTICATED => crate::i18n::text("authz.identity.unauthenticated"),
        other => other.to_string(),
    }
}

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
    /// The colour chosen for each identity (a highlight name), by its lower-cased name.
    #[serde(default)]
    pub colors: BTreeMap<String, String>,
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
                role_hosts: BTreeMap::new(),
                accounts: BTreeMap::new(),
                original_values: Vec::new(),
            },
            vault_roles: Vec::new(),
            live: false,
            host_filter: String::new(),
            colors: BTreeMap::new(),
        }
    }
}

/// A recorded request chosen in another tool, with what the options may leave it out by.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Picked {
    pub id: i64,
    pub method: String,
    /// `host:port` as recorded.
    pub host: String,
}

/// The methods a run sends when those that change things are not allowed.
const SAFE_METHODS: [&str; 3] = ["GET", "HEAD", "OPTIONS"];

#[derive(Debug, Clone, Default)]
pub struct AuthzRunSpec {
    /// Only these, when any: the hosts, the methods and the limit hold for them too.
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
    /// Checks not made because an identity had expired.
    pub expired: usize,
    /// Why the run ended early: a request was sent that History could not record.
    pub error: Option<String>,
}

#[derive(Debug, Clone)]
pub struct AuthzLoaded {
    pub settings: AuthzSettings,
    pub results: Vec<AuthzResult>,
    pub stored_roles: Vec<String>,
    pub(crate) signs_in: Vec<SignsIn>,
}

/// An account that a login in Sessions signs in, as the pane shows it.
#[derive(Debug, Clone)]
pub(crate) struct SignsIn {
    pub rule: AccountRule,
    pub state: Option<LoginState>,
}

/// The login among `signs_in` that names `name`.
pub(crate) fn login_of<'a>(signs_in: &'a [SignsIn], name: &str) -> Option<&'a SignsIn> {
    let name = name.trim();
    signs_in
        .iter()
        .find(|login| login.rule.account.eq_ignore_ascii_case(name))
}

// ---- Filtering, sorting, validation & matrix row model ------------------------------------

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum VerdictFilter {
    #[default]
    All,
    Bypass,
    Public,
    Enforced,
    Inconclusive,
    Expired,
    NoAnswer,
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
    /// Anyone gets the answer without a login.
    Public,
    Enforced,
    Inconclusive,
    /// The identity has no credential that is still good.
    Expired,
    /// The server gave no answer.
    NoAnswer,
    /// The run could not check the request.
    Error,
}

impl MatrixVerdict {
    /// The words the Result column says: the state reads without its colour.
    fn key(self) -> &'static str {
        match self {
            MatrixVerdict::Bypass => "authz.verdict.bypass",
            MatrixVerdict::Public => "authz.verdict.public",
            MatrixVerdict::NoAnswer => "authz.verdict.no_answer",
            MatrixVerdict::Enforced => "authz.verdict.enforced",
            MatrixVerdict::Inconclusive => "authz.verdict.unknown",
            MatrixVerdict::Expired => "authz.verdict.expired",
            MatrixVerdict::Error => "authz.verdict.error",
        }
    }

    fn color(self, t: &weft::Theme) -> weft::Color {
        match self {
            MatrixVerdict::Bypass | MatrixVerdict::Error => t.colors.danger,
            MatrixVerdict::Enforced => t.colors.success,
            MatrixVerdict::Inconclusive | MatrixVerdict::Expired | MatrixVerdict::NoAnswer => {
                t.colors.warning
            }
            MatrixVerdict::Public => t.colors.text_muted,
        }
    }

    fn rank(self) -> u8 {
        match self {
            MatrixVerdict::Bypass => 6,
            MatrixVerdict::Error => 5,
            MatrixVerdict::Inconclusive => 4,
            MatrixVerdict::NoAnswer => 3,
            MatrixVerdict::Expired => 2,
            MatrixVerdict::Public => 1,
            MatrixVerdict::Enforced => 0,
        }
    }

    fn matches_filter(self, filter: VerdictFilter) -> bool {
        match filter {
            VerdictFilter::All => true,
            VerdictFilter::Bypass => self == MatrixVerdict::Bypass,
            VerdictFilter::Public => self == MatrixVerdict::Public,
            VerdictFilter::NoAnswer => self == MatrixVerdict::NoAnswer,
            VerdictFilter::Enforced => self == MatrixVerdict::Enforced,
            VerdictFilter::Inconclusive => self == MatrixVerdict::Inconclusive,
            VerdictFilter::Expired => self == MatrixVerdict::Expired,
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
    match v.verdict {
        AuthzVerdict::Bypassed => MatrixVerdict::Bypass,
        AuthzVerdict::Public => MatrixVerdict::Public,
        AuthzVerdict::Enforced => MatrixVerdict::Enforced,
        AuthzVerdict::Uncertain => MatrixVerdict::Inconclusive,
        AuthzVerdict::Expired => MatrixVerdict::Expired,
        AuthzVerdict::NoAnswer => MatrixVerdict::NoAnswer,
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
                error_detail: Some(crate::i18n::text("authz.run.no_variants")),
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
                    v.traffic_id.unwrap_or(0),
                    v.identity
                ),
                method: res.method.clone(),
                url: res.url.clone(),
                original_traffic_id: res.original_traffic_id,
                original_status: res.original_status,
                original_length: res.original_length,
                identity: v.identity.clone(),
                replay_traffic_id: v.traffic_id,
                replay_status: v.status,
                replay_length: v.length,
                similarity: v.similarity,
                verdict,
                checked_at_ms: res.checked_at_ms,
                error_detail: v.note.clone(),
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
    pub public: usize,
    pub no_answer: usize,
    pub enforced: usize,
    pub inconclusive: usize,
    pub expired: usize,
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
            MatrixVerdict::Public => counts.public += 1,
            MatrixVerdict::NoAnswer => counts.no_answer += 1,
            MatrixVerdict::Enforced => counts.enforced += 1,
            MatrixVerdict::Inconclusive => counts.inconclusive += 1,
            MatrixVerdict::Expired => counts.expired += 1,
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
    /// The name it is saved under; empty until it is saved.
    pub saved_name: String,
    /// Headers other than Authorization and Cookie, one `Name: value` per line.
    pub headers_text: String,
    pub cookies_text: String,
    /// The value of the Authorization header (`Bearer eyJ…`).
    pub token_text: String,
    /// Text only this account's data holds, one per line.
    pub values_text: String,
    /// A page that shows whether the login still works.
    pub check_page: String,
    /// A highlight name; none until one is chosen (the list then shows the palette's by place).
    pub color: Option<String>,
}

impl IdentityDraft {
    /// How the identity authenticates, in words: its token, its cookie, how many other headers.
    pub fn authenticates_with(&self) -> String {
        let (headers, _) = parse_header_lines(&self.headers_text);
        let own = |name: &str| headers.keys().any(|k| k.eq_ignore_ascii_case(name));
        let token = !self.token_text.trim().is_empty() || own("authorization");
        let cookie = !self.cookies_text.trim().is_empty() || own("cookie");
        let others = headers
            .keys()
            .filter(|k| {
                !k.eq_ignore_ascii_case("authorization") && !k.eq_ignore_ascii_case("cookie")
            })
            .count();
        let mut parts = Vec::new();
        if token {
            parts.push("Token".to_string());
        }
        if cookie {
            parts.push("Cookie".to_string());
        }
        if others > 0 {
            parts.push(crate::i18n::plural(
                "authz.identity.header_count",
                others as f64,
                &[("count", &others)],
            ));
        }
        if parts.is_empty() {
            crate::i18n::text("authz.identity.nothing_yet")
        } else {
            parts.join(", ")
        }
    }
}

/// What is typed about the account of a Vault role.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct AccountDraft {
    pub values_text: String,
    pub check_page: String,
}

/// The account those two fields say: `None` when both are empty.
fn account(values_text: &str, check_page: &str) -> Option<AuthzAccount> {
    let account = AuthzAccount {
        values: parse_lines(values_text),
        check_url: Some(check_page.trim().to_string()).filter(|page| !page.is_empty()),
    };
    (account != AuthzAccount::default()).then_some(account)
}

/// Whether `page` is empty, or an address a check can ask.
fn is_check_page(page: &str) -> bool {
    page.trim().is_empty()
        || url::Url::parse(page.trim()).is_ok_and(|url| matches!(url.scheme(), "http" | "https"))
}

/// The colours an identity gets from the palette until one is chosen for it.
const AUTO_COLORS: [&str; 7] = [
    "blue", "orange", "green", "magenta", "cyan", "yellow", "red",
];

/// The colour of identity `name` as the saved settings have it: the one chosen for it, else the
/// palette's by its place among the identities; gray for Unauthenticated and the Vault roles.
pub fn identity_color(t: &Theme, settings: &AuthzSettings, name: &str) -> Color {
    let named = own_color(settings, name).unwrap_or("gray");
    theme::highlight_color(t, named).unwrap_or(t.colors.text_faint)
}

/// The highlight name chosen for identity `name`, else the palette's by its place.
fn own_color<'a>(settings: &'a AuthzSettings, name: &str) -> Option<&'a str> {
    let lower = name.to_ascii_lowercase();
    let place = settings
        .config
        .identities
        .iter()
        .position(|i| i.name.to_ascii_lowercase() == lower);
    settings
        .colors
        .get(&lower)
        .map(String::as_str)
        .or_else(|| place.map(|i| AUTO_COLORS[i % AUTO_COLORS.len()]))
}

/// The highlight name of the account `name`'s browser, the `at`th account: its identity's, else
/// the palette's by that place, so that a Vault role is told apart too.
pub(crate) fn identity_color_name<'a>(
    settings: &'a AuthzSettings,
    name: &str,
    at: usize,
) -> &'a str {
    own_color(settings, name).unwrap_or(AUTO_COLORS[at % AUTO_COLORS.len()])
}

/// The highlight name draft `idx` shows: its own, else the palette's by its place.
fn draft_color(s: &State, idx: usize) -> &str {
    s.form
        .identities
        .get(idx)
        .and_then(|d| d.color.as_deref())
        .filter(|c| theme::HIGHLIGHTS.contains(c))
        .unwrap_or(AUTO_COLORS[idx % AUTO_COLORS.len()])
}

/// The control of the settings form a problem is about.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FormField {
    IdentityName(usize),
    /// An identity with no token, cookie or header to authenticate with.
    IdentityAuth(usize),
    IdentityHeaders(usize),
    IdentityCheckPage(usize),
    /// The check page of the Vault role at this place in [`VAULT_ROLES`].
    RoleCheckPage(usize),
    Similarity,
    RoleHosts,
}

/// One problem with the settings form: where it is and what is wrong.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FormError {
    pub field: FormField,
    pub message: String,
}

impl FormError {
    fn new(field: FormField, message: String) -> Self {
        Self { field, message }
    }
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
    /// The hosts of each role, one `name: host, host` line per role.
    pub role_hosts_text: String,
    /// Text only the captured account's data holds, one per line.
    pub original_values_text: String,
    /// The accounts of the names that are no typed identity: the Vault roles.
    pub role_accounts: BTreeMap<String, AccountDraft>,
    /// The names a login signs in: their identities need no credential here.
    pub own_login: Vec<String>,
}

impl AuthzForm {
    fn signs_itself_in(&self, name: &str) -> bool {
        self.own_login
            .iter()
            .any(|held| held.eq_ignore_ascii_case(name))
    }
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
                let mut tokens: Vec<&str> = Vec::new();
                let mut other_lines = Vec::new();
                for (k, v) in &id.headers {
                    if k.eq_ignore_ascii_case("cookie") {
                        if !cookies.is_empty() {
                            cookies.push_str("; ");
                        }
                        cookies.push_str(v);
                    } else if k.eq_ignore_ascii_case("authorization") {
                        tokens.push(v);
                    } else {
                        other_lines.push(format!("{k}: {v}"));
                    }
                }
                IdentityDraft {
                    name: id.name.clone(),
                    saved_name: id.name.clone(),
                    headers_text: other_lines.join("\n"),
                    cookies_text: cookies,
                    token_text: tokens.last().map(|t| (*t).to_string()).unwrap_or_default(),
                    color: settings.colors.get(&id.name.to_ascii_lowercase()).cloned(),
                    values_text: settings
                        .config
                        .accounts
                        .get(&id.name)
                        .map(|a| a.values.join("\n"))
                        .unwrap_or_default(),
                    check_page: settings
                        .config
                        .accounts
                        .get(&id.name)
                        .and_then(|a| a.check_url.clone())
                        .unwrap_or_default(),
                }
            })
            .collect();
        Self {
            own_login: Vec::new(),
            identities,
            vault_roles: settings.vault_roles.clone(),
            test_unauthenticated: settings.config.test_unauthenticated,
            session_headers_text: settings.config.session_headers.join("\n"),
            markers_text: settings.config.enforced_markers.join("\n"),
            similarity_text: format!("{:.2}", settings.config.similarity_threshold),
            include_unsafe_methods: settings.config.include_unsafe_methods,
            live: settings.live,
            host_filter: settings.host_filter.clone(),
            role_hosts_text: role_hosts::format(&settings.config.role_hosts),
            original_values_text: settings.config.original_values.join("\n"),
            role_accounts: settings
                .config
                .accounts
                .iter()
                .filter(|(name, _)| !settings.config.identities.iter().any(|i| i.name == **name))
                .map(|(name, account)| {
                    let draft = AccountDraft {
                        values_text: account.values.join("\n"),
                        check_page: account.check_url.clone().unwrap_or_default(),
                    };
                    (name.clone(), draft)
                })
                .collect(),
        }
    }

    pub fn to_settings(&self) -> Result<AuthzSettings, Vec<FormError>> {
        let mut errors = Vec::new();
        let mut seen = HashSet::new();
        let mut identities = Vec::with_capacity(self.identities.len());
        let mut colors = BTreeMap::new();
        let mut accounts = BTreeMap::new();
        for (name, draft) in &self.role_accounts {
            if !is_check_page(&draft.check_page) {
                let place = VAULT_ROLES
                    .iter()
                    .position(|role| role == name)
                    .unwrap_or_default();
                let shown = crate::i18n::text(VAULT_ROLE_KEYS[place]);
                errors.push(FormError::new(
                    FormField::RoleCheckPage(place),
                    crate::i18n::format("authz.form.bad_check_page", &[("identity", &shown)]),
                ));
            }
            if let Some(account) = account(&draft.values_text, &draft.check_page) {
                accounts.insert(name.clone(), account);
            }
        }

        for (index, draft) in self.identities.iter().enumerate() {
            let trimmed_name = draft.name.trim();
            let label = if trimmed_name.is_empty() {
                crate::i18n::format("authz.identity.numbered", &[("number", &(index + 1))])
            } else {
                trimmed_name.to_string()
            };
            let said = |key: &str| crate::i18n::format(key, &[("identity", &label)]);
            if trimmed_name.is_empty() {
                errors.push(FormError::new(
                    FormField::IdentityName(index),
                    said("authz.form.needs_name"),
                ));
            } else {
                let key = trimmed_name.to_ascii_lowercase();
                if !seen.insert(key) {
                    errors.push(FormError::new(
                        FormField::IdentityName(index),
                        said("authz.form.listed_twice"),
                    ));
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
            // One Authorization header: the Token field wins over an "authorization:" line.
            let mut lines: Vec<String> = Vec::new();
            headers.retain(|name, value| {
                if name.eq_ignore_ascii_case("authorization") {
                    lines.push(value.clone());
                    false
                } else {
                    true
                }
            });
            let token = draft.token_text.trim();
            let token = if token.is_empty() {
                lines.pop()
            } else {
                Some(token.to_string())
            };
            if let Some(token) = token.filter(|t| !t.is_empty()) {
                headers.insert("Authorization".to_string(), token);
            }
            cookies.retain(|c| !c.is_empty());
            if !cookies.is_empty() {
                headers.insert("Cookie".to_string(), cookies.join("; "));
            }
            if headers.is_empty() && !self.signs_itself_in(trimmed_name) {
                errors.push(FormError::new(
                    FormField::IdentityAuth(index),
                    said("authz.form.needs_auth"),
                ));
            }
            for bad in rejected {
                errors.push(FormError::new(
                    FormField::IdentityHeaders(index),
                    crate::i18n::format(
                        "authz.form.bad_header",
                        &[("identity", &label), ("line", &bad)],
                    ),
                ));
            }
            if let Some(color) = draft
                .color
                .as_deref()
                .filter(|c| theme::HIGHLIGHTS.contains(c))
                && !trimmed_name.is_empty()
            {
                colors.insert(trimmed_name.to_ascii_lowercase(), color.to_string());
            }
            if !is_check_page(&draft.check_page) {
                errors.push(FormError::new(
                    FormField::IdentityCheckPage(index),
                    said("authz.form.bad_check_page"),
                ));
            }
            if let Some(account) = account(&draft.values_text, &draft.check_page) {
                accounts.insert(trimmed_name.to_string(), account);
            }
            identities.push(AuthzIdentity {
                name: trimmed_name.to_string(),
                headers,
            });
        }

        let threshold = match self.similarity_text.trim().parse::<f64>() {
            Ok(v) if v.is_finite() && (0.0..=1.0).contains(&v) => v,
            _ => {
                errors.push(FormError::new(
                    FormField::Similarity,
                    crate::i18n::text("authz.form.bad_similarity"),
                ));
                DEFAULT_SIMILARITY_THRESHOLD
            }
        };

        let role_hosts = role_hosts::parse(&self.role_hosts_text).unwrap_or_else(|why| {
            errors.push(FormError::new(FormField::RoleHosts, why));
            BTreeMap::new()
        });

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
                role_hosts,
                accounts,
                original_values: parse_lines(&self.original_values_text),
            },
            vault_roles: self.vault_roles.clone(),
            live: self.live,
            host_filter: self.host_filter.trim().to_string(),
            colors,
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

pub(crate) fn load_settings(store: &WorkspaceStore) -> AuthzSettings {
    store
        .get_kv(domain::AUTHZ_SETTINGS_KEY)
        .ok()
        .flatten()
        .and_then(|raw| serde_json::from_str(&raw).ok())
        .unwrap_or_default()
}

/// Whether the workspace was saved with live checks on.
pub(crate) fn saved_live(store: &WorkspaceStore) -> bool {
    load_settings(store).live
}

fn save_settings_kv(store: &WorkspaceStore, settings: &AuthzSettings) -> Result<(), String> {
    validate_settings(settings)?;
    let raw = serde_json::to_string(settings).map_err(|e| e.to_string())?;
    store
        .set_kv(domain::AUTHZ_SETTINGS_KEY, &raw, now_ms())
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

/// The recorded request to send as each identity, with the answer it got. One whose body History
/// does not hold is an error: without its body it is another request.
fn build_original(
    blobs: &BlobStore,
    record: TrafficRecord,
) -> Result<(ReplayRequest, u16, Vec<u8>, i64), String> {
    let url = record_url(&record);
    let req_headers = HeaderList::from_json(&record.request_headers_json).unwrap_or_default();
    let resp_headers = HeaderList::from_json(&record.response_headers_json).unwrap_or_default();
    let lost = || "History does not hold its request body".to_string();
    if record.request_body_missing {
        return Err(lost());
    }
    let request_body = match record.request_blob_hash.as_deref() {
        Some(hash) => blobs
            .get(hash)
            .map_err(|e| format!("its request body could not be read: {e}"))?,
        // Rows from before a lost body was noted still say how long it was.
        None if req_headers
            .get("content-length")
            .is_some_and(|length| length.trim() != "0") =>
        {
            return Err(lost());
        }
        None => Vec::new(),
    };
    let response_raw = record
        .response_blob_hash
        .as_deref()
        .and_then(|h| blobs.get(h).ok())
        .unwrap_or_default();
    // The bytes, not their text: an answer that is no text is compared byte for byte.
    let response_body = decode_http_body(
        resp_headers.get_joined("content-encoding").as_deref(),
        &response_raw,
        DEFAULT_MAX_DECODED_BYTES,
    )
    .map_or(response_raw.clone(), |decoded| decoded.bytes);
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
    Ok((request, record.status_code, response_body, record.id))
}

fn run_records(
    store: &WorkspaceStore,
    spec: &AuthzRunSpec,
    config: &AuthzConfig,
) -> Result<Vec<TrafficRecord>, String> {
    let methods = if config.include_unsafe_methods {
        Vec::new()
    } else {
        SAFE_METHODS.map(String::from).to_vec()
    };
    let hosts = (!spec.hosts.is_empty()).then(|| spec.hosts.clone());
    let filter = if spec.traffic_ids.is_empty() {
        TrafficQueryFilter {
            hosts,
            tools: vec![TrafficTool::Proxy],
            status_classes: vec![2],
            hide_extensions: STATIC_EXTENSIONS.iter().map(|s| (*s).to_string()).collect(),
            methods,
            ..TrafficQueryFilter::default()
        }
    } else {
        TrafficQueryFilter {
            ids: Some(spec.traffic_ids.clone()),
            hosts,
            methods,
            ..TrafficQueryFilter::default()
        }
    };
    let limit = spec.limit.clamp(1, MAX_RUN_EXCHANGES);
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

/// The identities a check replays as, with every header value replaced by its vault handle: the
/// typed ones (saved in the workspace) are sealed here, the Vault roles already are.
fn resolve_identities(
    vault: &AgentVaultBroker,
    settings: &AuthzSettings,
) -> Result<Vec<AuthzIdentity>, String> {
    let mut out = settings.config.identities.clone();
    let mut typed = Vec::new();
    for identity in &mut out {
        for (name, value) in &mut identity.headers {
            if !value.is_empty() {
                typed.push((name.as_str(), value));
            }
        }
    }
    let credentials: Vec<(&str, &str)> = typed
        .iter()
        .map(|(name, value)| (*name, value.as_str()))
        .collect();
    let handles = vault
        .seal_identities(&credentials)
        .map_err(|e| format!("{IDENTITY_UNUSABLE}{e}"))?;
    for ((_, value), handle) in typed.into_iter().zip(handles) {
        *value = handle;
    }
    // A role with no stored secret (they last as long as the app runs) stays in the list with
    // no header, so its checks read as expired instead of not happening.
    for role in &settings.vault_roles {
        out.push(AuthzIdentity {
            name: role.clone(),
            headers: parse_auth_role(role)
                .ok()
                .and_then(|r| vault.role_header(r))
                .into_iter()
                .collect(),
        });
    }
    Ok(out)
}

fn list_stored_roles(vault: &AgentVaultBroker) -> Vec<String> {
    VAULT_ROLES
        .iter()
        .filter(|role_name| {
            parse_auth_role(role_name).is_ok_and(|role| vault.role_header(role).is_some())
        })
        .map(|role_name| (*role_name).to_string())
        .collect()
}

// ---- Host backend wiring ------------------------------------------------------------------

impl Host {
    pub(crate) fn load_authz(&self) -> impl Future<Output = AuthzLoaded> + Send + 'static {
        let store = self.store.clone();
        let vault = self.vault.clone();
        let logins = self.load_signs_in();
        async move {
            let settings = load_settings(&store);
            let results = load_results(&store);
            let stored_roles = list_stored_roles(&vault);
            AuthzLoaded {
                settings,
                results,
                stored_roles,
                signs_in: logins.await,
            }
        }
    }

    /// The accounts that sign in by themselves, and where each login stands. Rules that cannot
    /// be read give none: Sessions says why, and a run fails.
    pub(crate) fn load_signs_in(&self) -> impl Future<Output = Vec<SignsIn>> + Send + 'static {
        let store = self.store.clone();
        let sessions = Arc::clone(&self.sessions);
        async move {
            let rules = load_session_rules(&store).unwrap_or_default();
            account_rules(&store)
                .unwrap_or_default()
                .into_iter()
                .map(|rule| SignsIn {
                    state: rules
                        .iter()
                        .find(|held| held.id == rule.rule_id)
                        .map(|held| login_state(&store, &sessions, held)),
                    rule,
                })
                .collect()
        }
    }

    pub(crate) fn save_authz_settings(
        &self,
        settings: AuthzSettings,
    ) -> impl Future<Output = Result<AuthzSettings, String>> + Send + 'static {
        let store = self.store.clone();
        let vault = self.vault.clone();
        let authz = Arc::clone(&self.authz);
        async move {
            // Retires the handles of identities this save changes or removes.
            resolve_identities(&vault, &settings)?;
            save_settings_kv(&store, &settings)?;
            // Saving is how the operator says to try a refused identity again.
            authz.sessions.forget();
            authz.set(settings.live);
            Ok(settings)
        }
    }

    pub(crate) fn set_authz_live(
        &self,
        live: bool,
    ) -> impl Future<Output = Result<AuthzSettings, String>> + Send + 'static {
        let store = self.store.clone();
        let authz = Arc::clone(&self.authz);
        // Off takes hold at once, whether or not it can then be saved.
        if !live {
            authz.set(false);
        }
        async move {
            let mut settings = load_settings(&store);
            settings.live = live;
            save_settings_kv(&store, &settings)?;
            authz.set(live);
            Ok(settings)
        }
    }

    pub(crate) fn store_authz_vault_secret(
        &self,
        role_str: String,
        header_name: String,
        secret_value: String,
    ) -> impl Future<Output = Result<Vec<String>, String>> + Send + 'static {
        let vault = self.vault.clone();
        async move {
            let role = parse_auth_role(&role_str)?;
            let header = header_name.trim().to_string();
            let secret = secret_value.trim().to_string();
            if header.is_empty() {
                return Err(HEADER_NEEDED.to_string());
            }
            if secret.is_empty() {
                return Err(SECRET_NEEDED.to_string());
            }
            vault
                .set_role_credential(role, &header, &secret)
                .map_err(|e| e.to_string())?;
            Ok(list_stored_roles(&vault))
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
        let vault = self.vault.clone();
        let authz = Arc::clone(&self.authz);
        let logins = Arc::clone(&self.sessions);
        async move {
            let settings = load_settings(&store);
            let identities = resolve_identities(&vault, &settings)?;
            // A run the operator asks for tries every identity again. What a live check that
            // is running knows of the logins that work stays.
            authz.sessions.retry_refused();
            if identities.is_empty() && !settings.config.test_unauthenticated {
                return Err(NOTHING_TO_RUN.to_string());
            }
            let policy = scope.lock().await.for_operator();
            let raw_records = run_records(&store, &spec, &settings.config)?;
            let records: Vec<TrafficRecord> = raw_records
                .into_iter()
                // A replay cannot be compared with part of the original answer.
                .filter(|r| !is_static(&r.path) && policy.url_in_scope(&record_url(r)))
                .filter(|r| !r.response_body_cut())
                .collect();
            if records.is_empty() {
                return Err(NO_HISTORY_MATCH.to_string());
            }

            let run_id = NEXT_RUN_ID.fetch_add(1, Ordering::Relaxed);
            let mut summary = AuthzRunSummary {
                id: run_id,
                state: AuthzRunState::Running,
                total: records.len(),
                done: 0,
                tested: 0,
                errors: 0,
                expired: 0,
                error: None,
            };
            if let Some(ref proxy) = ui {
                let snap = summary.clone();
                proxy.send(move |app: &mut App, _| {
                    app.authz.latest_run = Some(snap);
                });
            }

            let pacer_snap = pacer.lock().await.clone();
            for record in records {
                if control.is_stopped() || summary.error.is_some() {
                    break;
                }
                let rec_method = record.method.clone();
                let rec_url = record_url(&record);
                let rec_status = record.status_code;
                let rec_id = record.id;
                let built = build_original(&blobs, record);
                let orig_len = built.as_ref().map_or(0, |(_, _, body, _)| body.len());
                let ctx = AttackContext {
                    policy: &policy,
                    pacer: &pacer_snap,
                    store: &store,
                    blobs: Some(&blobs),
                    bus: Some(&bus),
                    sessions: Some(&logins),
                };
                let outcome = match &built {
                    Ok((request, status, body, id)) => {
                        check_authorization(
                            AuthzOriginal {
                                request,
                                status: *status,
                                body,
                                traffic_id: Some(*id),
                            },
                            &identities,
                            Some(&vault.for_operator()),
                            &authz.sessions,
                            &settings.config,
                            ctx,
                            &control,
                            AccountUse {
                                caller: Caller::Operator,
                                sign_in: SignInMode::May,
                            },
                        )
                        .await
                    }
                    Err(why) => Err(ReplayError::Store(why.clone())),
                };
                summary.done += 1;
                let failed = match &outcome {
                    Ok(Some(_)) => None,
                    Ok(None) if control.is_stopped() => None,
                    Ok(None) => Some(REPLAY_SKIPPED.to_string()),
                    Err(err) => {
                        // Only a sent but unrecorded exchange ends the run; a handle that
                        // names nothing fails its own request.
                        if matches!(err, ReplayError::Unrecorded { .. }) {
                            summary.error = Some(err.to_string());
                        }
                        Some(err.to_string())
                    }
                };
                match outcome {
                    Ok(Some(result)) => {
                        store_result(&store, &result);
                        summary.tested +=
                            usize::from(result.variants.iter().any(|v| v.traffic_id.is_some()));
                        summary.expired += result
                            .variants
                            .iter()
                            .filter(|v| v.verdict == AuthzVerdict::Expired)
                            .count();
                        if let Some(ref proxy) = ui {
                            let snap = summary.clone();
                            proxy.send(move |app: &mut App, _| {
                                if let Some(why) = &result.unrecorded {
                                    app.toast(Tone::Danger, why.clone());
                                }
                                app.authz.upsert_result(result);
                                app.authz.latest_run = Some(snap);
                            });
                        }
                    }
                    _ if failed.is_some() => {
                        summary.errors += 1;
                        let err_row = MatrixRow {
                            row_key: format!("err:{}:{rec_id}:{rec_url}", now_ms()),
                            method: rec_method,
                            url: rec_url,
                            original_traffic_id: Some(rec_id),
                            original_status: rec_status,
                            original_length: orig_len,
                            identity: REPLAY_FAILED.to_string(),
                            replay_traffic_id: None,
                            replay_status: 0,
                            replay_length: 0,
                            similarity: 0.0,
                            verdict: MatrixVerdict::Error,
                            checked_at_ms: now_ms(),
                            error_detail: failed,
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
                    _ => {}
                }
            }

            summary.state = if control.is_stopped() || summary.error.is_some() {
                AuthzRunState::Stopped
            } else {
                AuthzRunState::Finished
            };
            Ok(summary)
        }
    }
}

// ---- Pane UI state & actions --------------------------------------------------------------

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
enum SubTab {
    #[default]
    Matrix,
    Identities,
    Options,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum OpenMenu {
    Sort,
    VaultRole,
}

pub struct State {
    loaded: bool,
    tab: SubTab,
    open_menu: Option<OpenMenu>,
    // Saved settings & editable form
    saved: AuthzSettings,
    form: AuthzForm,
    /// Set once a save found problems: the form then marks them in place, as it is edited.
    show_errors: bool,
    stored_roles: Vec<String>,
    /// The accounts that sign in by themselves.
    signs_in: Vec<SignsIn>,
    saving: bool,
    // Inline vault secret store helper
    vault_role_idx: usize,
    vault_header_name: String,
    vault_secret_value: String,
    vault_busy: bool,
    // Batch run state
    limit_text: String,
    /// The recorded requests a run is limited to, chosen in another tool. None: History's.
    only: Vec<Picked>,
    active_control: Option<Arc<AttackControl>>,
    latest_run: Option<AuthzRunSummary>,
    // Results matrix & filters
    results: Vec<AuthzResult>,
    session_errors: Vec<MatrixRow>,
    verdict_filter: VerdictFilter,
    filter_text: String,
    sort: AuthzSort,
    /// The chosen cell of the matrix (its replay's key) and the exchange the pair shows for it.
    selected_row_key: Option<String>,
    /// The pair shows the owner's own exchange instead of the replay.
    show_owner: bool,
    detail: Option<(i64, HistoryDetail)>,
    /// Moves whenever `detail` is replaced.
    detail_rev: u64,
    detail_error: Option<String>,
    pair: pair::State,
    /// The Results Filter popover is open.
    filter_open: bool,
    /// The identity the editor shows.
    selected_identity: Option<usize>,
    /// The message menu over result rows and the comparison, and what it is for.
    menu: ContextMenuModel,
    menu_msg: Option<Message>,
    /// The matrix's share over the pair, and the identity list's beside its editor.
    split_matrix: ui::SplitState,
    split_identities: ui::SplitState,
}

#[cfg(test)]
impl State {
    /// Whether a run is replaying requests.
    pub(crate) fn running(&self) -> bool {
        self.active_control.is_some()
    }

    pub(crate) fn only_ids(&self) -> Vec<i64> {
        self.only.iter().map(|picked| picked.id).collect()
    }
}

impl State {
    /// The most requests a run checks, as the options say.
    fn run_limit(&self) -> usize {
        self.limit_text
            .trim()
            .parse::<usize>()
            .map_or(50, |n| n.clamp(1, MAX_RUN_EXCHANGES))
    }

    /// How many of the requests chosen in another tool a run checks: [`run_records`] leaves out
    /// the rest.
    fn only_checked(&self) -> usize {
        let hosts = parse_hosts(&self.saved.host_filter);
        let any_method = self.saved.config.include_unsafe_methods;
        self.only
            .iter()
            .filter(|picked| hosts.is_empty() || hosts.contains(&picked.host))
            .filter(|picked| any_method || SAFE_METHODS.contains(&picked.method.as_str()))
            .count()
            .min(self.run_limit())
    }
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
            show_errors: false,
            stored_roles: Vec::new(),
            signs_in: Vec::new(),
            saving: false,
            vault_role_idx: 0,
            vault_header_name: "Authorization".to_string(),
            vault_secret_value: String::new(),
            vault_busy: false,
            limit_text: "50".to_string(),
            only: Vec::new(),
            active_control: None,
            latest_run: None,
            results: Vec::new(),
            session_errors: Vec::new(),
            verdict_filter: VerdictFilter::All,
            filter_text: String::new(),
            sort: AuthzSort::Newest,
            selected_row_key: None,
            show_owner: false,
            detail: None,
            detail_rev: 0,
            detail_error: None,
            pair: pair::State::default(),
            filter_open: false,
            selected_identity: None,
            menu: ContextMenuModel::new(),
            menu_msg: None,
            split_matrix: ui::SplitState::default(),
            split_identities: ui::SplitState::new(0.4),
        }
    }
}

impl State {
    /// Replace the form with what `settings` hold.
    fn reset_form(&mut self, settings: &AuthzSettings) {
        self.form = AuthzForm::from_settings(settings);
        self.form.own_login = self
            .signs_in
            .iter()
            .map(|login| login.rule.account.clone())
            .collect();
    }

    fn set_signs_in(&mut self, signs_in: Vec<SignsIn>) {
        self.form.own_login = signs_in
            .iter()
            .map(|login| login.rule.account.clone())
            .collect();
        self.signs_in = signs_in;
    }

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

    /// The problems the form shows: none until a save has found some.
    fn form_errors(&self) -> Vec<FormError> {
        if !self.show_errors {
            return Vec::new();
        }
        self.form.to_settings().err().unwrap_or_default()
    }

    fn is_dirty(&self) -> bool {
        match self.form.to_settings() {
            Ok(draft) => draft != self.saved,
            Err(_) => true,
        }
    }

    /// The matrix cell that is chosen, as the results have it now.
    fn chosen_row(&self) -> Option<MatrixRow> {
        let key = self.selected_row_key.as_deref()?;
        build_matrix_rows(&self.results, &self.session_errors)
            .into_iter()
            .find(|r| r.row_key == key)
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

/// Read the stored results again.
fn reload(app: &mut App) {
    let Some(host) = app.host.clone() else { return };
    app.spawn(host.load_authz(), |app, _, loaded| {
        app.authz.results = loaded.results;
    });
}

/// Read again where the logins stand: Sessions may have changed, or a run signed one in.
fn refresh_signs_in(app: &mut App) {
    let Some(host) = app.host.clone() else { return };
    app.spawn(host.load_signs_in(), |app, _, signs_in| {
        app.authz.set_signs_in(signs_in);
    });
}

pub fn opened(app: &mut App, _act: &mut Act) {
    if app.authz.loaded {
        refresh_signs_in(app);
        return;
    }
    let Some(host) = app.host.clone() else { return };
    app.spawn(host.load_authz(), |app, _, loaded| {
        let configured = !loaded.settings.config.identities.is_empty()
            || !loaded.settings.vault_roles.is_empty()
            || loaded.settings.config.test_unauthenticated;
        app.authz.reset_form(&loaded.settings);
        app.authz.set_signs_in(loaded.signs_in);
        app.authz.saved = loaded.settings;
        app.authz.results = loaded.results;
        app.authz.stored_roles = loaded.stored_roles;
        app.authz.loaded = true;
        if !configured && app.authz.results.is_empty() {
            app.authz.tab = SubTab::Identities;
        }
        pair::load_wrap(app, |s| &mut s.authz.pair);
    });
}

/// Live checks came back on with the workspace. The status bar says so; with it hidden, a toast
/// does.
pub fn announce_live(app: &mut App) {
    if !app.shell.appearance.status_bar && app.host.as_ref().is_some_and(|h| h.authz.is_on()) {
        app.toast(Tone::Neutral, app.text("authz.live.running"));
    }
}

/// The status bar's Stop.
/// Bring the pane in line with a Global Stop, which turned the live checks off.
pub(crate) fn after_stop(app: &mut App) {
    let Some(host) = app.host.as_ref() else {
        return;
    };
    let live = saved_live(&host.store);
    app.authz.saved.live = live;
    app.authz.form.live = live;
}

pub(crate) fn stop_live(app: &mut App) {
    toggle_live(app, false);
}

fn toggle_live(app: &mut App, live: bool) {
    let Some(host) = app.host.clone() else { return };
    app.spawn(host.set_authz_live(live), move |app, _, res| match res {
        Ok(settings) => {
            app.authz.saved.live = settings.live;
            app.authz.form.live = settings.live;
            app.toast(
                Tone::Neutral,
                app.text(if settings.live {
                    "authz.live.enabled"
                } else {
                    "authz.live.paused"
                }),
            );
        }
        Err(e) => {
            let words = app.format("authz.live.update_failed", &[("error", &e)]);
            app.toast(Tone::Danger, words);
        }
    });
}

fn save_settings(app: &mut App) {
    let Some(host) = app.host.clone() else { return };
    if app.authz.saving {
        return;
    }
    let settings = match app.authz.form.to_settings() {
        Ok(s) => {
            app.authz.show_errors = false;
            s
        }
        Err(errs) => {
            app.authz.show_errors = true;
            // Bring the first identity with a problem into the editor.
            if let Some(idx) = errs.iter().find_map(|e| match e.field {
                FormField::IdentityName(i)
                | FormField::IdentityAuth(i)
                | FormField::IdentityHeaders(i)
                | FormField::IdentityCheckPage(i) => Some(i),
                FormField::Similarity | FormField::RoleHosts | FormField::RoleCheckPage(_) => None,
            }) {
                app.authz.selected_identity = Some(idx);
            }
            let more = errs.len() - 1;
            let mut words = errs[0].message.clone();
            if more > 0 {
                words = app.format("authz.form.more", &[("message", &words), ("count", &more)]);
            }
            app.toast(Tone::Danger, words);
            return;
        }
    };
    app.authz.saving = true;
    let sent = app.authz.form.clone();
    let renames: Vec<(String, String)> = sent
        .identities
        .iter()
        .filter(|d| !d.saved_name.is_empty() && d.saved_name != d.name.trim())
        .map(|d| (d.saved_name.clone(), d.name.trim().to_string()))
        .collect();
    let save = host.save_identities(settings, renames);
    app.spawn(save, move |app, _, res| {
        app.authz.saving = false;
        match res {
            Ok((stored, warnings)) => {
                // Edits made while the save ran stay in the form, unsaved.
                if app.authz.form == sent {
                    app.authz.reset_form(&stored);
                    app.authz.show_errors = false;
                } else {
                    for draft in &mut app.authz.form.identities {
                        if sent
                            .identities
                            .iter()
                            .any(|s| s.saved_name == draft.saved_name && s.name == draft.name)
                        {
                            draft.saved_name = draft.name.trim().to_string();
                        }
                    }
                }
                app.authz.saved = stored;
                crate::shell::refresh_accounts(app);
                app.toast(Tone::Success, app.text("authz.settings.saved"));
                for warning in warnings {
                    app.toast(Tone::Warning, warning);
                }
            }
            Err(e) => {
                let words = app.format("authz.settings.not_saved", &[("error", &say(&e))]);
                app.toast(Tone::Danger, words);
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
                    crate::shell::refresh_accounts(app);
                    let words = app.format("authz.vault.sealed", &[("role", &role_str)]);
                    app.toast(Tone::Success, words);
                }
                Err(e) => {
                    let words = app.format("authz.vault.not_stored", &[("error", &say(&e))]);
                    app.toast(Tone::Danger, words);
                }
            }
        },
    );
}

/// Show this tool with its next run limited to the recorded requests `picked`. Nothing is sent
/// until the person starts the run.
pub fn take_requests(app: &mut App, act: &mut Act, picked: Vec<Picked>) {
    app.authz.only = picked;
    app.authz.tab = SubTab::Matrix;
    app.open_pane(act, Pane::Authz);
}

fn start_batch_check(app: &mut App) {
    let Some(host) = app.host.clone() else { return };
    if app.authz.active_control.is_some() {
        return;
    }
    let limit = app.authz.run_limit();
    app.authz.limit_text = limit.to_string();
    let hosts = parse_hosts(&app.authz.saved.host_filter);
    let spec = AuthzRunSpec {
        traffic_ids: app.authz.only.iter().map(|picked| picked.id).collect(),
        hosts,
        limit,
    };
    let control = Arc::new(AttackControl::default());
    app.authz.active_control = Some(Arc::clone(&control));
    let ui = app.ui.clone();
    app.spawn(host.run_authz_batch(spec, control, ui), |app, _, res| {
        app.authz.active_control = None;
        refresh_signs_in(app);
        match res {
            Ok(summary) => {
                let tested = summary.tested;
                let total = summary.total;
                let stopped = summary.state == AuthzRunState::Stopped;
                let failure = summary.error.clone();
                let expired = summary.expired > 0;
                app.authz.latest_run = Some(summary);
                if let Some(err) = failure {
                    app.toast(Tone::Danger, say(&err));
                    return;
                }
                let msg = app.format(
                    if stopped {
                        "authz.run.batch_stopped"
                    } else {
                        "authz.run.batch_finished"
                    },
                    &[("tested", &tested), ("total", &total)],
                );
                let tone = if stopped || expired || tested < total {
                    Tone::Warning
                } else {
                    Tone::Success
                };
                app.toast(tone, msg);
            }
            Err(e) => {
                let words = app.format("authz.run.did_not_run", &[("error", &say(&e))]);
                app.toast(Tone::Danger, words);
            }
        }
    });
}

fn stop_batch_check(app: &mut App) {
    if let Some(control) = &app.authz.active_control {
        control.stop();
        app.toast(Tone::Neutral, app.text("authz.run.stopping"));
    }
}

fn clear_results(app: &mut App) {
    let Some(host) = app.host.clone() else { return };
    app.spawn(host.clear_authz_results(), |app, _, res| match res {
        Ok(()) => {
            app.authz.results.clear();
            app.authz.session_errors.clear();
            hide_detail(app);
            app.toast(Tone::Neutral, app.text("authz.results.cleared"));
        }
        Err(e) => {
            let words = app.format("authz.results.clear_failed", &[("error", &e)]);
            app.toast(Tone::Danger, words);
        }
    });
}

/// A matrix cell was chosen: its exchange is read for the pair.
fn select_row(app: &mut App, row: &MatrixRow) {
    app.authz.selected_row_key = Some(row.row_key.clone());
    load_detail(app);
}

/// Hide: the pair goes and no cell is chosen.
fn hide_detail(app: &mut App) {
    app.authz.selected_row_key = None;
    app.authz.detail = None;
    app.authz.detail_error = None;
}

/// The pair shows the chosen cell's replay (`owner` false) or the owner's own exchange.
fn set_source(app: &mut App, owner: bool) {
    app.authz.show_owner = owner;
    load_detail(app);
}

/// Reads the exchange the pair shows for the chosen cell. It lands only while the same cell
/// and source are still chosen: an older, slower read must not replace the one now shown.
fn load_detail(app: &mut App) {
    let Some(row) = app.authz.chosen_row() else {
        return;
    };
    let owner = app.authz.show_owner;
    let id = if owner {
        row.original_traffic_id
    } else {
        row.replay_traffic_id
    };
    app.authz.detail_error = None;
    let Some(id) = id else {
        app.authz.detail = None;
        return;
    };
    if app.authz.detail.as_ref().map(|(i, _)| *i) == Some(id) {
        return;
    }
    app.authz.detail = None;
    let Some(host) = app.host.clone() else { return };
    let key = row.row_key;
    app.spawn(host.history_detail(id), move |app, _, res| {
        if app.authz.selected_row_key.as_deref() != Some(key.as_str())
            || app.authz.show_owner != owner
        {
            return;
        }
        match res {
            Ok(d) => {
                app.authz.detail_rev = app.authz.detail_rev.wrapping_add(1);
                app.authz.detail = Some((id, d));
            }
            Err(e) => app.authz.detail_error = Some(e),
        }
    });
}

/// Back to the saved settings: the edits of the form are dropped.
fn revert_settings(app: &mut App) {
    app.authz.reset_form(&app.authz.saved.clone());
    app.authz.show_errors = false;
    app.authz.selected_identity = None;
}

/// A new identity, the next palette colour no identity has, chosen for editing.
fn add_identity(app: &mut App) {
    let taken: Vec<&str> = (0..app.authz.form.identities.len())
        .map(|i| draft_color(&app.authz, i))
        .collect();
    let color = AUTO_COLORS
        .iter()
        .find(|c| !taken.contains(c))
        .unwrap_or(&AUTO_COLORS[0]);
    let draft = IdentityDraft {
        color: Some((*color).to_string()),
        ..IdentityDraft::default()
    };
    app.authz.form.identities.push(draft);
    app.authz.selected_identity = Some(app.authz.form.identities.len() - 1);
}

/// Edits identity `idx` of the form.
fn edit_identity(app: &mut App, idx: usize, f: impl FnOnce(&mut IdentityDraft)) {
    if let Some(d) = app.authz.form.identities.get_mut(idx) {
        f(d);
    }
}

/// Removes identity `idx` from the form; nothing is chosen after it.
fn remove_identity(app: &mut App, idx: usize) {
    if idx < app.authz.form.identities.len() {
        app.authz.form.identities.remove(idx);
    }
    app.authz.selected_identity = None;
}

// ---- View rendering -----------------------------------------------------------------------

/// The header's sub-tabs (`panes::subtabs`).
pub fn subtabs(app: &App) -> Vec<ui::SubTab> {
    let labels = [
        "authz.tab.results",
        "authz.tab.identities",
        "authz.tab.options",
    ]
    .map(|key| app.text(key));
    super::sections(
        "authz-tab",
        labels.iter().map(String::as_str),
        match app.authz.tab {
            SubTab::Matrix => 0,
            SubTab::Identities => 1,
            SubTab::Options => 2,
        },
    )
}

/// The header's sub-tab at `index` was chosen.
pub fn select_section(app: &mut App, index: usize) {
    app.authz.tab = match index {
        0 => SubTab::Matrix,
        1 => SubTab::Identities,
        _ => SubTab::Options,
    };
    app.authz.open_menu = None;
    app.authz.filter_open = false;
}

/// The island header's tools: the results' search and filter, then Run, or Stop while a run
/// is going.
pub fn header_tools(app: &App, cx: &Cx) -> ui::HeaderTools<App> {
    let s = &app.authz;
    let mut tools = ui::header_tools("authz-toolbar");
    if s.tab == SubTab::Matrix {
        tools = matrix::header_tools(app, cx, tools);
    }
    if s.active_control.is_some() {
        return tools.tool(
            "authz-stop-batch",
            cx.text("authz.run.stop_the_run"),
            Builtin::Stop,
            false,
            |app: &mut App, _| stop_batch_check(app),
        );
    }
    tools.primary(
        "authz-run-batch",
        cx.text("ui.run"),
        Some(Builtin::Play),
        !s.configured(),
        |app: &mut App, _| start_batch_check(app),
    )
}

pub fn view(app: &App, cx: &Cx) -> El<App> {
    let width = app.pane_width(cx, Pane::Authz);
    let size = Size::of(width);
    let body = match app.authz.tab {
        SubTab::Matrix => matrix::tab(app, cx, width),
        SubTab::Identities => identities::tab(app, cx, size, width),
        SubTab::Options => options::tab(app, cx, size),
    };
    // On every tab: requests are taken before an identity is added, too.
    col()
        .key("authz-pane")
        .w_full()
        .h_full()
        .children(matrix::only_bar(app, cx))
        .child(body)
}

/// `el` opens the message menu for `msg` on a right press.
fn with_menu(el: El<App>, msg: Message) -> El<App> {
    el.on_context_menu_with(move |app: &mut App, _, ev: ContextEvent| {
        app.authz.menu_msg = Some(msg.clone());
        app.authz.menu.open_at(ev.at);
    })
}

/// The recorded exchange `id` as the tools take it (read when a menu item needs it).
fn recorded(id: i64, method: &str, url: &str) -> Message {
    Message {
        method: method.to_string(),
        url: url.to_string(),
        host: url_host(url).to_string(),
        record: Some(id),
        source: "Authorization".to_string(),
        ..Message::default()
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::expect_used)]

    use super::live::LiveNote;
    use super::*;
    use domain::TrafficScheme;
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
    fn a_request_whose_body_is_lost_is_not_replayed() {
        let dir = temp_workspace("lost-body");
        let host = Host::open(&dir).unwrap();
        let marked = TrafficRecord {
            request_body_missing: true,
            ..TrafficRecord::default()
        };
        assert!(build_original(&host.blobs, marked).is_err());
        let unmarked = TrafficRecord {
            request_headers_json: r#"[["Content-Length","12"]]"#.into(),
            ..TrafficRecord::default()
        };
        assert!(build_original(&host.blobs, unmarked).is_err());
    }

    #[test]
    fn settings_validation_and_config_roundtrip() {
        let mut form = AuthzForm::default();
        form.identities.push(IdentityDraft {
            name: "LowPriv".to_string(),
            headers_text: "Authorization: Bearer tok_low\nX-Role: viewer".to_string(),
            cookies_text: "sid=low123".to_string(),
            ..IdentityDraft::default()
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
            ..IdentityDraft::default()
        });
        let errs = bad.to_settings().unwrap_err();
        assert!(errs.iter().any(|e| e.message.contains("listed twice")));
        assert!(errs.iter().any(|e| e.message.contains("from 0 to 1")));
    }

    #[test]
    fn cookie_header_line_joins_the_cookie_field_and_survives_a_reload() {
        let mut form = AuthzForm::default();
        form.identities.push(IdentityDraft {
            name: "LowPriv".to_string(),
            headers_text: "cookie: a=b\nX-Role: viewer".to_string(),
            cookies_text: "c=d".to_string(),
            ..IdentityDraft::default()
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
                unrecorded: None,
                variants: vec![
                    AuthzVariant {
                        identity: "user_b".to_string(),
                        status: 200,
                        length: 100,
                        similarity: 0.99,
                        verdict: AuthzVerdict::Bypassed,
                        traffic_id: Some(11),
                        note: None,
                    },
                    AuthzVariant {
                        identity: "Unauthenticated".to_string(),
                        status: 401,
                        length: 20,
                        similarity: 0.05,
                        verdict: AuthzVerdict::Enforced,
                        traffic_id: Some(12),
                        note: None,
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
                unrecorded: None,
                variants: vec![
                    AuthzVariant {
                        identity: "user_b".to_string(),
                        status: 200,
                        length: 40,
                        similarity: 0.45,
                        verdict: AuthzVerdict::Uncertain,
                        traffic_id: Some(21),
                        note: None,
                    },
                    AuthzVariant {
                        identity: "anon".to_string(),
                        status: 500,
                        length: 10,
                        similarity: 0.0,
                        verdict: AuthzVerdict::Uncertain,
                        traffic_id: Some(22),
                        note: None,
                    },
                ],
            },
        ];

        let rows = build_matrix_rows(&results, &[]);
        let counts = count_verdicts(&rows);
        assert_eq!(counts.all, 4);
        assert_eq!(counts.bypass, 1);
        assert_eq!(counts.enforced, 1);
        assert_eq!(counts.inconclusive, 2);
        assert_eq!(counts.error, 0);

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
            2
        );

        let by_verdict = filter_and_sort_rows(&rows, VerdictFilter::All, "", AuthzSort::Verdict);
        assert_eq!(by_verdict[0].verdict, MatrixVerdict::Bypass);
        assert_eq!(by_verdict[1].verdict, MatrixVerdict::Inconclusive);
        assert_eq!(by_verdict[2].verdict, MatrixVerdict::Inconclusive);
        assert_eq!(by_verdict[3].verdict, MatrixVerdict::Enforced);

        let by_host = filter_and_sort_rows(&rows, VerdictFilter::All, "", AuthzSort::Host);
        assert!(by_host[0].url.contains("a.test"));
    }

    /// Identities saved by an earlier version (plain header values in the workspace) still
    /// check, and go through the vault: the server gets the real value, history a handle.
    #[tokio::test]
    async fn saved_identities_replay_through_broker_handles() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        const TOKEN: &str = "Bearer savedIdentity7Qm2";
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let (tx, mut wire) = tokio::sync::mpsc::unbounded_channel();
        tokio::spawn(async move {
            while let Ok((mut sock, _)) = listener.accept().await {
                let mut buf = vec![0_u8; 8192];
                let n = sock.read(&mut buf).await.unwrap_or(0);
                let _ = tx.send(String::from_utf8_lossy(&buf[..n]).into_owned());
                let _ = sock
                    .write_all(
                        b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok",
                    )
                    .await;
            }
        });

        let dir = temp_workspace("saved-identity");
        let settings = AuthzSettings {
            config: AuthzConfig {
                identities: vec![AuthzIdentity {
                    name: "bob".to_string(),
                    headers: BTreeMap::from([("Authorization".to_string(), TOKEN.to_string())]),
                }],
                ..AuthzConfig::default()
            },
            live: true,
            ..AuthzSettings::default()
        };
        let host = open_host(&dir).await;
        host.save_authz_settings(settings.clone()).await.unwrap();
        // The saved form is the one earlier versions wrote, and it loads unchanged.
        assert_eq!(host.load_authz().await.settings, settings);
        host.update_scope(vec![addr.to_string()], vec![], true)
            .await
            .unwrap();
        let id = host
            .store
            .record_traffic(&TrafficRecord {
                request_body_missing: false,
                id: 0,
                timestamp_ms: 1,
                method: "GET".into(),
                host: addr.to_string(),
                path: "/orders/1".into(),
                status_code: 200,
                request_blob_hash: None,
                response_blob_hash: None,
                request_headers_json: "{}".into(),
                response_headers_json: "{}".into(),
                scheme: TrafficScheme::Http,
                tool: TrafficTool::Proxy,
                http_version: String::new(),
                state: domain::TrafficState::Complete,
                state_reason: String::new(),
            })
            .unwrap();

        host.live_checker()
            .check(id, &AttackControl::default())
            .await
            .unwrap()
            .expect("the exchange is checked");

        let mut sent = String::new();
        while let Ok(request) = wire.try_recv() {
            sent.push_str(&request);
        }
        assert!(sent.contains(TOKEN), "{sent}");
        let replayed = host
            .store
            .list_traffic(10)
            .unwrap()
            .into_iter()
            .find(|r| r.tool == TrafficTool::Authz && r.request_headers_json.contains("{{vault:"))
            .expect("the replay is recorded with a handle");
        assert!(!replayed.request_headers_json.contains("savedIdentity7Qm2"));
        // The host owns a runtime, which cannot be dropped from async code.
        tokio::task::spawn_blocking(move || drop(host))
            .await
            .unwrap();
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// A saved check decides a retest; without one, a request whose body History lost is not
    /// sent as some other request.
    #[tokio::test]
    async fn retest_runs_the_saved_check_and_never_sends_a_request_without_its_body() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let (tx, mut wire) = tokio::sync::mpsc::unbounded_channel();
        tokio::spawn(async move {
            while let Ok((mut sock, _)) = listener.accept().await {
                let mut buf = vec![0_u8; 8192];
                let n = sock.read(&mut buf).await.unwrap_or(0);
                let _ = tx.send(String::from_utf8_lossy(&buf[..n]).into_owned());
                let _ = sock
                    .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 13\r\nConnection: close\r\n\r\nAccess denied")
                    .await;
            }
        });
        let dir = temp_workspace("retest-paths");
        let host = open_host(&dir).await;
        host.update_scope(vec![addr.to_string()], vec![], true)
            .await
            .unwrap();
        let traffic_id = host
            .store
            .record_traffic(&TrafficRecord {
                method: "POST".into(),
                host: addr.to_string(),
                path: "/orders".into(),
                status_code: 200,
                request_headers_json: "{}".into(),
                response_headers_json: "{}".into(),
                scheme: TrafficScheme::Http,
                request_body_missing: true,
                ..TrafficRecord::default()
            })
            .unwrap();
        // A row from before a lost body was noted says only how long it was.
        let unmarked = host
            .store
            .record_traffic(&TrafficRecord {
                method: "POST".into(),
                host: addr.to_string(),
                path: "/orders".into(),
                status_code: 200,
                request_headers_json: r#"[["Content-Length","12"]]"#.into(),
                response_headers_json: "{}".into(),
                scheme: TrafficScheme::Http,
                ..TrafficRecord::default()
            })
            .unwrap();
        let gone = host
            .store
            .record_traffic(&TrafficRecord {
                method: "POST".into(),
                host: addr.to_string(),
                path: "/orders".into(),
                status_code: 200,
                request_blob_hash: Some("0".repeat(64)),
                request_headers_json: "{}".into(),
                response_headers_json: "{}".into(),
                scheme: TrafficScheme::Http,
                ..TrafficRecord::default()
            })
            .unwrap();
        for (id, traffic_id) in [
            ("F-lost", Some(traffic_id)),
            ("F-unmarked", Some(unmarked)),
            ("F-gone", Some(gone)),
            ("F-checked", None),
        ] {
            host.store
                .upsert_finding(
                    &domain::store::FindingRecord {
                        id: id.into(),
                        title: "IDOR".into(),
                        severity: "high".into(),
                        vuln_class: "idor".into(),
                        status: "verified".into(),
                        asset_id: None,
                        traffic_id,
                        summary: String::new(),
                        poc_script: None,
                        created_at_ms: 1,
                    },
                    domain::VerdictSource::Scan,
                )
                .unwrap();
        }

        for id in ["F-lost", "F-unmarked", "F-gone"] {
            let lost = host.findings_retest(id.into()).await.unwrap().0;
            assert_eq!(lost.verdict, "execution_failed", "{lost:?}");
            assert!(wire.try_recv().is_err(), "a request left without its body");
        }

        let request = |which: &str| serde_json::json!({"method": "GET", "url": format!("http://{addr}/?v={which}")});
        let check = serde_json::json!({
            "proof": {
                "attack": request("attack"),
                "control": request("control"),
                "oracle": {"type": "body_regex", "pattern": "HIT"},
            },
            "control_then": {"status": 200, "body": "Access denied"},
        });
        host.store
            .set_finding_retest_check("F-checked", &check.to_string(), 1)
            .unwrap();
        let fixed = host.findings_retest("F-checked".into()).await.unwrap().0;
        assert_eq!(fixed.verdict, "fixed", "{fixed:?}");
        assert!(fixed.evidence_blob_hash.is_some());
        let status = host
            .store
            .list_findings()
            .unwrap()
            .into_iter()
            .find(|finding| finding.id == "F-checked")
            .map(|finding| finding.status);
        assert_eq!(status.as_deref(), Some("fixed"));
        // Both requests are in History.
        assert!(wire.try_recv().unwrap().contains("v=control"));
        assert!(wire.try_recv().unwrap().contains("v=attack"));
        // The three rows the findings came from, and the control and attack sent now.
        assert_eq!(host.store.list_traffic(10).unwrap().len(), 5);
        tokio::task::spawn_blocking(move || drop(host))
            .await
            .unwrap();
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// A row an account sent is resent by signing that account in, and says nothing once the
    /// account cannot sign in.
    #[tokio::test]
    async fn the_plain_retest_signs_in_as_the_account_that_sent_the_row() {
        use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        // The session that works, and whether the password no longer does.
        let live = Arc::new(AtomicUsize::new(0));
        let locked = Arc::new(AtomicBool::new(false));
        let (served_live, served_locked) = (Arc::clone(&live), Arc::clone(&locked));
        let (tx, mut wire) = tokio::sync::mpsc::unbounded_channel();
        tokio::spawn(async move {
            let mut issued = 0;
            while let Ok((mut sock, _)) = listener.accept().await {
                let mut buf = vec![0_u8; 8192];
                let n = sock.read(&mut buf).await.unwrap_or(0);
                let request = String::from_utf8_lossy(&buf[..n]).into_owned();
                let mut cookie = String::new();
                let held = served_live.load(Ordering::SeqCst);
                let status = if request.starts_with("POST /login") {
                    if served_locked.load(Ordering::SeqCst) {
                        "401 Unauthorized"
                    } else {
                        issued += 1;
                        served_live.store(issued, Ordering::SeqCst);
                        cookie = format!("Set-Cookie: sid=pane{issued}x7Qm; Path=/\r\n");
                        "200 OK"
                    }
                } else if request.contains(&format!("sid=pane{held}x7Qm")) {
                    "200 OK"
                } else {
                    "401 Unauthorized"
                };
                // The address the row is of answers with a token, as a session's refresh does.
                let body = if request.starts_with("GET /orders/") {
                    r#"{"refresh_token":"paneRotated7Kq9"}"#
                } else {
                    "ok"
                };
                let _ = tx.send(request);
                let response = format!(
                    "HTTP/1.1 {status}\r\n{cookie}Content-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                );
                let _ = sock.write_all(response.as_bytes()).await;
            }
        });
        let dir = temp_workspace("account-retest");
        let host = open_host(&dir).await;
        host.update_scope(vec![addr.to_string()], vec![], true)
            .await
            .unwrap();
        let server = format!("http://{addr}");
        proxy::session_rules::save_session_rules(
            &host.store,
            &[serde_json::from_value(serde_json::json!({
                "id": "r-alice", "name": "alice login", "enabled": true,
                "tools": ["scanner"], "url_scope": "",
                "actions": [{
                    "kind": "login_macro",
                    "steps": [{
                        "method": "POST", "url": format!("{server}/login"), "headers": [],
                        "body": "user=alice",
                        "extractor": { "kind": "set_cookie_only" }
                    }],
                    "check": {
                        "invalid_statuses": [401],
                        "page": { "url": format!("{server}/me"), "holds": "ok" }
                    },
                    "account": "alice",
                    "hosts": [server]
                }]
            }))
            .unwrap()],
        )
        .unwrap();
        // The row, sent as alice with a login of its own.
        let account = proxy::account_login(
            &host.store,
            "alice",
            &url::Url::parse(&format!("{server}/orders/1")).unwrap(),
        )
        .unwrap()
        .unwrap();
        let request = proxy::ReplayRequest {
            method: "GET".into(),
            url: format!("{server}/orders/1"),
            headers: domain::HeaderList::new(),
            body: Vec::new(),
        };
        let policy = host.scope.lock().await.for_operator();
        let earlier = proxy::SessionRegistry::new();
        let send = proxy::AccountSend {
            ctx: proxy::LoginContext {
                policy: &policy,
                store: &host.store,
                blobs: Some(&host.blobs),
                bus: None,
                vault_broker: None,
            },
            sessions: &earlier,
            // Sealed, so nothing but the retest could store the token.
            caller: proxy::Caller::Retest,
            sign_in: proxy::SignInMode::May,
            refused: &|_| false,
            tested: &[],
        };
        let row = proxy::send_as(&account, &request, send, Default::default())
            .await
            .unwrap()
            .response
            .traffic_id;
        host.store
            .upsert_finding(
                &domain::store::FindingRecord {
                    id: "F-account".into(),
                    title: "IDOR".into(),
                    severity: "high".into(),
                    vuln_class: "idor".into(),
                    status: "open".into(),
                    asset_id: None,
                    traffic_id: Some(row),
                    summary: String::new(),
                    poc_script: None,
                    created_at_ms: 1,
                },
                domain::VerdictSource::Scan,
            )
            .unwrap();

        let retest = host.findings_retest("F-account".into()).await.unwrap().0;
        assert_eq!(retest.status_code, Some(200), "{retest:?}");
        // No token the answers held is kept: not in History, the evidence or an export.
        let hash = retest.evidence_blob_hash.clone().unwrap();
        let mut kept = vec![
            host.blobs.get(&hash).unwrap(),
            domain::export_findings_json(&host.store.enriched_findings().unwrap()).into_bytes(),
        ];
        let mut folders = vec![dir.clone()];
        while let Some(folder) = folders.pop() {
            for entry in std::fs::read_dir(folder).unwrap() {
                let path = entry.unwrap().path();
                if path.is_dir() {
                    folders.push(path);
                } else {
                    kept.push(std::fs::read(path).unwrap());
                }
            }
        }
        for bytes in kept {
            assert!(
                !bytes.windows(15).any(|held| held == b"paneRotated7Kq9"),
                "{}",
                String::from_utf8_lossy(&bytes)
            );
        }

        // Its session ends and the password no longer works.
        locked.store(true, Ordering::SeqCst);
        live.store(0, Ordering::SeqCst);
        while wire.try_recv().is_ok() {}
        let retest = host.findings_retest("F-account".into()).await.unwrap().0;
        assert_eq!(retest.verdict, "auth_failed", "{retest:?}");
        assert!(retest.summary.contains("alice"), "{retest:?}");

        // With no login for the account any more, the recorded request is not sent at all.
        proxy::session_rules::save_session_rules(&host.store, &[]).unwrap();
        while wire.try_recv().is_ok() {}
        let retest = host.findings_retest("F-account".into()).await.unwrap().0;
        assert_eq!(retest.verdict, "auth_failed", "{retest:?}");
        assert!(wire.try_recv().is_err(), "the request was sent");
        tokio::task::spawn_blocking(move || drop(host))
            .await
            .unwrap();
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// A row recorded with a handle is resent as the credential it named, or not at all.
    /// A recorded `method` of an order at `addr`.
    fn recorded_order(host: &Host, addr: std::net::SocketAddr, method: &str) -> i64 {
        host.store
            .record_traffic(&TrafficRecord {
                request_body_missing: false,
                id: 0,
                timestamp_ms: 1,
                method: method.into(),
                host: addr.to_string(),
                path: "/orders/1".into(),
                status_code: 200,
                request_blob_hash: None,
                response_blob_hash: None,
                request_headers_json: "{}".into(),
                response_headers_json: "{}".into(),
                scheme: TrafficScheme::Http,
                tool: TrafficTool::Agent,
                http_version: String::new(),
                state: domain::TrafficState::Complete,
                state_reason: String::new(),
            })
            .unwrap()
    }

    /// A verified finding, `F-rule`, of the exchange `traffic_id`.
    fn verified_finding(host: &Host, traffic_id: i64) {
        host.store
            .upsert_finding(
                &domain::store::FindingRecord {
                    id: "F-rule".into(),
                    title: "IDOR".into(),
                    severity: "high".into(),
                    vuln_class: "idor".into(),
                    status: "verified".into(),
                    asset_id: None,
                    traffic_id: Some(traffic_id),
                    summary: String::new(),
                    poc_script: None,
                    created_at_ms: 1,
                },
                domain::VerdictSource::Scan,
            )
            .unwrap();
    }

    #[tokio::test]
    async fn a_retest_sends_what_was_recorded_whatever_hooks_are_on() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let (tx, mut wire) = tokio::sync::mpsc::unbounded_channel();
        tokio::spawn(async move {
            while let Ok((mut sock, _)) = listener.accept().await {
                let mut buf = vec![0_u8; 8192];
                let n = sock.read(&mut buf).await.unwrap_or(0);
                let _ = tx.send(String::from_utf8_lossy(&buf[..n]).into_owned());
                let response =
                    "HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok";
                let _ = sock.write_all(response.as_bytes()).await;
            }
        });
        let dir = temp_workspace("retest-hooks");
        let host = open_host(&dir).await;
        host.update_scope(vec![addr.to_string()], vec![], true)
            .await
            .unwrap();
        let traffic_id = recorded_order(&host, addr, "GET");
        verified_finding(&host, traffic_id);
        host.store
            .upsert_luau_hook(&domain::store::LuauHookRecord {
                id: "h".into(),
                name: "stamp".into(),
                phase: "request".into(),
                enabled: true,
                version: 1,
                script: "function on_request(req) req.headers[\"X-Stamp\"] = \"1\" return req end"
                    .into(),
                updated_at_ms: 1,
            })
            .unwrap();

        host.findings_retest("F-rule".into()).await.unwrap();

        let sent = wire.try_recv().unwrap();
        assert!(!sent.to_ascii_lowercase().contains("x-stamp"), "{sent}");
        close(host).await;
    }

    #[tokio::test]
    async fn a_retest_keeps_the_host_another_process_holds() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let dir = temp_workspace("retest-host-rule");
        let host = open_host(&dir).await;
        host.update_scope(vec![addr.to_string()], vec![], true)
            .await
            .unwrap();
        let traffic_id = recorded_order(&host, addr, "POST");
        verified_finding(&host, traffic_id);
        // Another process of this workspace is changing things on the host.
        let other = policy::StatefulLeaseRegistry::shared(&dir.join(".penta/workspace"));
        assert!(other.acquire(
            &addr.to_string(),
            "agent",
            std::time::Duration::from_secs(60)
        ));

        let retest = host.findings_retest("F-rule".into()).await.unwrap().0;

        assert_eq!(retest.status_code, None, "{retest:?}");
        let wait = std::time::Duration::from_millis(100);
        let asked = tokio::time::timeout(wait, listener.accept()).await;
        assert!(asked.is_err(), "changed a held host: {retest:?}");
        close(host).await;
    }

    #[tokio::test]
    async fn retest_and_repeater_resend_a_recorded_handle_or_refuse() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        const TOKEN: &str = "Bearer recordedRole7Qm2";
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let (tx, mut wire) = tokio::sync::mpsc::unbounded_channel();
        tokio::spawn(async move {
            while let Ok((mut sock, _)) = listener.accept().await {
                let mut buf = vec![0_u8; 8192];
                let n = sock.read(&mut buf).await.unwrap_or(0);
                let request = String::from_utf8_lossy(&buf[..n]).into_owned();
                let status = if request.contains(TOKEN) {
                    "200 OK"
                } else {
                    "401 Unauthorized"
                };
                let _ = tx.send(request);
                let response = format!(
                    "HTTP/1.1 {status}\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok"
                );
                let _ = sock.write_all(response.as_bytes()).await;
            }
        });
        let dir = temp_workspace("recorded-handle");
        let host = open_host(&dir).await;
        host.update_scope(vec![addr.to_string()], vec![], true)
            .await
            .unwrap();
        host.vault
            .set_role_credential(AuthRole::UserB, "Authorization", TOKEN)
            .unwrap();
        let (header, handle) = host.vault.role_header(AuthRole::UserB).unwrap();
        let mut headers = domain::HeaderList::new();
        headers.push(header, handle);
        let traffic_id = host
            .store
            .record_traffic(&TrafficRecord {
                request_body_missing: false,
                id: 0,
                timestamp_ms: 1,
                method: "GET".into(),
                host: addr.to_string(),
                path: "/orders/1".into(),
                status_code: 200,
                request_blob_hash: None,
                response_blob_hash: None,
                request_headers_json: headers.to_json(),
                response_headers_json: "{}".into(),
                scheme: TrafficScheme::Http,
                tool: TrafficTool::Agent,
                http_version: String::new(),
                state: domain::TrafficState::Complete,
                state_reason: String::new(),
            })
            .unwrap();
        host.store
            .upsert_finding(
                &domain::store::FindingRecord {
                    id: "F-handle".into(),
                    title: "IDOR".into(),
                    severity: "high".into(),
                    vuln_class: "idor".into(),
                    status: "open".into(),
                    asset_id: None,
                    traffic_id: Some(traffic_id),
                    summary: String::new(),
                    poc_script: None,
                    created_at_ms: 1,
                },
                domain::VerdictSource::Scan,
            )
            .unwrap();
        let request = proxy::ReplayRequest {
            method: "GET".into(),
            url: format!("http://{addr}/orders/1"),
            headers,
            body: Vec::new(),
        };

        let retest = host.findings_retest("F-handle".into()).await.unwrap().0;
        assert_eq!(retest.status_code, Some(200), "{retest:?}");
        assert_ne!(retest.verdict, "fixed");
        assert!(wire.try_recv().unwrap().contains(TOKEN));
        host.replay(request.clone(), None, Default::default())
            .await
            .unwrap();
        assert!(wire.try_recv().unwrap().contains(TOKEN));

        // Once the role's credential changes, the handle names nothing any more.
        host.vault
            .set_role_credential(AuthRole::UserB, "Authorization", "Bearer other7Qm2Lx")
            .unwrap();
        let refused = host.findings_retest("F-handle".into()).await;
        assert!(
            refused.as_ref().is_err_and(|e| e.contains("vault")),
            "{refused:?}"
        );
        let refused = host.replay(request, None, Default::default()).await;
        assert!(refused.is_err_and(|e| e.contains("vault")));
        assert!(wire.try_recv().is_err(), "a handle reached the server");
        assert_eq!(
            host.store
                .list_finding_retests(Some("F-handle"))
                .unwrap()
                .len(),
            1
        );
        tokio::task::spawn_blocking(move || drop(host))
            .await
            .unwrap();
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn removing_a_saved_identity_revokes_its_handle() {
        let dir = temp_workspace("revoked-identity");
        let host = open_host(&dir).await;
        let settings = AuthzSettings {
            config: AuthzConfig {
                identities: vec![AuthzIdentity {
                    name: "bob".to_string(),
                    headers: BTreeMap::from([(
                        "Cookie".to_string(),
                        "sid=removedIdentity7Qm2".to_string(),
                    )]),
                }],
                ..AuthzConfig::default()
            },
            ..AuthzSettings::default()
        };
        host.save_authz_settings(settings.clone()).await.unwrap();
        let handle =
            resolve_identities(&host.vault, &settings).unwrap()[0].headers["Cookie"].clone();
        let policy = policy::ScopePolicy::new(vec!["127.0.0.1:1".to_string()], vec![], true);
        let expands = || {
            let headers: domain::HeaderList = [("Cookie", handle.as_str())].into_iter().collect();
            host.vault
                .for_operator()
                .inject_http_request(
                    "operator",
                    "GET",
                    "http://127.0.0.1:1/",
                    &headers,
                    b"",
                    &policy,
                    None,
                    &protect::WrittenHandles::of("http://127.0.0.1:1/", &headers, b""),
                )
                .is_ok()
        };
        assert!(expands());
        host.save_authz_settings(AuthzSettings::default())
            .await
            .unwrap();
        assert!(!expands());
        tokio::task::spawn_blocking(move || drop(host))
            .await
            .unwrap();
        let _ = std::fs::remove_dir_all(&dir);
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
        assert!(host.authz.is_on());

        let loaded = host.load_authz().await;
        assert_eq!(loaded.settings, settings);
        assert_eq!(loaded.stored_roles, vec!["user_b"]);

        let resolved = resolve_identities(&host.vault, &loaded.settings).unwrap();
        assert_eq!(resolved.len(), 1);
        assert_eq!(resolved[0].name, "user_b");
        assert_eq!(
            resolved[0].headers.get("Authorization").cloned(),
            host.vault
                .role_header(AuthRole::UserB)
                .map(|(_, handle)| handle)
        );

        // Verify run_records filters 2xx proxied non-static GETs by default.
        let mk = |method: &str, path: &str, status: u16, tool: TrafficTool| TrafficRecord {
            request_body_missing: false,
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
            state: domain::TrafficState::Complete,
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

        // Chosen requests are checked whatever tool sent them; the options hold for them too,
        // and the tool says beforehand how many are left.
        let chosen: Vec<Picked> = host
            .store
            .list_site_exchanges()
            .unwrap()
            .into_iter()
            .map(|row| Picked {
                id: row.id,
                method: row.method,
                host: row.host,
            })
            .collect();
        for (hosts, limit, left) in [
            ("", "50", 4),
            ("", "3", 3),
            ("other.test:443", "50", 0),
            ("shop.test:443", "50", 4),
        ] {
            let state = State {
                only: chosen.clone(),
                limit_text: limit.into(),
                saved: AuthzSettings {
                    host_filter: hosts.into(),
                    ..AuthzSettings::default()
                },
                ..State::default()
            };
            let spec = AuthzRunSpec {
                traffic_ids: state.only_ids(),
                hosts: parse_hosts(hosts),
                limit: state.run_limit(),
            };
            let run = run_records(&host.store, &spec, &state.saved.config).unwrap();
            assert_eq!((run.len(), state.only_checked()), (left, left), "{hosts}");
        }

        host.set_authz_live(false).await.unwrap();
        assert!(!host.authz.is_on());

        tokio::task::spawn_blocking(move || drop(host))
            .await
            .unwrap();
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// An upstream that reports what each request carried.
    async fn upstream() -> (
        std::net::SocketAddr,
        tokio::sync::mpsc::UnboundedReceiver<String>,
    ) {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let (tx, wire) = tokio::sync::mpsc::unbounded_channel();
        tokio::spawn(async move {
            while let Ok((mut sock, _)) = listener.accept().await {
                let mut buf = vec![0_u8; 8192];
                let n = sock.read(&mut buf).await.unwrap_or(0);
                let request = String::from_utf8_lossy(&buf[..n]).into_owned();
                // Any login gets the owner's page; a request without one is refused.
                let response = if request.contains("Bearer ") {
                    let body = r#"{"owner":"ann.lee"}"#;
                    format!(
                        "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                        body.len()
                    )
                } else {
                    "HTTP/1.1 401 Unauthorized\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                        .to_string()
                };
                let _ = tx.send(request);
                let _ = sock.write_all(response.as_bytes()).await;
            }
        });
        (addr, wire)
    }

    /// The owner's browser: one request through the proxy at `proxy`.
    async fn browse(proxy: &str, target: std::net::SocketAddr, path: &str) {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let mut sock = tokio::net::TcpStream::connect(proxy).await.unwrap();
        let request = format!(
            "GET http://{target}{path} HTTP/1.1\r\nHost: {target}\r\nAuthorization: Bearer owner\r\nConnection: close\r\n\r\n"
        );
        sock.write_all(request.as_bytes()).await.unwrap();
        let mut response = Vec::new();
        sock.read_to_end(&mut response).await.unwrap();
        assert!(response.starts_with(b"HTTP/1.1 200"), "{response:?}");
    }

    async fn next(wire: &mut tokio::sync::mpsc::UnboundedReceiver<String>) -> String {
        tokio::time::timeout(std::time::Duration::from_secs(10), wire.recv())
            .await
            .expect("a request reaches the server")
            .unwrap()
    }

    fn live_settings() -> AuthzSettings {
        AuthzSettings {
            config: AuthzConfig {
                identities: vec![AuthzIdentity {
                    name: "bob".to_string(),
                    headers: BTreeMap::from([(
                        "Authorization".to_string(),
                        "Bearer resumedBob7Qm2".to_string(),
                    )]),
                }],
                test_unauthenticated: false,
                ..AuthzConfig::default()
            },
            vault_roles: vec!["user_b".to_string()],
            live: true,
            ..AuthzSettings::default()
        }
    }

    async fn close(host: Host) {
        // The host owns a runtime, which cannot be dropped from async code.
        tokio::task::spawn_blocking(move || drop(host))
            .await
            .unwrap();
    }

    async fn proxied(host: &Host, addr: std::net::SocketAddr) -> String {
        host.update_scope(vec![addr.to_string()], vec![], true)
            .await
            .unwrap();
        browser_proxy(host).await
    }

    /// The host's proxy on a port that is free now.
    async fn browser_proxy(host: &Host) -> String {
        let port = std::net::TcpListener::bind("127.0.0.1:0")
            .unwrap()
            .local_addr()
            .unwrap()
            .port();
        host.save_listener("127.0.0.1".to_string(), port)
            .await
            .unwrap();
        host.start_proxy().await.unwrap()
    }

    /// Nobody opens the pane: a workspace saved with live checks on checks what its proxy
    /// captures, until it is switched off, and a role whose secret did not survive the restart
    /// is expired instead of being sent without one.
    #[tokio::test(flavor = "multi_thread")]
    async fn a_reopened_workspace_with_live_checks_on_checks_what_the_proxy_captures() {
        let (addr, mut wire) = upstream().await;
        let dir = temp_workspace("resume");
        let host = open_host(&dir).await;
        host.save_authz_settings(live_settings()).await.unwrap();
        close(host).await;

        let host = open_host(&dir).await;
        assert!(host.authz.is_on());
        let mut notes = host.authz.subscribe();
        let proxy = proxied(&host, addr).await;
        browse(&proxy, addr, "/orders/1").await;
        assert!(next(&mut wire).await.contains("Bearer owner"));
        // The read is asked once without a login, then as bob.
        assert!(!next(&mut wire).await.contains("Bearer "));
        assert!(next(&mut wire).await.contains("Bearer resumedBob7Qm2"));
        let LiveNote::Checked(result) = notes.recv().await.unwrap() else {
            panic!("the exchange is checked");
        };
        let verdicts: Vec<_> = result
            .variants
            .iter()
            .map(|v| (v.identity.as_str(), v.verdict))
            .collect();
        assert_eq!(
            verdicts,
            [
                ("bob", AuthzVerdict::Bypassed),
                ("user_b", AuthzVerdict::Expired)
            ]
        );
        assert_eq!(load_results(&host.store), [*result]);

        // Switched off, only the browser's own request goes out, now and after a reopen.
        host.set_authz_live(false).await.unwrap();
        browse(&proxy, addr, "/orders/2").await;
        assert!(next(&mut wire).await.contains("Bearer owner"));
        assert!(
            tokio::time::timeout(std::time::Duration::from_millis(300), wire.recv())
                .await
                .is_err()
        );
        host.stop_proxy().await;
        close(host).await;
        let host = open_host(&dir).await;
        assert!(!host.authz.is_on());
        close(host).await;
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// With no scope declared the operator may browse anywhere, but nothing is replayed to it on
    /// its own: the identities' credentials would go to whatever host was visited.
    #[tokio::test(flavor = "multi_thread")]
    async fn live_checks_replay_only_to_a_declared_scope() {
        let (addr, mut wire) = upstream().await;
        let dir = temp_workspace("unscoped");
        let host = open_host(&dir).await;
        host.save_authz_settings(live_settings()).await.unwrap();
        let mut notes = host.authz.subscribe();
        let proxy = browser_proxy(&host).await;
        browse(&proxy, addr, "/orders/1").await;
        assert!(next(&mut wire).await.contains("Bearer owner"));
        let LiveNote::Warned(words) = notes.recv().await.unwrap() else {
            panic!("the operator is told why nothing is checked");
        };
        assert!(words.contains("scope"), "{words}");
        assert!(wire.try_recv().is_err());
        host.stop_proxy().await;
        close(host).await;
        let _ = std::fs::remove_dir_all(&dir);
    }

    type Held = (String, tokio::sync::oneshot::Sender<&'static str>);

    const OK: &str = "HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok";
    const REFUSES_TOKEN: &str = "HTTP/1.1 401 Unauthorized\r\nWWW-Authenticate: Bearer error=\"invalid_token\"\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";

    /// An upstream that reports each request and answers when the test says how.
    async fn held_upstream() -> (
        std::net::SocketAddr,
        tokio::sync::mpsc::UnboundedReceiver<Held>,
    ) {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let (tx, wire) = tokio::sync::mpsc::unbounded_channel();
        tokio::spawn(async move {
            while let Ok((mut sock, _)) = listener.accept().await {
                let tx = tx.clone();
                tokio::spawn(async move {
                    let mut buf = vec![0_u8; 8192];
                    let n = sock.read(&mut buf).await.unwrap_or(0);
                    let (reply, answer) = tokio::sync::oneshot::channel::<&'static str>();
                    let _ = tx.send((String::from_utf8_lossy(&buf[..n]).into_owned(), reply));
                    if let Ok(answer) = answer.await {
                        let _ = sock.write_all(answer.as_bytes()).await;
                    }
                });
            }
        });
        (addr, wire)
    }

    async fn held(wire: &mut tokio::sync::mpsc::UnboundedReceiver<Held>) -> Held {
        tokio::time::timeout(std::time::Duration::from_secs(10), wire.recv())
            .await
            .expect("a request reaches the server")
            .unwrap()
    }

    async fn quiet(wire: &mut tokio::sync::mpsc::UnboundedReceiver<Held>) {
        let more = tokio::time::timeout(std::time::Duration::from_millis(300), wire.recv()).await;
        assert!(more.is_err(), "{:?}", more.map(|m| m.map(|(r, _)| r)));
    }

    /// A workspace with `addr` in scope, these identities saved and no anonymous check.
    async fn checking(
        label: &str,
        addr: std::net::SocketAddr,
        identities: &[&str],
        live: bool,
    ) -> (PathBuf, Host, AuthzSettings) {
        let dir = temp_workspace(label);
        let host = open_host(&dir).await;
        host.update_scope(vec![addr.to_string()], vec![], true)
            .await
            .unwrap();
        let settings = AuthzSettings {
            config: AuthzConfig {
                identities: identities
                    .iter()
                    .map(|name| AuthzIdentity {
                        name: (*name).to_string(),
                        headers: BTreeMap::from([(
                            "Authorization".to_string(),
                            format!("Bearer {name}-token-7Qm2"),
                        )]),
                    })
                    .collect(),
                test_unauthenticated: false,
                ..AuthzConfig::default()
            },
            live,
            ..AuthzSettings::default()
        };
        host.save_authz_settings(settings.clone()).await.unwrap();
        (dir, host, settings)
    }

    fn exchange(host: &Host, addr: std::net::SocketAddr, path: &str, tool: TrafficTool) -> i64 {
        host.store
            .record_traffic(&TrafficRecord {
                timestamp_ms: 1,
                method: "GET".into(),
                host: addr.to_string(),
                path: path.into(),
                scheme: TrafficScheme::Http,
                status_code: 200,
                tool,
                ..TrafficRecord::default()
            })
            .unwrap()
    }

    fn captured(host: &Host, id: i64) {
        host.bus.publish_with_payload(
            domain::Actor::System,
            domain::EventKind::TrafficExchangeCaptured,
            "captured",
            serde_json::json!({ "traffic_id": id }),
        );
    }

    /// Check exchange `id` as a live check would, answering every replay with `answer`; how
    /// many were sent.
    async fn live_check(
        host: &Host,
        id: i64,
        wire: &mut tokio::sync::mpsc::UnboundedReceiver<Held>,
        answer: &'static str,
    ) -> usize {
        let checker = host.live_checker();
        let check =
            tokio::spawn(
                async move { checker.check(id, &AttackControl::default()).await.unwrap() },
            );
        let replies = tokio::spawn(async move { check.await.unwrap() });
        tokio::pin!(replies);
        let mut sent = 0;
        loop {
            tokio::select! {
                Some((_, reply)) = wire.recv() => {
                    sent += 1;
                    reply.send(answer).unwrap();
                }
                result = &mut replies => {
                    result.unwrap();
                    return sent;
                }
            }
        }
    }

    /// A refused identity is tried again after a Save that changed nothing, and by the next run.
    #[tokio::test(flavor = "multi_thread")]
    async fn a_refused_identity_is_retried_after_a_save_or_a_run() {
        let (addr, mut wire) = held_upstream().await;
        let (dir, host, settings) = checking("retry", addr, &["bob"], false).await;
        let id = exchange(&host, addr, "/orders/1", TrafficTool::Proxy);
        // Each check asks once as a visitor; the second request of the first is bob's.
        assert_eq!(live_check(&host, id, &mut wire, REFUSES_TOKEN).await, 2);
        assert_eq!(live_check(&host, id, &mut wire, OK).await, 1);
        host.save_authz_settings(settings).await.unwrap();
        assert_eq!(live_check(&host, id, &mut wire, REFUSES_TOKEN).await, 2);
        assert_eq!(live_check(&host, id, &mut wire, OK).await, 1);

        let run = tokio::spawn(host.run_authz_batch(
            AuthzRunSpec {
                traffic_ids: vec![id],
                ..AuthzRunSpec::default()
            },
            Arc::new(AttackControl::default()),
            None,
        ));
        let (visitor, reply) = held(&mut wire).await;
        assert!(!visitor.contains("bob-token"), "{visitor}");
        reply.send(OK).unwrap();
        let (bob, reply) = held(&mut wire).await;
        assert!(bob.contains("bob-token"), "{bob}");
        reply.send(OK).unwrap();
        assert_eq!(run.await.unwrap().unwrap().tested, 1);
        close(host).await;
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// Switching live checks off takes hold before anything is awaited, and ends the check that
    /// is running: its next identity is not sent.
    #[tokio::test(flavor = "multi_thread")]
    async fn switching_live_checks_off_stops_the_check_that_is_running() {
        let (addr, mut wire) = held_upstream().await;
        let (dir, host, _) = checking("stop", addr, &["bob", "carol"], true).await;
        captured(
            &host,
            exchange(&host, addr, "/orders/1", TrafficTool::Proxy),
        );
        let (_, visitor) = held(&mut wire).await;
        visitor.send(OK).unwrap();
        let (first, reply) = held(&mut wire).await;
        assert!(first.contains("bob-token"), "{first}");
        let off = host.set_authz_live(false);
        assert!(!host.authz.is_on());
        off.await.unwrap();
        reply.send(OK).unwrap();
        quiet(&mut wire).await;
        close(host).await;
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// What is never checked takes no place in the queue, however much of it there is.
    #[tokio::test(flavor = "multi_thread")]
    async fn other_traffic_does_not_crowd_proxied_requests_out_of_the_queue() {
        let (addr, mut wire) = held_upstream().await;
        let (dir, host, _) = checking("queue", addr, &["bob"], true).await;
        let mut notes = host.authz.subscribe();
        captured(
            &host,
            exchange(&host, addr, "/orders/1", TrafficTool::Proxy),
        );
        let (_, first) = held(&mut wire).await;
        let other = [
            exchange(&host, addr, "/orders/2", TrafficTool::Intruder),
            exchange(&host, addr, "/orders/3", TrafficTool::Authz),
            exchange(&host, addr, "/app.js", TrafficTool::Proxy),
        ];
        for id in other.iter().cycle().take(300) {
            captured(&host, *id);
        }
        captured(
            &host,
            exchange(&host, addr, "/orders/4", TrafficTool::Proxy),
        );
        // Let the follower take in all of it while the first check still waits.
        tokio::time::sleep(std::time::Duration::from_millis(500)).await;
        // Each check asks as a visitor, then as bob.
        first.send(OK).unwrap();
        held(&mut wire).await.1.send(OK).unwrap();
        for _ in 0..2 {
            let (next, reply) = held(&mut wire).await;
            assert!(next.contains("/orders/4"), "{next}");
            reply.send(OK).unwrap();
        }
        for _ in 0..2 {
            let note = tokio::time::timeout(std::time::Duration::from_secs(10), notes.recv())
                .await
                .unwrap()
                .unwrap();
            assert!(matches!(note, LiveNote::Checked(_)), "{note:?}");
        }
        close(host).await;
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// The process another one stops: a live check waiting for its answer, an Intruder attack
    /// in its retry sleeps, a command with a child of its own and a terminal job. Run only as
    /// the child of the test below.
    #[cfg(unix)]
    #[tokio::test(flavor = "multi_thread")]
    #[ignore = "started by the cross-process stop test"]
    async fn stop_test_child() {
        let Ok(spec) = std::env::var("PENTA_STOP_TEST") else {
            return;
        };
        let parts: Vec<&str> = spec.split('|').collect();
        let &[dir, held_addr, dead_addr] = parts.as_slice() else {
            panic!("{spec}");
        };
        let dir = PathBuf::from(dir);
        let held_addr: std::net::SocketAddr = held_addr.parse().unwrap();
        let host = open_host(&dir.join("workspace")).await;
        // Never accepted from, so the retest below waits for its control's answer.
        let silent = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let silent_addr = silent.local_addr().unwrap();
        host.update_scope(
            vec![
                held_addr.to_string(),
                dead_addr.to_string(),
                silent_addr.to_string(),
            ],
            vec![],
            true,
        )
        .await
        .unwrap();
        host.save_authz_settings(live_settings_for(&["bob", "carol"]))
            .await
            .unwrap();
        let endpoint = host::stop::serve(&dir.join("run"), "stop test child", |_| {})
            .await
            .unwrap();
        captured(
            &host,
            exchange(&host, held_addr, "/orders/1", TrafficTool::Proxy),
        );
        let attack = proxy::IntruderAttack {
            request: proxy::IntruderConfig {
                method: "GET".into(),
                url_template: format!("http://{dead_addr}/?q=\u{a7}x\u{a7}"),
                headers: domain::HeaderList::new(),
                body_template: String::new(),
                mode: proxy::IntruderMode::Sniper,
                payload_lists: vec![vec!["1".into(), "2".into()]],
                max_requests: 50,
                tags: false,
            },
            payload_sets: Vec::new(),
            grep: proxy::GrepSettings::default(),
            pool: proxy::ResourcePool {
                retries: 40,
                ..proxy::ResourcePool::default()
            },
            send_baseline: false,
        };
        let attack =
            host.runtime()
                .spawn(host.run_intruder(1, attack, std::sync::Arc::default(), None));
        let mut profile = policy::SandboxProfile::for_workspace(dir.clone(), None);
        profile.use_os_sandbox = false;
        profile.timeout_secs = 600;
        let script = format!(
            "sleep 600 & echo $! > '{}'; wait",
            dir.join("grandchild").display()
        );
        let command = host.runtime().spawn(async move {
            policy::run_sandboxed_command("/bin/sh", &["-c".to_string(), script], &profile).await
        });
        let mut config = pty::PtyConfig::for_workspace(dir.clone(), None);
        config.shell = Some(policy::ShellLaunch {
            program: PathBuf::from("/bin/sh"),
            args: Vec::new(),
        });
        let (terminal, mut output) =
            pty::PtySession::spawn(&config, domain::EventBus::new()).unwrap();
        tokio::spawn(async move { while output.recv().await.is_some() {} });
        let request = |which: &str| serde_json::json!({"method": "GET", "url": format!("http://{silent_addr}/?v={which}")});
        let check = serde_json::json!({
            "proof": {
                "attack": request("attack"),
                "control": request("control"),
                "oracle": {"type": "body_regex", "pattern": "HIT"},
            },
            "control_then": {"status": 200, "body": "ok"},
        });
        host.store
            .upsert_finding(
                &domain::store::FindingRecord {
                    id: "F-held".into(),
                    title: "IDOR".into(),
                    severity: "high".into(),
                    vuln_class: "idor".into(),
                    status: "verified".into(),
                    asset_id: None,
                    traffic_id: None,
                    summary: String::new(),
                    poc_script: None,
                    created_at_ms: 1,
                },
                domain::VerdictSource::Scan,
            )
            .unwrap();
        host.store
            .set_finding_retest_check("F-held", &check.to_string(), 1)
            .unwrap();
        let retest = host.runtime().spawn(host.findings_retest("F-held".into()));
        terminal.io().write_input(b"sleep 599\n").unwrap();
        until(|| terminal.io().shell_in_foreground() == Some(false)).await;
        std::fs::write(dir.join("ready"), "").unwrap();

        // Each of these ends only because of the stop.
        let attack = attack.await.unwrap();
        assert!(attack.stopped, "{attack:?}");
        let retested = retest.await.unwrap();
        assert!(
            retested.is_err(),
            "the retest was not stopped: {retested:?}"
        );
        assert!(matches!(
            command.await.unwrap(),
            Err(policy::SandboxError::Stopped(_))
        ));
        assert!(!host.authz.is_on());
        until(|| terminal.io().shell_in_foreground() == Some(true)).await;
        endpoint.finish().await;
        drop(terminal);
        close(host).await;
    }

    #[cfg(unix)]
    async fn until(done: impl Fn() -> bool) {
        for _ in 0..1000 {
            if done() {
                return;
            }
            tokio::time::sleep(std::time::Duration::from_millis(20)).await;
        }
        panic!("it never happened");
    }

    /// `penta-cli stop` from another process: every kind of work ends, the answer names it, no
    /// request leaves afterwards, and the live checks stay off when the workspace reopens.
    #[cfg(unix)]
    #[tokio::test(flavor = "multi_thread")]
    async fn a_stop_from_another_process_ends_attack_live_check_and_children() {
        use std::sync::Arc;
        let (held_addr, mut wire) = held_upstream().await;
        // Hangs up on every request, so the attack keeps retrying.
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let dead_addr = listener.local_addr().unwrap();
        let hits = Arc::new(AtomicU64::new(0));
        let counted = Arc::clone(&hits);
        tokio::spawn(async move {
            while listener.accept().await.is_ok() {
                counted.fetch_add(1, Ordering::SeqCst);
            }
        });
        let dir = temp_workspace("cross-stop");
        std::fs::create_dir_all(dir.join("workspace")).unwrap();
        let mut child = tokio::process::Command::new(std::env::current_exe().unwrap())
            .args([
                "--exact",
                "panes::authz::tests::stop_test_child",
                "--ignored",
                "--nocapture",
            ])
            .env(
                "PENTA_STOP_TEST",
                format!("{}|{held_addr}|{dead_addr}", dir.display()),
            )
            // The shells it runs write their history here, not in the developer's home.
            .env("HOME", &dir)
            .kill_on_drop(true)
            .spawn()
            .unwrap();
        let (_, reply) = held(&mut wire).await;
        until(|| dir.join("ready").exists() && hits.load(Ordering::SeqCst) > 0).await;
        let grandchild = std::fs::read_to_string(dir.join("grandchild")).unwrap();

        let answers = host::stop::stop_processes(&dir.join("run")).await;

        let at_answer = hits.load(Ordering::SeqCst);
        let [answer] = answers.as_slice() else {
            panic!("{answers:?}");
        };
        assert!(answer.answered, "{answer:?}");
        assert_eq!(answer.running, Vec::<String>::new(), "{answer:?}");
        for what in [
            "1 Intruder attack",
            "1 authorization check",
            "1 sandboxed command",
            "1 terminal command",
            "1 retest",
        ] {
            assert!(
                answer.stopped.iter().any(|s| s == what),
                "{what}: {answer:?}"
            );
        }
        // The answer the live check waited for comes now; its next identity is not sent.
        let _ = reply.send(OK);
        quiet(&mut wire).await;
        tokio::time::sleep(std::time::Duration::from_secs(1)).await;
        assert_eq!(hits.load(Ordering::SeqCst), at_answer);
        let alive = std::process::Command::new("kill")
            .args(["-0", grandchild.trim()])
            .stderr(std::process::Stdio::null())
            .status()
            .unwrap()
            .success();
        assert!(!alive, "the grandchild outlived the stop");
        assert!(child.wait().await.unwrap().success());
        let host = open_host(&dir.join("workspace")).await;
        assert!(!host.authz.is_on());
        assert!(!saved_live(&host.store));
        close(host).await;
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// A group send and a race waiting on their first answer: each counts once, and neither
    /// sends again.
    #[tokio::test(flavor = "multi_thread")]
    async fn a_stop_ends_a_group_send_and_a_race() {
        if !crate::alone::alone().unwrap() {
            return;
        }
        let (addr, mut wire) = held_upstream().await;
        let dir = temp_workspace("stop-group");
        let host = open_host(&dir).await;
        host.update_scope(vec![addr.to_string()], vec![], true)
            .await
            .unwrap();
        let request = |path: &str| proxy::ReplayRequest {
            method: "GET".into(),
            url: format!("http://{addr}{path}"),
            headers: domain::HeaderList::new(),
            body: Vec::new(),
        };
        let grouped = |path: &str| proxy::group_send::GroupRequest {
            request: request(path),
            redirect: proxy::replay::RedirectMode::Never,
            redirect_cookies: false,
        };
        let group = host.runtime().spawn(host.send_group(
            vec![grouped("/one"), grouped("/two"), grouped("/three")],
            proxy::group_send::GroupSendMode::SeparateConnections,
        ));
        let (first, _group_reply) = held(&mut wire).await;
        assert!(first.contains("/one"), "{first}");
        let race = host
            .runtime()
            .spawn(host.race(vec![request("/race"), request("/race")], false));
        let _race_replies = (held(&mut wire).await, held(&mut wire).await);

        let answer = host::stop::stop_here("test").await;

        assert_eq!(answer.stopped, ["2 replay"], "{answer:?}");
        assert_eq!(answer.running, Vec::<String>::new(), "{answer:?}");
        assert!(group.await.unwrap().is_err());
        assert!(race.await.unwrap().is_err());
        quiet(&mut wire).await;
        close(host).await;
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// Ends itself the way the window does. Run only as the child of the test below.
    #[cfg(unix)]
    #[tokio::test]
    #[ignore = "started by a_signal_that_ends_the_window_takes_its_children"]
    async fn signal_test_child() {
        let Ok(dir) = std::env::var("PENTA_SIGNAL_TEST_DIR") else {
            return;
        };
        let dir = PathBuf::from(dir);
        crate::end_on_signals(crate::shell::system_proxy::SystemProxy::detached()).unwrap();
        let mut profile = policy::SandboxProfile::for_workspace(dir.clone(), None);
        profile.use_os_sandbox = false;
        profile.timeout_secs = 600;
        let script = format!(
            "sleep 600 & echo $! > '{}'; wait",
            dir.join("grandchild").display()
        );
        let _ =
            policy::run_sandboxed_command("/bin/sh", &["-c".to_string(), script], &profile).await;
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn a_signal_that_ends_the_window_takes_its_children() {
        let dir = temp_workspace("window-signal");
        std::fs::create_dir_all(&dir).unwrap();
        let mut child = tokio::process::Command::new(std::env::current_exe().unwrap())
            .args([
                "--exact",
                "panes::authz::tests::signal_test_child",
                "--ignored",
            ])
            .env("PENTA_SIGNAL_TEST_DIR", &dir)
            .stdout(std::process::Stdio::null())
            .kill_on_drop(true)
            .spawn()
            .unwrap();
        let written = dir.join("grandchild");
        until(|| std::fs::read_to_string(&written).is_ok_and(|pid| pid.ends_with('\n'))).await;
        let grandchild = std::fs::read_to_string(&written).unwrap();
        let kill = |args: [&str; 2]| {
            std::process::Command::new("kill")
                .args(args)
                .stderr(std::process::Stdio::null())
                .status()
                .unwrap()
                .success()
        };

        assert!(kill(["-TERM", &child.id().unwrap().to_string()]));
        child.wait().await.unwrap();

        until(|| !kill(["-0", grandchild.trim()])).await;
        let _ = std::fs::remove_dir_all(&dir);
    }

    fn live_settings_for(identities: &[&str]) -> AuthzSettings {
        AuthzSettings {
            config: AuthzConfig {
                identities: identities
                    .iter()
                    .map(|name| AuthzIdentity {
                        name: (*name).to_string(),
                        headers: BTreeMap::from([(
                            "Authorization".to_string(),
                            format!("Bearer {name}-token-7Qm2"),
                        )]),
                    })
                    .collect(),
                test_unauthenticated: false,
                ..AuthzConfig::default()
            },
            live: true,
            ..AuthzSettings::default()
        }
    }

    #[test]
    fn a_public_answer_and_no_answer_have_their_own_verdict() {
        let variant = |identity: &str, status, verdict| AuthzVariant {
            identity: identity.to_string(),
            status,
            length: 0,
            similarity: 0.0,
            verdict,
            traffic_id: Some(2),
            note: Some("anyone gets it".to_string()),
        };
        let results = [AuthzResult {
            original_traffic_id: Some(1),
            method: "GET".to_string(),
            url: "https://a.test/".to_string(),
            original_status: 200,
            original_length: 1,
            checked_at_ms: 1,
            unrecorded: None,
            variants: vec![
                variant("bob", 200, AuthzVerdict::Public),
                variant("carol", 0, AuthzVerdict::NoAnswer),
            ],
        }];
        let rows = build_matrix_rows(&results, &[]);
        let counts = count_verdicts(&rows);
        assert_eq!((counts.public, counts.no_answer, counts.error), (1, 1, 0));
        assert_eq!(rows[0].error_detail.as_deref(), Some("anyone gets it"));
        assert_eq!(
            filter_and_sort_rows(&rows, VerdictFilter::NoAnswer, "", AuthzSort::Newest)[0].identity,
            "carol"
        );
    }

    /// Settings and results written before accounts and the new verdicts existed.
    #[test]
    fn settings_and_results_of_an_earlier_version_load() {
        let store = WorkspaceStore::open_in_memory().unwrap();
        let settings = r#"{"config":{"identities":[{"name":"bob","headers":{"Cookie":"sid=b"}}],
            "testUnauthenticated":true,"sessionHeaders":[],"enforcedMarkers":[],
            "similarityThreshold":0.9,"includeUnsafeMethods":false,"roleHosts":{}},
            "vaultRoles":["user_b"],"live":true}"#;
        store
            .set_kv(domain::AUTHZ_SETTINGS_KEY, settings, 1)
            .unwrap();
        let results = r#"[{"originalTrafficId":1,"method":"GET","url":"https://a.test/",
            "originalStatus":200,"originalLength":1,"checkedAtMs":1,"variants":[
            {"identity":"bob","status":403,"length":1,"similarity":0.1,"verdict":"enforced",
            "trafficId":2}]}]"#;
        store.set_kv(RESULTS_KV, results, 1).unwrap();

        let loaded = load_settings(&store);
        assert_eq!(loaded.config.identities[0].name, "bob");
        assert!(loaded.live && loaded.config.accounts.is_empty());
        let rows = build_matrix_rows(&load_results(&store), &[]);
        assert_eq!(rows.len(), 1, "the stored result was not read");
        assert_eq!(rows[0].verdict, MatrixVerdict::Enforced);
    }

    #[test]
    fn what_is_typed_about_an_account_is_saved_under_its_name() {
        let mut form = AuthzForm::default();
        form.identities.push(IdentityDraft {
            name: "bob".to_string(),
            token_text: "Bearer b".to_string(),
            values_text: "bob@acme.test\n\n INV-7 ".to_string(),
            check_page: " https://a.test/me ".to_string(),
            ..IdentityDraft::default()
        });
        form.original_values_text = "ann@acme.test".to_string();
        form.role_accounts.insert(
            "user_a".to_string(),
            AccountDraft {
                values_text: "INV-1".to_string(),
                check_page: String::new(),
            },
        );
        let settings = form.to_settings().unwrap();
        assert_eq!(
            settings.config.accounts["bob"].values,
            ["bob@acme.test", "INV-7"]
        );
        assert_eq!(
            settings.config.accounts["bob"].check_url.as_deref(),
            Some("https://a.test/me")
        );
        assert_eq!(settings.config.accounts["user_a"].values, ["INV-1"]);
        assert_eq!(settings.config.original_values, ["ann@acme.test"]);
        assert_eq!(
            AuthzForm::from_settings(&settings).to_settings().unwrap(),
            settings
        );

        form.identities[0].check_page = "/me".to_string();
        let errors = form.to_settings().unwrap_err();
        assert_eq!(errors[0].field, FormField::IdentityCheckPage(0));
    }

    #[test]
    fn what_is_typed_about_an_account_follows_a_rename_and_goes_with_it() {
        let mut form = AuthzForm::default();
        form.identities.push(IdentityDraft {
            name: "bob".to_string(),
            token_text: "Bearer b".to_string(),
            values_text: "INV-7".to_string(),
            ..IdentityDraft::default()
        });
        form = AuthzForm::from_settings(&form.to_settings().unwrap());
        form.identities[0].name = "carol".to_string();
        let accounts = form.to_settings().unwrap().config.accounts;
        assert_eq!(accounts.keys().collect::<Vec<_>>(), ["carol"]);
        assert_eq!(accounts["carol"].values, ["INV-7"]);

        form.identities.clear();
        assert!(form.to_settings().unwrap().config.accounts.is_empty());
    }

    #[test]
    fn an_expired_identity_reads_as_expired_and_keeps_its_column() {
        let variant = AuthzVariant {
            identity: "bob".to_string(),
            status: 0,
            length: 0,
            similarity: 0.0,
            verdict: AuthzVerdict::Expired,
            traffic_id: None,
            note: Some("its token has expired".to_string()),
        };
        let results = [AuthzResult {
            original_traffic_id: Some(1),
            method: "GET".to_string(),
            url: "https://a.test/".to_string(),
            original_status: 200,
            original_length: 1,
            checked_at_ms: 1,
            unrecorded: None,
            variants: vec![variant],
        }];
        let rows = build_matrix_rows(&results, &[]);
        assert_eq!(rows[0].verdict, MatrixVerdict::Expired);
        assert_eq!(
            rows[0].error_detail.as_deref(),
            Some("its token has expired")
        );
        assert_eq!(count_verdicts(&rows).expired, 1);
        assert_eq!(
            filter_and_sort_rows(&rows, VerdictFilter::Expired, "", AuthzSort::Newest).len(),
            1
        );
    }

    #[test]
    fn the_token_field_wins_and_colours_and_tokens_round_trip() {
        let mut form = AuthzForm::from_settings(&AuthzSettings::default());
        form.identities.push(IdentityDraft {
            name: "Bob".to_string(),
            headers_text: "Authorization: Bearer old\nX-Tenant: 4".to_string(),
            token_text: "Bearer new".to_string(),
            color: Some("green".to_string()),
            ..IdentityDraft::default()
        });
        form.identities.push(IdentityDraft {
            name: "Eve".to_string(),
            headers_text: "authorization: Bearer typed".to_string(),
            color: Some("not-a-colour".to_string()),
            ..IdentityDraft::default()
        });
        let settings = form.to_settings().unwrap();
        let bob = &settings.config.identities[0];
        assert_eq!(bob.headers.get("Authorization").unwrap(), "Bearer new");
        assert_eq!(bob.headers.len(), 2);
        // A typed Authorization line becomes the token when the field is empty.
        let eve = &settings.config.identities[1];
        assert_eq!(eve.headers.get("Authorization").unwrap(), "Bearer typed");
        // Only a colour of the palette is kept.
        assert_eq!(settings.colors.len(), 1);
        assert_eq!(
            settings.colors.get("bob").map(String::as_str),
            Some("green")
        );

        let back = AuthzForm::from_settings(&settings);
        assert_eq!(back.identities[0].token_text, "Bearer new");
        assert_eq!(back.identities[0].headers_text, "X-Tenant: 4");
        assert_eq!(back.identities[0].color.as_deref(), Some("green"));
        assert_eq!(back.identities[1].token_text, "Bearer typed");
        assert_eq!(back.identities[1].color, None);
    }
}
