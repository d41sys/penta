//! Extensions pane: workspace Luau scripts run over captured HTTP messages, custom YAML
//! passive/active audit templates with live validation, offline passive check runs over
//! saved history, and the interactive Active Check Bench.

use std::collections::BTreeSet;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex as StdMutex};
use std::time::Instant;

use penta_core::store::{TrafficPage, TrafficQueryFilter, TrafficSort};
use penta_core::{AuditTemplateRecord, BlobStore, HeaderList, TrafficRecord, WorkspaceStore};
use penta_plugins::run_luau_http_hook;
use penta_proxy::active::{AuditRequest, CustomCheckTestReport, test_custom_check};
use penta_proxy::intruder::{AttackContext, AttackControl};
use penta_proxy::templates::{AuditTemplate, sample_active_template_yaml};
use penta_proxy::{
    decode_body_for_text, evaluate_yaml_template, parse_yaml_template, sample_audit_template_yaml,
};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use weft::kit::{CodeEditor, MenuOption, Switch, SwitchSize, Tone};
use weft::{Act, Align, Builtin, Cursor, Cx, El, TextAlign, col, el, row};

use crate::App;
use crate::host::{Host, now_ms, record_url};
use crate::http_text::parse_request;
use crate::panes::Pane;
use crate::ui::{self, FadeScroll, Item, Kind, Size, Tokens, form, grid, space, text as role};

mod plugins;

pub(crate) use plugins::{confirm_exit, confirm_switch, license_tone, license_warning};

/// Stop every running plugin job and wait (bounded) until each process group is killed and
/// each container stopped. Called before the workspace's host and runtime are dropped:
/// closing the window, quitting, switching workspace. Returns (and logs) the jobs that had
/// not stopped in time; their leftover containers are removed when Penta next starts.
pub(crate) fn stop_running_jobs(st: &State) -> Vec<String> {
    let left = plugins::stop_running_jobs(&st.plugins, plugins::JOB_TEARDOWN_WAIT);
    if !left.is_empty() {
        eprintln!(
            "penta-weft: still stopping after {} s, abandoned: {}",
            plugins::JOB_TEARDOWN_WAIT.as_secs(),
            left.join(", ")
        );
    }
    left
}

const SCRIPTS_KV: &str = "extensibility_scripts";
const CHECK_RESULTS_KV: &str = "extensibility_check_results";
pub const MAX_SCRIPTS: usize = 200;
pub const MAX_SCRIPT_BYTES: usize = 64 * 1024;
const MAX_CHECK_EXCHANGES: usize = 20_000;
const MAX_STORED_MATCHES: usize = 5_000;
const CHECK_PAGE: usize = 200;
const HISTORY_PICKER_LIMIT: usize = 50;

const SAMPLE_LUAU_SCRIPT: &str = r#"-- Inspect a captured HTTP message in the sandboxed Luau runtime.
-- Return any JSON-serializable table, string, number, or boolean.
function run(msg)
    return {
        url = msg.url,
        method = msg.method,
        status = msg.statusCode,
        responseBytes = #(msg.responseBody or ""),
    }
end
"#;

const DEFAULT_BENCH_RAW: &str = "GET /?q=test HTTP/1.1\nHost: 127.0.0.1:3000\nAccept: */*\n\n";

static KV_WRITE_LOCK: StdMutex<()> = StdMutex::new(());

fn kv_lock() -> std::sync::MutexGuard<'static, ()> {
    KV_WRITE_LOCK
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
}

// ---- Persisted extension models -----------------------------------------------------------

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ScriptRecord {
    pub id: String,
    pub name: String,
    pub source: String,
    pub updated_at_ms: i64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CheckMatch {
    pub run_id: u64,
    pub template_id: String,
    pub template_name: String,
    pub severity: String,
    pub traffic_id: i64,
    pub method: String,
    pub host: String,
    pub path: String,
    pub status_code: u16,
    pub evidence: String,
}

#[derive(Debug, Clone)]
pub struct ScriptRunOutput {
    pub output_pretty: String,
    pub duration_ms: u64,
    pub failed: bool,
}

#[derive(Debug, Clone)]
pub struct CheckRunOutcome {
    pub done: usize,
    pub matched: usize,
    pub stopped: bool,
}

#[derive(Debug, Clone)]
pub struct HistoryChoice {
    pub label: String,
    pub raw_request: String,
    pub origin: String,
    pub message_json: Value,
}

// ---- Pure storage & domain logic ---------------------------------------------------------

pub fn load_scripts(store: &WorkspaceStore) -> Result<Vec<ScriptRecord>, String> {
    match store.get_kv(SCRIPTS_KV).map_err(|e| e.to_string())? {
        Some(raw) => serde_json::from_str(&raw).map_err(|e| e.to_string()),
        None => Ok(Vec::new()),
    }
}

fn save_scripts_raw(store: &WorkspaceStore, scripts: &[ScriptRecord]) -> Result<(), String> {
    let raw = serde_json::to_string(scripts).map_err(|e| e.to_string())?;
    store
        .set_kv(SCRIPTS_KV, &raw, now_ms())
        .map_err(|e| e.to_string())
}

/// Create a script (`id = None`) or replace an existing one; enforces 200-script & 64 KiB caps.
pub fn upsert_script(
    store: &WorkspaceStore,
    id: Option<String>,
    name: &str,
    source: String,
) -> Result<ScriptRecord, String> {
    let name = name.trim();
    if name.is_empty() {
        return Err("Enter a script name.".to_string());
    }
    if source.len() > MAX_SCRIPT_BYTES {
        return Err(format!(
            "Scripts are limited to {} KiB.",
            MAX_SCRIPT_BYTES / 1024
        ));
    }
    let _guard = kv_lock();
    let mut scripts = load_scripts(store)?;
    let now = now_ms();
    let record = match id.and_then(|target_id| scripts.iter_mut().find(|s| s.id == target_id)) {
        Some(existing) => {
            existing.name = name.to_string();
            existing.source = source;
            existing.updated_at_ms = now;
            existing.clone()
        }
        None => {
            if scripts.len() >= MAX_SCRIPTS {
                return Err(format!("The library holds at most {MAX_SCRIPTS} scripts."));
            }
            let mut seq = now;
            while scripts.iter().any(|s| s.id == format!("script-{seq}")) {
                seq += 1;
            }
            let rec = ScriptRecord {
                id: format!("script-{seq}"),
                name: name.to_string(),
                source,
                updated_at_ms: now,
            };
            scripts.push(rec.clone());
            rec
        }
    };
    save_scripts_raw(store, &scripts)?;
    Ok(record)
}

pub fn delete_script(store: &WorkspaceStore, id: &str) -> Result<bool, String> {
    let _guard = kv_lock();
    let mut scripts = load_scripts(store)?;
    let before = scripts.len();
    scripts.retain(|s| s.id != id);
    if scripts.len() == before {
        return Ok(false);
    }
    save_scripts_raw(store, &scripts)?;
    Ok(true)
}

pub fn load_check_matches(store: &WorkspaceStore) -> Vec<CheckMatch> {
    store
        .get_kv(CHECK_RESULTS_KV)
        .ok()
        .flatten()
        .and_then(|raw| serde_json::from_str(&raw).ok())
        .unwrap_or_default()
}

pub fn save_check_matches(store: &WorkspaceStore, matches: &[CheckMatch]) -> Result<(), String> {
    let raw = serde_json::to_string(matches).map_err(|e| e.to_string())?;
    store
        .set_kv(CHECK_RESULTS_KV, &raw, now_ms())
        .map_err(|e| e.to_string())
}

pub fn append_check_matches(
    store: &WorkspaceStore,
    new: &[CheckMatch],
) -> Result<Vec<CheckMatch>, String> {
    let _guard = kv_lock();
    let mut all = load_check_matches(store);
    all.extend_from_slice(new);
    let excess = all.len().saturating_sub(MAX_STORED_MATCHES);
    if excess > 0 {
        all.drain(..excess);
    }
    save_check_matches(store, &all)?;
    Ok(all)
}

pub fn clear_check_matches(store: &WorkspaceStore) -> Result<usize, String> {
    let _guard = kv_lock();
    let existing = load_check_matches(store);
    let count = existing.len();
    save_check_matches(store, &[])?;
    Ok(count)
}

/// Evaluate passive YAML templates offline over stored workspace traffic (newest first).
pub fn evaluate_history_offline(
    store: &WorkspaceStore,
    blobs: &BlobStore,
    templates: &[AuditTemplate],
    hosts: &[String],
    limit: usize,
    run_id: u64,
    cancel: &AtomicBool,
) -> Result<(Vec<CheckMatch>, usize, bool), String> {
    let filter = TrafficQueryFilter {
        hosts: (!hosts.is_empty()).then(|| hosts.to_vec()),
        hide_without_response: true,
        ..TrafficQueryFilter::default()
    };
    let cap = limit.clamp(1, MAX_CHECK_EXCHANGES);
    let mut matches = Vec::new();
    let mut done = 0_usize;
    let mut total = cap;
    let mut offset = 0_u64;

    while done < total {
        let page = store
            .query_traffic(
                &filter,
                TrafficSort::default(),
                TrafficPage {
                    offset,
                    limit: CHECK_PAGE.min(total - done),
                },
            )
            .map_err(|e| e.to_string())?;
        total = total.min(usize::try_from(page.total).unwrap_or(usize::MAX));
        if page.rows.is_empty() {
            break;
        }
        offset += page.rows.len() as u64;
        for row in page.rows {
            if cancel.load(Ordering::Relaxed) {
                return Ok((matches, done, true));
            }
            let rec = row.record;
            let resp_headers =
                HeaderList::from_json(&rec.response_headers_json).unwrap_or_default();
            let raw_body = rec
                .response_blob_hash
                .as_deref()
                .and_then(|h| blobs.get(h).ok())
                .unwrap_or_default();
            let body_text = decode_body_for_text(
                resp_headers.get_joined("content-encoding").as_deref(),
                &raw_body,
            );
            for tpl in templates {
                let eval = evaluate_yaml_template(tpl, rec.status_code, &resp_headers, &body_text)?;
                if eval.matched {
                    matches.push(CheckMatch {
                        run_id,
                        template_id: tpl.id.clone(),
                        template_name: tpl.name.clone(),
                        severity: tpl.severity.clone(),
                        traffic_id: rec.id,
                        method: rec.method.clone(),
                        host: rec.host.clone(),
                        path: rec.path.clone(),
                        status_code: rec.status_code,
                        evidence: eval.evidence,
                    });
                }
            }
            done += 1;
        }
    }
    Ok((matches, done, false))
}

/// Parse raw HTTP text + optional target origin into an `AuditRequest` for Active Check Bench.
pub fn build_audit_request(raw: &str, target_origin: &str) -> Result<AuditRequest, String> {
    let parsed = parse_request(raw)?;
    let url = if parsed.target.starts_with("http://") || parsed.target.starts_with("https://") {
        parsed.target.clone()
    } else {
        let origin = target_origin.trim().trim_end_matches('/');
        let base = if !origin.is_empty() {
            if origin.starts_with("http://") || origin.starts_with("https://") {
                origin.to_string()
            } else {
                format!("http://{origin}")
            }
        } else {
            let host = parsed
                .headers
                .get("host")
                .map(str::trim)
                .filter(|h| !h.is_empty())
                .ok_or_else(|| {
                    "Enter a Target origin or include a Host header in the raw request.".to_string()
                })?;
            let scheme = if host.ends_with(":443") {
                "https"
            } else {
                "http"
            };
            format!("{scheme}://{host}")
        };
        let path = if parsed.target.starts_with('/') {
            parsed.target.clone()
        } else {
            format!("/{}", parsed.target)
        };
        format!("{base}{path}")
    };

    Ok(AuditRequest {
        method: parsed.method,
        url,
        headers: parsed.headers,
        body: parsed.body,
    })
}

fn history_choice_from_record(blobs: &BlobStore, rec: TrafficRecord) -> HistoryChoice {
    let url = record_url(&rec);
    let req_headers = HeaderList::from_json(&rec.request_headers_json).unwrap_or_default();
    let resp_headers = HeaderList::from_json(&rec.response_headers_json).unwrap_or_default();
    let req_raw = rec
        .request_blob_hash
        .as_deref()
        .and_then(|h| blobs.get(h).ok())
        .unwrap_or_default();
    let resp_raw = rec
        .response_blob_hash
        .as_deref()
        .and_then(|h| blobs.get(h).ok())
        .unwrap_or_default();
    let req_body = decode_body_for_text(
        req_headers.get_joined("content-encoding").as_deref(),
        &req_raw,
    );
    let resp_body = decode_body_for_text(
        resp_headers.get_joined("content-encoding").as_deref(),
        &resp_raw,
    );

    let version = if rec.http_version.is_empty() {
        "HTTP/1.1"
    } else {
        rec.http_version.as_str()
    };
    let path = if rec.path.is_empty() {
        "/"
    } else {
        rec.path.as_str()
    };
    let mut raw_lines = vec![format!("{} {path} {version}", rec.method)];
    if !req_headers.contains("host") {
        raw_lines.push(format!("Host: {}", rec.host));
    }
    for (k, v) in req_headers.iter() {
        raw_lines.push(format!("{k}: {v}"));
    }
    let raw_request = format!("{}\n\n{req_body}", raw_lines.join("\n"));

    let scheme = if url.starts_with("https://") {
        "https"
    } else {
        "http"
    };
    let origin = format!("{scheme}://{}", rec.host);
    let req_hdr_map: serde_json::Map<String, Value> = req_headers
        .iter()
        .map(|(k, v)| (k.to_string(), Value::String(v.to_string())))
        .collect();
    let resp_hdr_map: serde_json::Map<String, Value> = resp_headers
        .iter()
        .map(|(k, v)| (k.to_string(), Value::String(v.to_string())))
        .collect();

    let message_json = json!({
        "id": rec.id,
        "url": url,
        "method": rec.method,
        "host": rec.host,
        "path": rec.path,
        "statusCode": rec.status_code,
        "headers": req_hdr_map,
        "requestHeaders": req_hdr_map,
        "responseHeaders": resp_hdr_map,
        "body": resp_body,
        "requestBody": req_body,
        "responseBody": resp_body,
    });

    let label = format!(
        "#{} {} {}{} ({})",
        rec.id, rec.method, rec.host, rec.path, rec.status_code
    );
    HistoryChoice {
        label,
        raw_request,
        origin,
        message_json,
    }
}

fn sample_script_message() -> Value {
    json!({
        "id": 0,
        "url": "http://127.0.0.1:3000/api/invoices/101",
        "method": "GET",
        "host": "127.0.0.1:3000",
        "path": "/api/invoices/101",
        "statusCode": 200,
        "headers": { "Accept": "application/json" },
        "requestHeaders": { "Accept": "application/json" },
        "responseHeaders": { "Content-Type": "application/json" },
        "body": "{\"id\":101,\"owner\":\"alice\",\"amount\":42}",
        "requestBody": "",
        "responseBody": "{\"id\":101,\"owner\":\"alice\",\"amount\":42}",
    })
}

fn severity_tone(severity: &str) -> Tone {
    match severity.trim().to_ascii_lowercase().as_str() {
        "critical" | "high" => Tone::Danger,
        "medium" => Tone::Warning,
        "low" => Tone::Accent,
        _ => Tone::Neutral,
    }
}

// ---- Sub-tabs & state --------------------------------------------------------------------

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum ExtensionsTab {
    #[default]
    Installed,
    Store,
    LuauScripts,
    YamlTemplates,
    CheckRuns,
    ActiveCheckBench,
    Runs,
}

impl ExtensionsTab {
    const LABELS: [&'static str; 7] = [
        "Installed",
        "Store",
        "Scripts",
        "Checks",
        "Check runs",
        "Check bench",
        "Runs",
    ];

    fn index(self) -> usize {
        match self {
            Self::Installed => 0,
            Self::Store => 1,
            Self::LuauScripts => 2,
            Self::YamlTemplates => 3,
            Self::CheckRuns => 4,
            Self::ActiveCheckBench => 5,
            Self::Runs => 6,
        }
    }

    fn from_index(idx: usize) -> Self {
        match idx {
            1 => Self::Store,
            2 => Self::LuauScripts,
            3 => Self::YamlTemplates,
            4 => Self::CheckRuns,
            5 => Self::ActiveCheckBench,
            6 => Self::Runs,
            _ => Self::Installed,
        }
    }
}

/// An installed extension: a saved Luau script, a saved YAML check or a workspace plugin, by id.
#[derive(Debug, Clone, PartialEq, Eq)]
enum Installed {
    Script(String),
    Check(String),
    Plugin(String),
}

/// What the Installed detail shows under the table.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum InstalledView {
    Details,
    Output,
    Errors,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum OpenMenu {
    ScriptHistory,
    BenchTemplate,
    BenchHistory,
}

pub struct State {
    tab: ExtensionsTab,
    open_menu: Option<OpenMenu>,
    loaded: bool,

    // Shared recent History choices
    history_choices: Vec<HistoryChoice>,

    // Installed
    installed_query: String,
    installed_sel: Option<Installed>,
    installed_view: InstalledView,

    // Store: the plugin registry Penta ships
    store_plugins: Vec<super::tools::LoadedPlugin>,
    store_query: String,
    store_sel: Option<String>,

    // Luau Scripts
    scripts: Vec<ScriptRecord>,
    selected_script_id: Option<String>,
    script_name: String,
    script_entry: String,
    script_source: String,
    script_history_idx: usize, // 0 = Sample message, 1.. = history_choices[i-1]
    script_running: bool,
    script_output: Option<ScriptRunOutput>,

    // YAML Templates
    templates: Vec<AuditTemplateRecord>,
    selected_template_id: Option<String>,
    yaml_draft: String,
    yaml_enabled: bool,
    yaml_validation: Result<AuditTemplate, String>,

    // Check Runs
    hosts: Vec<String>,
    chosen_hosts: BTreeSet<String>,
    chosen_templates: BTreeSet<String>,
    check_limit_text: String,
    check_running: bool,
    check_cancel: Option<Arc<AtomicBool>>,
    last_run_outcome: Option<CheckRunOutcome>,
    check_matches: Vec<CheckMatch>,
    /// The match (index into `check_matches`) whose evidence shows under the table.
    match_sel: Option<usize>,

    // Active Check Bench
    bench_yaml: String,
    bench_origin: String,
    bench_raw_request: String,
    bench_extra_headers: String,
    bench_busy: bool,
    bench_error: Option<String>,
    bench_report: Option<CustomCheckTestReport>,
    splits: ui::Splits,

    // Workspace plugins, their jobs and dialogs
    plugins: plugins::Plugins,
}

impl Default for State {
    fn default() -> Self {
        let initial_yaml = sample_audit_template_yaml().to_string();
        let yaml_validation = parse_yaml_template(&initial_yaml);
        let bench_yaml = sample_active_template_yaml().to_string();
        Self {
            tab: ExtensionsTab::Installed,
            open_menu: None,
            loaded: false,
            history_choices: Vec::new(),

            installed_query: String::new(),
            installed_sel: None,
            installed_view: InstalledView::Details,

            store_plugins: Vec::new(),
            store_query: String::new(),
            store_sel: None,

            scripts: Vec::new(),
            selected_script_id: None,
            script_name: "Inspect Message".to_string(),
            script_entry: "run".to_string(),
            script_source: SAMPLE_LUAU_SCRIPT.to_string(),
            script_history_idx: 0,
            script_running: false,
            script_output: None,

            templates: Vec::new(),
            selected_template_id: None,
            yaml_draft: initial_yaml,
            yaml_enabled: true,
            yaml_validation,

            hosts: Vec::new(),
            chosen_hosts: BTreeSet::new(),
            chosen_templates: BTreeSet::new(),
            check_limit_text: "1000".to_string(),
            check_running: false,
            check_cancel: None,
            last_run_outcome: None,
            check_matches: Vec::new(),
            match_sel: None,

            bench_yaml,
            bench_origin: "http://127.0.0.1:3000".to_string(),
            bench_raw_request: DEFAULT_BENCH_RAW.to_string(),
            bench_extra_headers: String::new(),
            bench_busy: false,
            bench_error: None,
            bench_report: None,
            splits: ui::Splits::default(),
            plugins: plugins::Plugins::default(),
        }
    }
}

impl State {
    /// Show the installed plugin `id` in the Installed table.
    fn installed_select_plugin(&mut self, id: &str) {
        self.installed_sel = Some(Installed::Plugin(id.to_string()));
        self.installed_view = InstalledView::Details;
        self.installed_query.clear();
    }

    fn select_script(&mut self, rec: Option<&ScriptRecord>) {
        match rec {
            Some(s) => {
                self.selected_script_id = Some(s.id.clone());
                self.script_name = s.name.clone();
                self.script_source = s.source.clone();
            }
            None => {
                self.selected_script_id = None;
                self.script_name = "New Script".to_string();
                self.script_source = SAMPLE_LUAU_SCRIPT.to_string();
            }
        }
        self.script_output = None;
    }

    fn set_yaml_draft(&mut self, next: String) {
        self.yaml_validation = parse_yaml_template(&next);
        self.yaml_draft = next;
    }

    fn select_template(&mut self, rec: &AuditTemplateRecord) {
        self.selected_template_id = Some(rec.id.clone());
        self.yaml_enabled = rec.enabled;
        self.set_yaml_draft(rec.yaml_text.clone());
    }

    fn active_templates(&self) -> Vec<&AuditTemplateRecord> {
        self.templates
            .iter()
            .filter(|t| {
                parse_yaml_template(&t.yaml_text)
                    .ok()
                    .is_some_and(|parsed| parsed.active.is_some())
            })
            .collect()
    }

    fn passive_templates(&self) -> Vec<&AuditTemplateRecord> {
        self.templates
            .iter()
            .filter(|t| {
                parse_yaml_template(&t.yaml_text)
                    .ok()
                    .is_some_and(|parsed| parsed.active.is_none())
            })
            .collect()
    }

    fn selected_script_message(&self) -> Value {
        if let Some(idx) = self.script_history_idx.checked_sub(1)
            && let Some(choice) = self.history_choices.get(idx)
        {
            return choice.message_json.clone();
        }
        sample_script_message()
    }
}

// ---- Lifecycle & async actions -----------------------------------------------------------

pub fn opened(app: &mut App, _act: &mut Act) {
    if !app.extensions.loaded {
        app.extensions.loaded = true;
    }
    refresh_workspace_data(app);
}

fn refresh_workspace_data(app: &mut App) {
    let Some(host) = app.host.clone() else {
        return;
    };
    plugins::refresh(app);
    let store = host.store.clone();
    let blobs = host.blobs.clone();
    app.spawn(
        async move {
            tokio::task::spawn_blocking(move || {
                // A store read that fails is reported, not drawn as an empty list.
                let mut errors = Vec::new();
                let scripts = or_report(&mut errors, "Luau scripts", load_scripts(&store));
                let templates = or_report(
                    &mut errors,
                    "YAML templates",
                    store.list_audit_templates().map_err(|e| e.to_string()),
                );
                let mut hosts = or_report(
                    &mut errors,
                    "Traffic hosts",
                    store.list_traffic_hosts().map_err(|e| e.to_string()),
                );
                hosts.sort();
                let matches = load_check_matches(&store);
                let history_rows = store
                    .query_traffic(
                        &TrafficQueryFilter::default(),
                        TrafficSort::default(),
                        TrafficPage {
                            offset: 0,
                            limit: HISTORY_PICKER_LIMIT,
                        },
                    )
                    .map(|p| {
                        p.rows
                            .into_iter()
                            .map(|r| history_choice_from_record(&blobs, r.record))
                            .collect::<Vec<_>>()
                    })
                    .map_err(|e| e.to_string());
                let history_rows = or_report(&mut errors, "HTTP history", history_rows);
                let (_, store_plugins) = super::tools::load_registry_plugins(
                    super::tools::resolve_registry_path().as_deref(),
                );
                (
                    scripts,
                    templates,
                    hosts,
                    matches,
                    history_rows,
                    store_plugins,
                    errors,
                )
            })
            .await
            .map_err(|e| e.to_string())
        },
        |app, _, res| match res {
            Ok((scripts, templates, hosts, matches, history_rows, store_plugins, errors)) => {
                for err in errors {
                    app.toast(Tone::Danger, format!("Failed to load {err}"));
                }
                app.extensions.store_plugins = store_plugins;
                app.extensions.scripts = scripts;
                app.extensions.templates = templates;
                app.extensions.hosts = hosts;
                app.extensions.check_matches = matches;
                app.extensions.history_choices = history_rows;
                if app.extensions.chosen_templates.is_empty() {
                    let passive_ids: Vec<String> = app
                        .extensions
                        .passive_templates()
                        .into_iter()
                        .filter(|t| t.enabled)
                        .map(|t| t.id.clone())
                        .collect();
                    for id in passive_ids {
                        app.extensions.chosen_templates.insert(id);
                    }
                }
                if app.extensions.script_history_idx > app.extensions.history_choices.len() {
                    app.extensions.script_history_idx = 0;
                }
            }
            Err(err) => {
                app.toast(Tone::Danger, format!("Failed to load Extensions: {err}"));
            }
        },
    );
}

/// The list a store read returned, or an empty one with the failure recorded in `errors`.
fn or_report<T>(errors: &mut Vec<String>, what: &str, res: Result<Vec<T>, String>) -> Vec<T> {
    res.unwrap_or_else(|e| {
        errors.push(format!("{what}: {e}"));
        Vec::new()
    })
}

// ---- Luau Script actions -----------------------------------------------------------------

fn save_script_action(app: &mut App, as_copy: bool) {
    let Some(host) = app.host.clone() else {
        app.toast(Tone::Danger, "Workspace is not open.");
        return;
    };
    let id = if as_copy {
        None
    } else {
        app.extensions.selected_script_id.clone()
    };
    let name = if as_copy {
        format!("{} copy", app.extensions.script_name.trim())
    } else {
        app.extensions.script_name.clone()
    };
    let source = app.extensions.script_source.clone();
    let store = host.store.clone();
    app.spawn(
        async move {
            tokio::task::spawn_blocking(move || {
                let saved = upsert_script(&store, id, &name, source)?;
                let all = load_scripts(&store)?;
                Ok::<(ScriptRecord, Vec<ScriptRecord>), String>((saved, all))
            })
            .await
            .map_err(|e| e.to_string())?
        },
        |app, _, res| match res {
            Ok((saved, all)) => {
                app.extensions.scripts = all;
                app.extensions.select_script(Some(&saved));
                app.toast(Tone::Success, format!("Saved script \"{}\".", saved.name));
            }
            Err(err) => {
                app.toast(Tone::Danger, err);
            }
        },
    );
}

fn delete_script_action(app: &mut App) {
    let Some(host) = app.host.clone() else {
        return;
    };
    let Some(id) = app.extensions.selected_script_id.clone() else {
        return;
    };
    let store = host.store.clone();
    app.spawn(
        async move {
            tokio::task::spawn_blocking(move || {
                delete_script(&store, &id)?;
                load_scripts(&store)
            })
            .await
            .map_err(|e| e.to_string())?
        },
        |app, _, res| match res {
            Ok(all) => {
                app.extensions.scripts = all;
                app.extensions.select_script(None);
                app.toast(Tone::Neutral, "Deleted script.");
            }
            Err(err) => {
                app.toast(Tone::Danger, format!("Failed to delete script: {err}"));
            }
        },
    );
}

fn run_script_action(app: &mut App) {
    if app.extensions.script_running {
        return;
    }
    let source = app.extensions.script_source.clone();
    let entry = {
        let trimmed = app.extensions.script_entry.trim();
        if trimmed.is_empty() {
            "run".to_string()
        } else {
            trimmed.to_string()
        }
    };
    let message = app.extensions.selected_script_message();

    app.extensions.script_running = true;
    app.spawn(
        async move {
            tokio::task::spawn_blocking(move || {
                let started = Instant::now();
                let res = run_luau_http_hook(&source, &entry, &message);
                let duration_ms = u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX);
                match res {
                    Ok(val) => {
                        let pretty = match val {
                            Value::String(s) => s,
                            other => serde_json::to_string_pretty(&other)
                                .unwrap_or_else(|_| other.to_string()),
                        };
                        ScriptRunOutput {
                            output_pretty: pretty,
                            duration_ms,
                            failed: false,
                        }
                    }
                    Err(err) => ScriptRunOutput {
                        output_pretty: err.to_string(),
                        duration_ms,
                        failed: true,
                    },
                }
            })
            .await
            .unwrap_or_else(|e| ScriptRunOutput {
                output_pretty: format!("Script runner failed: {e}"),
                duration_ms: 0,
                failed: true,
            })
        },
        |app, _, output| {
            app.extensions.script_running = false;
            app.extensions.script_output = Some(output);
        },
    );
}

// ---- YAML Template actions ---------------------------------------------------------------

fn save_yaml_template_action(app: &mut App) {
    let Some(host) = app.host.clone() else {
        app.toast(Tone::Danger, "Workspace is not open.");
        return;
    };
    let yaml_text = app.extensions.yaml_draft.clone();
    let parsed = match parse_yaml_template(&yaml_text) {
        Ok(tpl) => tpl,
        Err(err) => {
            app.extensions.yaml_validation = Err(err.clone());
            app.toast(Tone::Danger, format!("Invalid YAML template: {err}"));
            return;
        }
    };
    let rec = AuditTemplateRecord {
        id: parsed.id.clone(),
        name: parsed.name.clone(),
        severity: parsed.severity.clone(),
        enabled: app.extensions.yaml_enabled,
        yaml_text,
        updated_at_ms: now_ms(),
    };
    let store = host.store.clone();
    app.spawn(
        async move {
            tokio::task::spawn_blocking(move || {
                store
                    .upsert_audit_template(&rec)
                    .map_err(|e| e.to_string())?;
                let list = store.list_audit_templates().map_err(|e| e.to_string())?;
                Ok::<(AuditTemplateRecord, Vec<AuditTemplateRecord>), String>((rec, list))
            })
            .await
            .map_err(|e| e.to_string())?
        },
        |app, _, res| match res {
            Ok((saved, list)) => {
                app.extensions.templates = list;
                app.extensions.selected_template_id = Some(saved.id.clone());
                if parse_yaml_template(&saved.yaml_text)
                    .ok()
                    .is_some_and(|t| t.active.is_none())
                    && saved.enabled
                {
                    app.extensions.chosen_templates.insert(saved.id);
                }
                app.toast(Tone::Success, format!("Saved template \"{}\".", saved.name));
            }
            Err(err) => {
                app.toast(Tone::Danger, format!("Failed to save template: {err}"));
            }
        },
    );
}

/// Turns a saved check on or off and stores it; Check runs offers only the ones that are on.
fn set_template_enabled_action(app: &mut App, id: &str, enabled: bool) {
    let Some(host) = app.host.clone() else {
        return;
    };
    let Some(mut rec) = app
        .extensions
        .templates
        .iter()
        .find(|t| t.id == id)
        .cloned()
    else {
        return;
    };
    rec.enabled = enabled;
    rec.updated_at_ms = now_ms();
    let store = host.store.clone();
    app.spawn(
        async move {
            tokio::task::spawn_blocking(move || {
                store
                    .upsert_audit_template(&rec)
                    .map_err(|e| e.to_string())?;
                let list = store.list_audit_templates().map_err(|e| e.to_string())?;
                Ok::<(AuditTemplateRecord, Vec<AuditTemplateRecord>), String>((rec, list))
            })
            .await
            .map_err(|e| e.to_string())?
        },
        |app, _, res| match res {
            Ok((saved, list)) => {
                app.extensions.templates = list;
                if !saved.enabled {
                    app.extensions.chosen_templates.remove(&saved.id);
                }
                if app.extensions.selected_template_id.as_deref() == Some(saved.id.as_str()) {
                    app.extensions.yaml_enabled = saved.enabled;
                }
            }
            Err(err) => {
                app.toast(Tone::Danger, format!("Failed to save the check: {err}"));
            }
        },
    );
}

fn delete_yaml_template_action(app: &mut App, id: String) {
    let Some(host) = app.host.clone() else {
        return;
    };
    let store = host.store.clone();
    let del_id = id.clone();
    app.spawn(
        async move {
            tokio::task::spawn_blocking(move || {
                store
                    .delete_audit_template(&id)
                    .map_err(|e| e.to_string())?;
                store.list_audit_templates().map_err(|e| e.to_string())
            })
            .await
            .map_err(|e| e.to_string())?
        },
        move |app, _, res| match res {
            Ok(list) => {
                app.extensions.templates = list;
                app.extensions.chosen_templates.remove(&del_id);
                if app.extensions.selected_template_id.as_deref() == Some(del_id.as_str()) {
                    app.extensions.selected_template_id = None;
                }
                app.toast(Tone::Neutral, "Deleted YAML template.");
            }
            Err(err) => {
                app.toast(Tone::Danger, format!("Failed to delete template: {err}"));
            }
        },
    );
}

// ---- Check Run actions -------------------------------------------------------------------

fn start_check_run_action(app: &mut App) {
    let Some(host) = app.host.clone() else {
        app.toast(Tone::Danger, "Workspace is not open.");
        return;
    };
    if app.extensions.check_running {
        return;
    }
    let selected_ids: BTreeSet<String> = app.extensions.chosen_templates.clone();
    if selected_ids.is_empty() {
        app.toast(Tone::Warning, "Select at least one passive YAML template.");
        return;
    }
    let mut parsed_passive = Vec::new();
    for tpl_rec in &app.extensions.templates {
        if selected_ids.contains(&tpl_rec.id) {
            match parse_yaml_template(&tpl_rec.yaml_text) {
                Ok(parsed) if parsed.active.is_none() => parsed_passive.push(parsed),
                Ok(_) => {}
                Err(err) => {
                    app.toast(
                        Tone::Danger,
                        format!("Template '{}' parse error: {err}", tpl_rec.name),
                    );
                    return;
                }
            }
        }
    }
    if parsed_passive.is_empty() {
        app.toast(
            Tone::Warning,
            "Selected templates are active checks; select at least one passive template for offline runs.",
        );
        return;
    }

    let limit = app
        .extensions
        .check_limit_text
        .trim()
        .parse::<usize>()
        .unwrap_or(1000)
        .clamp(1, MAX_CHECK_EXCHANGES);
    let hosts: Vec<String> = app.extensions.chosen_hosts.iter().cloned().collect();
    let run_id = u64::try_from(now_ms()).unwrap_or(1);
    let cancel = Arc::new(AtomicBool::new(false));
    app.extensions.check_running = true;
    app.extensions.check_cancel = Some(Arc::clone(&cancel));

    let store = host.store.clone();
    let blobs = host.blobs.clone();
    app.spawn(
        async move {
            tokio::task::spawn_blocking(move || {
                let (new_matches, done, stopped) = evaluate_history_offline(
                    &store,
                    &blobs,
                    &parsed_passive,
                    &hosts,
                    limit,
                    run_id,
                    &cancel,
                )?;
                let matched_count = new_matches.len();
                let all_matches = append_check_matches(&store, &new_matches)?;
                Ok::<(CheckRunOutcome, Vec<CheckMatch>), String>((
                    CheckRunOutcome {
                        done,
                        matched: matched_count,
                        stopped,
                    },
                    all_matches,
                ))
            })
            .await
            .map_err(|e| e.to_string())?
        },
        |app, _, res| {
            app.extensions.check_running = false;
            app.extensions.check_cancel = None;
            match res {
                Ok((outcome, all_matches)) => {
                    let msg = if outcome.stopped {
                        format!(
                            "Check run stopped after {} exchanges ({} matches).",
                            outcome.done, outcome.matched
                        )
                    } else {
                        format!(
                            "Checked {} exchanges — {} match(es).",
                            outcome.done, outcome.matched
                        )
                    };
                    app.extensions.last_run_outcome = Some(outcome);
                    app.extensions.check_matches = all_matches;
                    app.toast(Tone::Success, msg);
                }
                Err(err) => {
                    app.toast(Tone::Danger, format!("Check run failed: {err}"));
                }
            }
        },
    );
}

fn stop_check_run_action(app: &mut App) {
    if let Some(ref cancel) = app.extensions.check_cancel {
        cancel.store(true, Ordering::Relaxed);
    }
}

fn clear_check_results_action(app: &mut App) {
    let Some(host) = app.host.clone() else {
        return;
    };
    let store = host.store.clone();
    app.spawn(
        async move {
            tokio::task::spawn_blocking(move || clear_check_matches(&store))
                .await
                .map_err(|e| e.to_string())?
        },
        |app, _, res| match res {
            Ok(removed) => {
                app.extensions.check_matches.clear();
                app.extensions.last_run_outcome = None;
                app.toast(
                    Tone::Neutral,
                    format!("Cleared {removed} stored check match(es)."),
                );
            }
            Err(err) => {
                app.toast(Tone::Danger, format!("Failed to clear results: {err}"));
            }
        },
    );
}

// ---- Active Check Bench actions ----------------------------------------------------------

fn run_active_bench_action(app: &mut App) {
    let Some(host) = app.host.clone() else {
        app.toast(Tone::Danger, "Workspace is not open.");
        return;
    };
    if app.extensions.bench_busy {
        return;
    }
    let tpl = match parse_yaml_template(&app.extensions.bench_yaml) {
        Ok(t) => t,
        Err(err) => {
            app.extensions.bench_error = Some(format!("Invalid active YAML template: {err}"));
            return;
        }
    };
    if tpl.active.is_none() {
        app.extensions.bench_error = Some(
            "Template has no `active:` section. Load an active sample or pick an active template."
                .to_string(),
        );
        return;
    }
    let audit_req = match build_audit_request(
        &app.extensions.bench_raw_request,
        &app.extensions.bench_origin,
    ) {
        Ok(r) => r,
        Err(err) => {
            app.extensions.bench_error = Some(err);
            return;
        }
    };
    let extra_headers: Vec<String> = app
        .extensions
        .bench_extra_headers
        .split(',')
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .collect();

    app.extensions.bench_busy = true;
    app.extensions.bench_error = None;
    app.extensions.bench_report = None;

    app.spawn(
        async move { run_active_bench_on_host(host, tpl, audit_req, extra_headers).await },
        |app, _, res| {
            app.extensions.bench_busy = false;
            match res {
                Ok(report) => {
                    let msg = format!(
                        "Bench finished: {} request(s), {} issue(s).",
                        report.requests_sent,
                        report.issues.len()
                    );
                    app.extensions.bench_report = Some(report);
                    app.toast(Tone::Success, msg);
                }
                Err(err) => {
                    app.extensions.bench_error = Some(err.clone());
                    app.toast(Tone::Danger, format!("Active bench failed: {err}"));
                }
            }
        },
    );
}

async fn run_active_bench_on_host(
    host: Arc<Host>,
    tpl: AuditTemplate,
    req: AuditRequest,
    extra_headers: Vec<String>,
) -> Result<CustomCheckTestReport, String> {
    let policy = host.scope.lock().await.for_operator();
    let pacer = host.pacer.lock().await.clone();
    let ctx = AttackContext {
        policy: &policy,
        pacer: &pacer,
        store: &host.store,
        blobs: Some(&host.blobs),
        bus: Some(&host.bus),
    };
    let report =
        test_custom_check(&tpl, &req, &extra_headers, ctx, &AttackControl::default()).await;
    match report.error {
        Some(err) => Err(err),
        None => Ok(report),
    }
}

// ---- View --------------------------------------------------------------------------------

/// The header's sub-tabs (`panes::subtabs`).
pub fn subtabs(app: &App) -> Vec<super::SubTab> {
    super::sections(
        "extensions-subtab",
        ExtensionsTab::LABELS,
        app.extensions.tab.index(),
    )
}

/// The header's sub-tab at `index` was chosen.
pub fn select_section(app: &mut App, index: usize) {
    app.extensions.tab = ExtensionsTab::from_index(index);
    app.extensions.open_menu = None;
}

/// Show plugin `id` in Extensions: its Installed row when it is installed, else its Store entry.
pub fn show_plugin(app: &mut App, act: &mut Act, id: &str) {
    app.open_pane(act, Pane::Extensions);
    if app
        .extensions
        .plugins
        .installed()
        .iter()
        .any(|p| p.manifest.id == id)
    {
        app.extensions.installed_select_plugin(id);
        app.extensions.tab = ExtensionsTab::Installed;
    } else {
        app.extensions.store_sel = Some(id.to_string());
        app.extensions.store_query.clear();
        app.extensions.tab = ExtensionsTab::Store;
    }
}

/// Opens the Scripts section on a new, unsaved script.
fn new_script(app: &mut App) {
    app.extensions.select_script(None);
    app.extensions.tab = ExtensionsTab::LuauScripts;
}

/// Opens the Checks section on the passive sample, unsaved.
fn new_check(app: &mut App) {
    app.extensions.selected_template_id = None;
    app.extensions.yaml_enabled = true;
    app.extensions
        .set_yaml_draft(sample_audit_template_yaml().to_string());
    app.extensions.tab = ExtensionsTab::YamlTemplates;
}

/// The island header's actions (`panes::header_actions`): the section's primary actions.
pub fn header_actions(app: &App, cx: &Cx) -> Vec<El<App>> {
    let st = &app.extensions;
    let refresh = || {
        ui::chrome_button("extensions-refresh", "Refresh", Builtin::Refresh)
            .on_press(|app: &mut App, _| refresh_workspace_data(app))
            .build(cx)
            .tooltip("Reload extensions from the workspace")
    };
    let new_script_btn = || {
        ui::chrome_button("extensions-script-new", "New script", Builtin::Plus)
            .on_press(|app: &mut App, _| new_script(app))
            .build(cx)
            .tooltip("New Luau script")
    };
    match st.tab {
        ExtensionsTab::Installed => vec![
            refresh(),
            new_script_btn(),
            ui::chrome_button("extensions-tpl-new", "New check", Builtin::ListChecks)
                .on_press(|app: &mut App, _| new_check(app))
                .build(cx)
                .tooltip("New YAML check"),
        ],
        ExtensionsTab::Store => vec![
            refresh(),
            ui::chrome_button("extensions-store-git", "Add from Git URL", Builtin::Plus)
                .disabled(app.host.is_none())
                .on_press(|app: &mut App, _| plugins::open_add_git(app))
                .build(cx)
                .tooltip("Install a plugin or skill from a Git repository"),
        ],
        ExtensionsTab::Runs => vec![refresh()],
        ExtensionsTab::LuauScripts => vec![
            new_script_btn(),
            ui::chrome_button("extensions-script-run", "Run script", Builtin::Play)
                .disabled(st.script_running)
                .on_press(|app: &mut App, _| run_script_action(app))
                .build(cx)
                .tooltip(if st.script_running {
                    "Running…"
                } else {
                    "Run on the chosen message"
                }),
            ui::chrome_button("extensions-script-save", "Save script", Builtin::Check)
                .disabled(st.script_name.trim().is_empty())
                .on_press(|app: &mut App, _| save_script_action(app, false))
                .build(cx)
                .tooltip("Save script"),
        ],
        ExtensionsTab::YamlTemplates => vec![
            ui::chrome_button("extensions-tpl-new", "New check", Builtin::Plus)
                .on_press(|app: &mut App, _| new_check(app))
                .build(cx)
                .tooltip("New check from the passive sample"),
            ui::chrome_button("extensions-tpl-save", "Save check", Builtin::Check)
                .disabled(st.yaml_validation.is_err())
                .on_press(|app: &mut App, _| save_yaml_template_action(app))
                .build(cx)
                .tooltip("Save check"),
        ],
        ExtensionsTab::CheckRuns => {
            let run = if st.check_running {
                ui::chrome_button("extensions-run-stop", "Stop run", Builtin::Stop)
                    .on_press(|app: &mut App, _| stop_check_run_action(app))
                    .build(cx)
                    .tooltip("Stop run")
            } else {
                ui::chrome_button("extensions-run-start", "Run over History", Builtin::Play)
                    .disabled(st.chosen_templates.is_empty())
                    .on_press(|app: &mut App, _| start_check_run_action(app))
                    .build(cx)
                    .tooltip("Run the chosen checks over History")
            };
            vec![
                run,
                ui::chrome_button("extensions-runs-clear", "Clear results", Builtin::Trash)
                    .disabled(st.check_matches.is_empty())
                    .on_press(|app: &mut App, _| clear_check_results_action(app))
                    .build(cx)
                    .tooltip("Clear results"),
            ]
        }
        ExtensionsTab::ActiveCheckBench => vec![
            ui::chrome_button("extensions-bench-run", "Run bench", Builtin::Play)
                .disabled(st.bench_busy || app.host.is_none())
                .on_press(|app: &mut App, _| run_active_bench_action(app))
                .build(cx)
                .tooltip(if st.bench_busy {
                    "Running…"
                } else {
                    "Send the check's probes to the target"
                }),
        ],
    }
}

pub fn view(app: &App, cx: &Cx) -> El<App> {
    let width = app.pane_width(cx, Pane::Extensions).max(320.0);
    let size = Size::of(width);
    let body = match app.extensions.tab {
        ExtensionsTab::Installed => view_installed(app, cx, width, size),
        ExtensionsTab::Store => view_store(app, cx, width, size),
        ExtensionsTab::LuauScripts => view_luau_scripts(app, cx, width, size),
        ExtensionsTab::YamlTemplates => view_yaml_templates(app, cx, width, size),
        ExtensionsTab::CheckRuns => view_check_runs(app, cx, width, size),
        ExtensionsTab::ActiveCheckBench => view_active_bench(app, cx, width, size),
        ExtensionsTab::Runs => plugins::view_runs(app, cx, width, size),
    };
    col()
        .key("extensions-root")
        .w_full()
        .h_full()
        .child(body)
        .children(plugins::view_dialog(app, cx))
}

/// A region's one-line note on the inset.
fn note_line(cx: &Cx, key: &str, words: impl Into<String>, color: weft::Color) -> El<App> {
    let t = cx.theme();
    let tk = Tokens::of(t);
    row()
        .key(key)
        .w_full()
        .pad_xy(tk.inset, tk.block)
        .child(role::body(t, words).color(color).min_w(0.0).grow(1.0))
}

/// The first letter in capitals: stored severities are lower case.
fn capitalized(s: &str) -> String {
    let mut chars = s.chars();
    chars.next().map_or_else(String::new, |c| {
        c.to_uppercase().collect::<String>() + chars.as_str()
    })
}

/// A Unix millisecond time as a UTC date and minute; nothing for a record never saved.
fn stamp(ms: i64) -> String {
    if ms <= 0 {
        "—".to_string()
    } else {
        super::protect::timeline_stamp(ms)
    }
}

/// A search field for a section toolbar.
fn search_field(
    cx: &Cx,
    key: &str,
    words: &str,
    value: &str,
    set: fn(&mut State, String),
) -> El<App> {
    ui::field(cx, key, words, value)
        .placeholder(words)
        .on_change(move |app: &mut App, _, v| set(&mut app.extensions, v))
        .build(cx)
}

// ---- Installed ---------------------------------------------------------------------------

/// One row of the Installed table.
struct InstalledRow {
    id: Installed,
    name: String,
    kind: &'static str,
    enabled: Option<bool>,
    error: Option<String>,
    updated_at_ms: i64,
    size: usize,
    severity: Option<String>,
}

fn installed_rows(st: &State) -> Vec<InstalledRow> {
    let q = st.installed_query.trim().to_ascii_lowercase();
    let scripts = st.scripts.iter().map(|s| InstalledRow {
        id: Installed::Script(s.id.clone()),
        name: s.name.clone(),
        kind: "Luau script",
        enabled: None,
        error: None,
        updated_at_ms: s.updated_at_ms,
        size: s.source.len(),
        severity: None,
    });
    let checks = st.templates.iter().map(|t| {
        let parsed = parse_yaml_template(&t.yaml_text);
        InstalledRow {
            id: Installed::Check(t.id.clone()),
            name: t.name.clone(),
            kind: match &parsed {
                Ok(p) if p.active.is_some() => "Active check",
                _ => "Passive check",
            },
            enabled: Some(t.enabled),
            error: parsed.err(),
            updated_at_ms: t.updated_at_ms,
            size: t.yaml_text.len(),
            severity: Some(t.severity.clone()),
        }
    });
    let plugins = st.plugins.installed().iter().map(|p| {
        let m = &p.manifest;
        InstalledRow {
            id: Installed::Plugin(m.id.clone()),
            name: m.name.clone(),
            kind: match m.runtime.tier {
                0 => "Tier 0 probe",
                1 => "Tier 1 binary",
                2 => "Tier 2 container",
                _ if m.actions.is_empty() => "Skill",
                _ => "Tier 3 tool",
            },
            enabled: None,
            error: None,
            updated_at_ms: 0,
            size: 0,
            severity: None,
        }
    });
    let broken = st.plugins.broken.iter().map(|(dir, err)| InstalledRow {
        id: Installed::Plugin(dir.clone()),
        name: dir.clone(),
        kind: "Plugin",
        enabled: None,
        error: Some(err.clone()),
        updated_at_ms: 0,
        size: 0,
        severity: None,
    });
    scripts
        .chain(checks)
        .chain(plugins)
        .chain(broken)
        .filter(|r| {
            q.is_empty()
                || r.name.to_ascii_lowercase().contains(&q)
                || r.kind.to_ascii_lowercase().contains(&q)
        })
        .collect()
}

fn view_installed(app: &App, cx: &Cx, width: f32, size: Size) -> El<App> {
    let t = cx.theme();
    let tk = Tokens::of(t);
    let st = &app.extensions;
    let ink = grid::Ink::of(t);
    let rows_data = installed_rows(st);
    let total = st.scripts.len()
        + st.templates.len()
        + st.plugins.installed().len()
        + st.plugins.broken.len();

    let search_w = if size == Size::Compact { 180.0 } else { 260.0 };
    let count = format!("{} of {total}", rows_data.len());
    let bar = ui::toolbar("extensions-installed-toolbar", width)
        .start(Item::new(
            search_field(
                cx,
                "extensions-installed-search",
                "Search extensions",
                &st.installed_query,
                |s, v| s.installed_query = v,
            )
            .w(search_w),
            search_w,
        ))
        .end(
            Item::new(
                role::label(t, count.clone()),
                ui::text_w(tk.text.label.size, &count),
            )
            .fold_info(1, count),
        )
        .build(app, cx);

    let (on_w, type_w, status_w, upd_w) = (72.0, 120.0, 88.0, 160.0);
    let wide = size == Size::Wide;
    let mut fixed = vec![on_w, type_w, status_w];
    if wide {
        fixed.push(upd_w);
    }
    let mut cols: Vec<super::workflows::Column> = vec![
        ("Enabled", on_w, false),
        ("Type", type_w, false),
        ("Name", super::workflows::flex_w(width, &fixed), false),
        ("Status", status_w, false),
    ];
    if wide {
        cols.push(("Updated", upd_w, true));
    }

    let selected = st
        .installed_sel
        .as_ref()
        .filter(|sel| rows_data.iter().any(|r| &r.id == *sel))
        .cloned()
        .or_else(|| rows_data.first().map(|r| r.id.clone()));

    let mut rows = col()
        .key("extensions-installed-list")
        .w_full()
        .grow(1.0)
        .h(0.0)
        .fade_scroll_y(cx, "extensions-installed-scroll", ui::Surface::Island);
    if let plugins::Load::Failed(err) = &st.plugins.list {
        rows = rows.child(ui::error_line(
            cx,
            "extensions-installed-plugins-error",
            format!("Plugins could not be read: {err}"),
            |app: &mut App, _| plugins::refresh(app),
        ));
    }
    if total == 0 && matches!(st.plugins.list, plugins::Load::Loading) && app.host.is_some() {
        rows = rows.child(ui::loading_state(
            cx,
            "extensions-installed-loading",
            "Reading installed extensions…",
        ));
    } else if total == 0 {
        rows = rows.child(ui::empty_state(
            cx,
            "extensions-installed-empty",
            "No extensions yet",
            Some("Install a plugin from the Store, or write a Luau script or a YAML check."),
            Some(
                ui::button(
                    cx,
                    "extensions-installed-new",
                    "Open the Store",
                    Kind::Quiet,
                )
                .icon(Builtin::Plus)
                .on_press(|app: &mut App, _| app.extensions.tab = ExtensionsTab::Store)
                .build(cx),
            ),
        ));
    } else if rows_data.is_empty() {
        rows = rows.child(ui::empty_state(
            cx,
            "extensions-installed-none",
            "No extensions match",
            Some("Clear the search to list every extension."),
            Some(
                ui::button(
                    cx,
                    "extensions-installed-clear",
                    "Clear search",
                    Kind::Quiet,
                )
                .on_press(|app: &mut App, _| app.extensions.installed_query.clear())
                .build(cx),
            ),
        ));
    }
    for r in &rows_data {
        let key_id = match &r.id {
            Installed::Script(id) => format!("script-{id}"),
            Installed::Check(id) => format!("check-{id}"),
            Installed::Plugin(id) => format!("plugin-{id}"),
        };
        let enabled_cell = match (&r.id, r.enabled) {
            (Installed::Check(id), Some(on)) => {
                let id = id.clone();
                Switch::new(
                    format!("extensions-installed-on-{key_id}"),
                    format!("Enable {}", r.name),
                )
                .on(on)
                .size(SwitchSize::Small)
                .hide_label()
                .on_change(move |app: &mut App, _, v| set_template_enabled_action(app, &id, v))
                .build(cx)
            }
            (Installed::Plugin(_), _) => {
                super::workflows::cell_words(t, "Approved runs", ink.muted)
                    .tooltip("Plugins run when you approve a run")
            }
            _ => super::workflows::cell_words(t, "Manual", ink.muted)
                .tooltip("Scripts run when you run them"),
        };
        let mut cells = vec![
            grid::cell(&ink, 0, on_w, Some(enabled_cell)),
            grid::cell(
                &ink,
                1,
                type_w,
                Some(super::workflows::cell_words(t, r.kind, ink.body)),
            ),
            grid::cell(
                &ink,
                2,
                cols[2].1,
                Some(
                    super::workflows::cell_words(t, r.name.as_str(), ink.strong)
                        .tooltip(r.name.clone()),
                ),
            ),
            grid::cell(
                &ink,
                3,
                status_w,
                Some(match (&r.error, &r.id) {
                    (Some(err), _) => super::workflows::cell_words(t, "Invalid", t.colors.danger)
                        .tooltip(err.clone()),
                    (None, Installed::Plugin(id)) => {
                        let class = st
                            .plugins
                            .installed()
                            .iter()
                            .find(|p| &p.manifest.id == id)
                            .map_or(penta_plugins::LicenseClass::Unknown, |p| {
                                p.manifest.license_class()
                            });
                        super::workflows::cell_words(
                            t,
                            class.label(),
                            super::workflows::tone_ink(t, license_tone(class)),
                        )
                        .tooltip("Licence")
                    }
                    (None, _) => super::workflows::cell_words(t, "Valid", ink.body),
                }),
            ),
        ];
        if wide {
            cells.push(grid::cell(
                &ink,
                4,
                upd_w,
                Some(
                    grid::data(&ink, stamp(r.updated_at_ms), ink.muted).text_align(TextAlign::End),
                ),
            ));
        }
        let id_press = r.id.clone();
        rows = rows.child(
            grid::row_of(&ink, selected.as_ref() == Some(&r.id), None, 0.0, cells)
                .key(format!("extensions-installed-row-{key_id}"))
                .label(r.name.clone())
                .cursor(Cursor::Pointer)
                .on_press(move |app: &mut App| {
                    app.extensions.installed_sel = Some(id_press.clone())
                }),
        );
    }

    let detail = selected
        .as_ref()
        .and_then(|sel| rows_data.iter().find(|r| &r.id == sel))
        .map(|r| view_installed_detail(app, cx, size, r));

    col()
        .key("extensions-installed-tab")
        .grow(1.0)
        .h(0.0)
        .w_full()
        .child(bar)
        .child(ui::divider(t))
        .child(super::workflows::table_head(
            cx,
            "extensions-installed-head",
            &cols,
        ))
        .child(table_over_detail(
            app,
            cx,
            "extensions-installed-split",
            size,
            rows,
            detail,
        ))
}

/// A table over its chosen row's detail, the divider between them resizes.
fn table_over_detail(
    app: &App,
    cx: &Cx,
    key: &'static str,
    size: Size,
    table: El<App>,
    detail: Option<El<App>>,
) -> El<App> {
    match detail {
        Some(detail) => split(app, key, app.body_span(cx, Pane::Extensions))
            .axis(ui::Axis::Vertical)
            .initial(if size == Size::Compact { 0.45 } else { 0.55 })
            .build(cx, col().child(table), detail, move |s| {
                s.extensions.splits.at(key)
            })
            .grow(1.0)
            .h(0.0),
        None => table,
    }
}

/// A split of this pane filling `span`, the divider kept in the pane's state.
fn split(app: &App, key: &'static str, span: (f32, f32)) -> ui::Split {
    ui::split(key, "Drag to resize", &app.extensions.splits.get(key), span)
}

fn view_installed_detail(app: &App, cx: &Cx, size: Size, r: &InstalledRow) -> El<App> {
    let t = cx.theme();
    let tk = Tokens::of(t);
    let st = &app.extensions;
    if let (Installed::Plugin(id), None) = (&r.id, &r.error) {
        return col()
            .key("extensions-installed-detail")
            .w_full()
            .grow(1.0)
            .h(0.0)
            .child(
                col()
                    .w_full()
                    .grow(1.0)
                    .h(0.0)
                    .fade_scroll_y(
                        cx,
                        "extensions-installed-detail-scroll",
                        ui::Surface::Island,
                    )
                    .pad_xy(tk.inset, tk.block)
                    .child(plugins::view_detail(app, cx, size, id)),
            );
    }
    let views = ["Details", "Output", "Errors"];
    let tabs = ui::segmented(
        "extensions-installed-detail-tabs",
        "Extension detail",
        views,
    )
    .selected(Some(match st.installed_view {
        InstalledView::Details => 0,
        InstalledView::Output => 1,
        InstalledView::Errors => 2,
    }))
    .on_select(|app, _, i| {
        app.extensions.installed_view = match i {
            1 => InstalledView::Output,
            2 => InstalledView::Errors,
            _ => InstalledView::Details,
        };
    })
    .build(cx);
    let id_edit = r.id.clone();
    let edit = ui::button(cx, "extensions-installed-edit", "Edit", Kind::Quiet)
        .icon(Builtin::Pencil)
        .on_press(move |app: &mut App, _| match &id_edit {
            Installed::Script(id) => {
                let rec = app.extensions.scripts.iter().find(|s| &s.id == id).cloned();
                app.extensions.select_script(rec.as_ref());
                app.extensions.tab = ExtensionsTab::LuauScripts;
            }
            Installed::Check(id) => {
                if let Some(rec) = app
                    .extensions
                    .templates
                    .iter()
                    .find(|t| &t.id == id)
                    .cloned()
                {
                    app.extensions.select_template(&rec);
                }
                app.extensions.tab = ExtensionsTab::YamlTemplates;
            }
            Installed::Plugin(_) => app.extensions.tab = ExtensionsTab::Store,
        })
        .build(cx);
    let head = row()
        .key("extensions-installed-detail-head")
        .w_full()
        .pad_xy(tk.inset, tk.gap)
        .gap(tk.gap)
        .align(Align::Center)
        .child(tabs)
        .child(el().grow(1.0))
        .child(edit);

    let is_script_shown = matches!(&r.id, Installed::Script(id) if st.selected_script_id.as_deref() == Some(id.as_str()));
    let body: El<App> = match st.installed_view {
        InstalledView::Details => {
            let mut facts = vec![
                form::row(
                    cx,
                    "extensions-installed-name",
                    size,
                    "Name",
                    "",
                    super::workflows::value(t, r.name.clone()),
                ),
                form::row(
                    cx,
                    "extensions-installed-type",
                    size,
                    "Type",
                    "",
                    super::workflows::value(t, r.kind),
                ),
            ];
            if let Some(sev) = &r.severity {
                facts.push(form::row(
                    cx,
                    "extensions-installed-sev",
                    size,
                    "Severity",
                    "",
                    super::workflows::value(t, capitalized(sev))
                        .color(super::workflows::tone_ink(t, severity_tone(sev))),
                ));
            }
            facts.push(form::row(
                cx,
                "extensions-installed-loaded",
                size,
                "Runs",
                "",
                super::workflows::value(
                    t,
                    match r.enabled {
                        Some(true) => "In check runs and scans",
                        Some(false) => "Off",
                        None => "When you run it from Scripts",
                    },
                ),
            ));
            facts.push(form::row(
                cx,
                "extensions-installed-size",
                size,
                "Size",
                "",
                ui::text::figure(t, format!("{} B", r.size)),
            ));
            facts.push(form::row(
                cx,
                "extensions-installed-updated",
                size,
                "Updated",
                "",
                ui::text::figure(t, stamp(r.updated_at_ms)),
            ));
            form::rows(cx, "extensions-installed-facts", facts)
        }
        InstalledView::Output => match (&r.id, &st.script_output) {
            (Installed::Script(_), Some(out)) if is_script_shown && !out.failed => {
                let version = ui::text_version(&out.output_pretty);
                ui::code_view(
                    "extensions-installed-output",
                    out.output_pretty.clone(),
                    version,
                )
                .build(cx)
            }
            (Installed::Check(id), _) => {
                let n = st
                    .check_matches
                    .iter()
                    .filter(|m| &m.template_id == id)
                    .count();
                role::body(
                    t,
                    if n == 0 {
                        "No matches stored. Run it from Check runs.".to_string()
                    } else {
                        format!("{n} stored matches; Check runs lists them.")
                    },
                )
                .color(t.colors.text_muted)
            }
            _ => role::body(t, "No output yet. Run the script from Scripts.")
                .color(t.colors.text_muted),
        },
        InstalledView::Errors => match (&r.error, &st.script_output) {
            (Some(err), _) => role::body(t, err.as_str()).color(t.colors.danger),
            (None, Some(out)) if is_script_shown && out.failed => {
                role::body(t, out.output_pretty.as_str()).color(t.colors.danger)
            }
            _ => role::body(t, "No errors.").color(t.colors.text_muted),
        },
    };
    col()
        .key("extensions-installed-detail")
        .w_full()
        .grow(1.0)
        .h(0.0)
        .child(head)
        .child(
            col()
                .w_full()
                .grow(1.0)
                .h(0.0)
                .fade_scroll_y(
                    cx,
                    "extensions-installed-detail-scroll",
                    ui::Surface::Island,
                )
                .pad_xy(tk.inset, tk.gap)
                .child(body),
        )
}

// ---- Store -------------------------------------------------------------------------------

fn view_store(app: &App, cx: &Cx, width: f32, size: Size) -> El<App> {
    let t = cx.theme();
    let tk = Tokens::of(t);
    let st = &app.extensions;
    let ink = grid::Ink::of(t);
    let q = st.store_query.trim().to_ascii_lowercase();
    let shown: Vec<&super::tools::LoadedPlugin> = st
        .store_plugins
        .iter()
        .filter(|p| {
            q.is_empty()
                || p.name.to_ascii_lowercase().contains(&q)
                || p.id.to_ascii_lowercase().contains(&q)
                || p.summary.to_ascii_lowercase().contains(&q)
        })
        .collect();

    let search_w = if size == Size::Compact { 180.0 } else { 260.0 };
    let count = format!("{} of {}", shown.len(), st.store_plugins.len());
    let bar = ui::toolbar("extensions-store-toolbar", width)
        .start(Item::new(
            search_field(
                cx,
                "extensions-store-search",
                "Search the store",
                &st.store_query,
                |s, v| {
                    s.store_query = v;
                },
            )
            .w(search_w),
            search_w,
        ))
        .end(
            Item::new(
                role::label(t, count.clone()),
                ui::text_w(tk.text.label.size, &count),
            )
            .fold_info(1, count),
        )
        .build(app, cx);

    let (suite_w, ver_w, path_w) = (140.0, 80.0, 96.0);
    let wide = size != Size::Compact;
    let mut fixed = vec![ver_w, path_w];
    if wide {
        fixed.push(suite_w);
    }
    let mut cols: Vec<super::workflows::Column> =
        vec![("Name", super::workflows::flex_w(width, &fixed), false)];
    if wide {
        cols.push(("Suite", suite_w, false));
    }
    cols.extend([("Version", ver_w, true), ("On PATH", path_w, false)]);

    let selected = st
        .store_sel
        .as_deref()
        .and_then(|id| shown.iter().copied().find(|p| p.id == id))
        .or_else(|| shown.first().copied());

    let mut rows = col()
        .key("extensions-store-list")
        .w_full()
        .grow(1.0)
        .h(0.0)
        .fade_scroll_y(cx, "extensions-store-scroll", ui::Surface::Island);
    if st.store_plugins.is_empty() {
        rows = rows.child(ui::empty_state(
            cx,
            "extensions-store-empty",
            "The store is empty",
            Some("Penta lists registry/registry.json here; Refresh reads it again."),
            Some(
                ui::button(cx, "extensions-store-reload", "Refresh", Kind::Quiet)
                    .on_press(|app: &mut App, _| refresh_workspace_data(app))
                    .build(cx),
            ),
        ));
    } else if shown.is_empty() {
        rows = rows.child(ui::empty_state(
            cx,
            "extensions-store-none",
            "Nothing matches",
            Some("Clear the search to list the whole store."),
            Some(
                ui::button(cx, "extensions-store-clear", "Clear search", Kind::Quiet)
                    .on_press(|app: &mut App, _| app.extensions.store_query.clear())
                    .build(cx),
            ),
        ));
    }
    for p in &shown {
        let mut cells = vec![grid::cell(
            &ink,
            0,
            cols[0].1,
            Some(
                super::workflows::cell_words(t, p.name.as_str(), ink.strong)
                    .tooltip(p.summary.clone()),
            ),
        )];
        let mut c = 1;
        if wide {
            cells.push(grid::cell(
                &ink,
                c,
                suite_w,
                Some(super::workflows::cell_words(t, p.suite.as_str(), ink.body)),
            ));
            c += 1;
        }
        cells.push(grid::cell(
            &ink,
            c,
            ver_w,
            Some(
                grid::data(&ink, p.version.clone(), ink.body)
                    .text_align(TextAlign::End)
                    .tooltip(p.version.clone()),
            ),
        ));
        cells.push(grid::cell(
            &ink,
            c + 1,
            path_w,
            Some(if p.installed_on_path {
                super::workflows::cell_words(t, "Installed", t.colors.success)
            } else {
                super::workflows::cell_words(t, "Missing", ink.muted)
            }),
        ));
        let pid = p.id.clone();
        rows = rows.child(
            grid::row_of(
                &ink,
                selected.is_some_and(|s| s.id == p.id),
                None,
                0.0,
                cells,
            )
            .key(format!("extensions-store-row-{}", p.id))
            .label(p.name.clone())
            .cursor(Cursor::Pointer)
            .on_press(move |app: &mut App| app.extensions.store_sel = Some(pid.clone())),
        );
    }

    let detail = selected.map(|p| {
        let install = if p.installed_on_path {
            format!("{} is on PATH; Tools runs it from Terminal.", p.id)
        } else {
            format!(
                "Install {} with your package manager so `{}` is on PATH, then press Refresh.",
                p.name, p.id
            )
        };
        col()
            .key("extensions-store-detail")
            .w_full()
            .h_full()
            .child(
                col()
                    .w_full()
                    .grow(1.0)
                    .h(0.0)
                    .fade_scroll_y(cx, "extensions-store-detail-scroll", ui::Surface::Island)
                    .pad_xy(tk.inset, tk.block)
                    .gap(tk.gap)
                    .child(ui::text::title(t, p.name.as_str()))
                    .child(role::body(t, p.summary.as_str()).color(t.colors.text_muted))
                    .child(store_install_row(app, cx, p))
                    .child(form::rows(
                        cx,
                        "extensions-store-facts",
                        [
                            form::stacked(
                                cx,
                                "extensions-store-install",
                                "Install",
                                "",
                                role::body(t, install).w_full().min_w(0.0),
                            ),
                            form::stacked(
                                cx,
                                "extensions-store-caps",
                                "Capabilities",
                                "",
                                role::body(
                                    t,
                                    if p.capabilities.is_empty() {
                                        "—".to_string()
                                    } else {
                                        p.capabilities.join(", ")
                                    },
                                )
                                .w_full()
                                .min_w(0.0),
                            ),
                        ],
                    )),
            )
    });

    col()
        .key("extensions-store-tab")
        .grow(1.0)
        .h(0.0)
        .w_full()
        .child(bar)
        .child(ui::divider(t))
        .child(super::workflows::table_head(
            cx,
            "extensions-store-head",
            &cols,
        ))
        .child(table_over_detail(
            app,
            cx,
            "extensions-store-split",
            size,
            rows,
            detail,
        ))
}

/// A Store entry's licence badge and Install (or Open, once it is in the workspace).
fn store_install_row(app: &App, cx: &Cx, p: &super::tools::LoadedPlugin) -> El<App> {
    let t = cx.theme();
    let class = penta_plugins::classify_license(&p.license);
    let installed = app
        .extensions
        .plugins
        .installed()
        .iter()
        .any(|i| i.manifest.id == p.id);
    let action = if installed {
        let id = p.id.clone();
        ui::button(cx, "extensions-store-open", "Open installed", Kind::Quiet)
            .on_press(move |app: &mut App, _| {
                app.extensions.installed_select_plugin(&id);
                app.extensions.tab = ExtensionsTab::Installed;
            })
            .build(cx)
    } else {
        let dir = p.bundle_dir.clone();
        ui::button(cx, "extensions-store-install", "Install", Kind::Primary)
            .icon(Builtin::Download)
            .disabled(app.host.is_none() || dir.is_none())
            .on_press(move |app: &mut App, _| plugins::install_from_store(app, dir.clone()))
            .build(cx)
    };
    let mut items = Vec::new();
    if !p.license.is_empty() {
        items.push(ui::tag(
            cx,
            format!("{} · {}", p.license, class.label()),
            license_tone(class),
        ));
    }
    items.push(ui::tag(cx, format!("Tier {}", p.tier), Tone::Neutral));
    items.push(el().grow(1.0));
    items.push(action);
    col()
        .w_full()
        .gap(Tokens::of(t).gap)
        .child(ui::controls(cx, items))
        .children(
            license_warning(class)
                .filter(|_| !p.license.is_empty())
                .map(|w| role::body(t, w).color(t.colors.warning)),
        )
}

// ---- Scripts -----------------------------------------------------------------------------

fn view_luau_scripts(app: &App, cx: &Cx, width: f32, size: Size) -> El<App> {
    let t = cx.theme();
    let st = &app.extensions;
    let ink = grid::Ink::of(t);

    let split_at = split(
        app,
        "extensions-scripts-split",
        (width, app.below_toolbar(cx, Pane::Extensions)),
    )
    .master(size);
    let list_w = split_at.layout().first.0;
    let detail_w = split_at.layout().second.0;
    let size_w = 72.0;
    let cols: [super::workflows::Column; 2] = [
        ("Script", super::workflows::flex_w(list_w, &[size_w]), false),
        ("Size", size_w, true),
    ];
    let mut rows = col()
        .key("extensions-scripts-list")
        .w_full()
        .grow(1.0)
        .h(0.0)
        .fade_scroll_y(cx, "extensions-scripts-left", ui::Surface::Island);
    if st.scripts.is_empty() {
        rows = rows.child(note_line(
            cx,
            "extensions-scripts-empty",
            "No saved scripts. Save the one in the editor to keep it.",
            t.colors.text_muted,
        ));
    }
    for script in &st.scripts {
        let chosen = st.selected_script_id.as_deref() == Some(script.id.as_str());
        let script_clone = script.clone();
        let cells = [
            grid::cell(
                &ink,
                0,
                cols[0].1,
                Some(
                    super::workflows::cell_words(t, script.name.as_str(), ink.strong)
                        .tooltip(script.name.clone()),
                ),
            ),
            grid::cell(
                &ink,
                1,
                size_w,
                Some(
                    grid::data(&ink, format!("{} B", script.source.len()), ink.muted)
                        .text_align(TextAlign::End),
                ),
            ),
        ];
        rows = rows.child(
            grid::row_of(&ink, chosen, None, 0.0, cells)
                .key(format!("extensions-script-row-{}", script.id))
                .label(script.name.clone())
                .cursor(Cursor::Pointer)
                .on_press(move |app: &mut App| app.extensions.select_script(Some(&script_clone))),
        );
    }
    let master = col()
        .key("extensions-scripts-master")
        .child(super::workflows::table_head(
            cx,
            "extensions-scripts-head",
            &cols,
        ))
        .child(rows);

    let has_selected = st.selected_script_id.is_some();
    let mut history_opts = vec!["Sample exchange".to_string()];
    history_opts.extend(st.history_choices.iter().map(|h| h.label.clone()));
    let name_w = if size == Size::Wide { 220.0 } else { 160.0 };
    let msg_w = if size == Size::Wide { 260.0 } else { 180.0 };
    let bar = ui::toolbar("extensions-script-bar", detail_w)
        .start(Item::new(
            ui::field(
                cx,
                "extensions-script-name",
                "Script name",
                st.script_name.as_str(),
            )
            .placeholder("Script name")
            .on_change(|app, _, v| app.extensions.script_name = v)
            .build(cx)
            .w(name_w),
            name_w,
        ))
        .start(Item::new(
            ui::field(
                cx,
                "extensions-script-entry",
                "Entry function",
                st.script_entry.as_str(),
            )
            .placeholder("run")
            .on_change(|app, _, v| app.extensions.script_entry = v)
            .build(cx)
            .w(88.0),
            88.0,
        ))
        .start(
            Item::new(
                ui::select("extensions-script-msg", "Message to run on")
                    .options(history_opts)
                    .selected(Some(st.script_history_idx))
                    .open(st.open_menu == Some(OpenMenu::ScriptHistory))
                    .on_open(|app, open| {
                        app.extensions.open_menu = open.then_some(OpenMenu::ScriptHistory);
                    })
                    .on_choose(|app, idx| {
                        app.extensions.script_history_idx = idx;
                        app.extensions.open_menu = None;
                    })
                    .max_w(msg_w)
                    .build(cx),
                msg_w,
            )
            .fold(
                1,
                MenuOption::new("Run on the sample message")
                    .on_press(|app: &mut App, _| app.extensions.script_history_idx = 0),
            ),
        )
        .more(
            MenuOption::new("Duplicate")
                .disabled(!has_selected)
                .on_press(|app: &mut App, _| save_script_action(app, true)),
        )
        .more(
            MenuOption::new("Delete script")
                .disabled(!has_selected)
                .on_press(|app: &mut App, _| delete_script_action(app)),
        )
        .build(app, cx);

    let editor = ui::code_editor(
        cx,
        "extensions-luau-ed",
        CodeEditor::new(
            "extensions-luau-source",
            "Luau script source",
            st.script_source.as_str(),
        )
        .language("lua")
        .on_change(|app: &mut App, _, next| app.extensions.script_source = next),
    );

    let (out_title, out_body): (String, El<App>) = match &st.script_output {
        _ if st.script_running => (
            "Output".to_string(),
            note_line(
                cx,
                "extensions-script-out-busy",
                "Running…",
                t.colors.text_muted,
            ),
        ),
        Some(out) if out.failed => (
            format!("Error after {} ms", out.duration_ms),
            note_line(
                cx,
                "extensions-script-out-err",
                out.output_pretty.clone(),
                t.colors.danger,
            ),
        ),
        Some(out) => {
            let version = ui::text_version(&out.output_pretty);
            (
                format!("Output in {} ms", out.duration_ms),
                col()
                    .key("extensions-script-out-ok")
                    .w_full()
                    .grow(1.0)
                    .h(0.0)
                    .child(
                        ui::code_view(
                            "extensions-script-result",
                            out.output_pretty.clone(),
                            version,
                        )
                        .build(cx),
                    ),
            )
        }
        None => (
            "Output".to_string(),
            note_line(
                cx,
                "extensions-script-out-idle",
                "Run shows what the script returns. Scripts run sandboxed, with no file or network access.",
                t.colors.text_muted,
            ),
        ),
    };
    let output = col()
        .key("extensions-script-output")
        .w_full()
        .h_full()
        .child(ui::section_header(
            cx,
            "extensions-script-out-head",
            &out_title,
            [],
        ))
        .child(out_body);

    let detail = col()
        .key("extensions-scripts-right")
        .child(bar)
        .child(ui::divider(t))
        .child(
            split(app, "extensions-script-out-split", split_at.layout().second)
                .axis(ui::Axis::Vertical)
                .initial(0.65)
                .build(cx, col().child(editor), output, |s| {
                    s.extensions.splits.at("extensions-script-out-split")
                })
                .grow(1.0)
                .h(0.0),
        );

    col()
        .key("extensions-luau-tab")
        .grow(1.0)
        .h(0.0)
        .w_full()
        .child(
            split_at
                .build(cx, master, detail, |s| {
                    s.extensions.splits.at("extensions-scripts-split")
                })
                .grow(1.0)
                .h(0.0),
        )
}

// ---- Checks ------------------------------------------------------------------------------

fn view_yaml_templates(app: &App, cx: &Cx, width: f32, size: Size) -> El<App> {
    let t = cx.theme();
    let tk = Tokens::of(t);
    let st = &app.extensions;
    let ink = grid::Ink::of(t);

    let split_at = split(
        app,
        "extensions-tpl-split",
        (width, app.below_toolbar(cx, Pane::Extensions)),
    )
    .master(size);
    let list_w = split_at.layout().first.0;
    let (mode_w, sev_w, del_w) = (72.0, 76.0, tk.control_h + 2.0 * tk.gap);
    let cols: [super::workflows::Column; 4] = [
        (
            "Check",
            super::workflows::flex_w(list_w, &[mode_w, sev_w, del_w]),
            false,
        ),
        ("Mode", mode_w, false),
        ("Severity", sev_w, false),
        ("", del_w, false),
    ];
    let mut rows = col()
        .key("extensions-tpl-list")
        .w_full()
        .grow(1.0)
        .h(0.0)
        .fade_scroll_y(cx, "extensions-tpl-left", ui::Surface::Island);
    if st.templates.is_empty() {
        rows = rows.child(note_line(
            cx,
            "extensions-tpl-empty",
            "No saved checks. Save the one in the editor to keep it.",
            t.colors.text_muted,
        ));
    }
    for tpl in &st.templates {
        let chosen = st.selected_template_id.as_deref() == Some(tpl.id.as_str());
        let is_active = parse_yaml_template(&tpl.yaml_text)
            .ok()
            .is_some_and(|p| p.active.is_some());
        let (tpl_click, tpl_del) = (tpl.clone(), tpl.id.clone());
        let cells = [
            grid::cell(
                &ink,
                0,
                cols[0].1,
                Some(
                    super::workflows::cell_words(t, tpl.name.as_str(), ink.strong)
                        .tooltip(tpl.id.clone()),
                ),
            ),
            grid::cell(
                &ink,
                1,
                mode_w,
                Some(super::workflows::cell_words(
                    t,
                    if is_active { "Active" } else { "Passive" },
                    ink.body,
                )),
            ),
            grid::cell(
                &ink,
                2,
                sev_w,
                Some(super::workflows::cell_words(
                    t,
                    capitalized(&tpl.severity),
                    super::workflows::tone_ink(t, severity_tone(&tpl.severity)),
                )),
            ),
            grid::cell(
                &ink,
                3,
                del_w,
                Some(
                    ui::icon_button(
                        cx,
                        &format!("extensions-tpl-del-{}", tpl.id),
                        &format!("Delete {}", tpl.name),
                        Builtin::Trash,
                    )
                    .on_press(move |app, _| delete_yaml_template_action(app, tpl_del.clone()))
                    .build(cx)
                    .tooltip("Delete"),
                ),
            ),
        ];
        rows = rows.child(
            grid::row_of(&ink, chosen, None, 0.0, cells)
                .key(format!("extensions-tpl-row-{}", tpl.id))
                .label(tpl.name.clone())
                .cursor(Cursor::Pointer)
                .on_press(move |app: &mut App| app.extensions.select_template(&tpl_click)),
        );
    }
    let master = col()
        .key("extensions-tpl-master")
        .child(super::workflows::table_head(
            cx,
            "extensions-tpl-head",
            &cols,
        ))
        .child(rows);

    let detail_w = split_at.layout().second.0;
    let (passive_l, active_l) = ("Passive sample", "Active sample");
    let on_l = "Enabled";
    let bar = ui::toolbar("extensions-tpl-actions", detail_w)
        .start(
            Item::new(
                ui::button(cx, "extensions-tpl-sample-passive", passive_l, Kind::Quiet)
                    .on_press(|app, _| new_check(app))
                    .build(cx),
                ui::control_w(cx.theme(), passive_l, false),
            )
            .fold(
                2,
                MenuOption::new(passive_l).on_press(|app: &mut App, _| new_check(app)),
            ),
        )
        .start(
            Item::new(
                ui::button(cx, "extensions-tpl-sample-active", active_l, Kind::Quiet)
                    .on_press(|app, _| {
                        app.extensions.selected_template_id = None;
                        app.extensions.yaml_enabled = true;
                        app.extensions
                            .set_yaml_draft(sample_active_template_yaml().to_string());
                    })
                    .build(cx),
                ui::control_w(cx.theme(), active_l, false),
            )
            .fold(
                1,
                MenuOption::new(active_l).on_press(|app: &mut App, _| {
                    app.extensions.selected_template_id = None;
                    app.extensions.yaml_enabled = true;
                    app.extensions
                        .set_yaml_draft(sample_active_template_yaml().to_string());
                }),
            ),
        )
        .end(Item::new(
            Switch::new("extensions-tpl-enabled", on_l)
                .on(st.yaml_enabled)
                .on_change(|app: &mut App, _, v| app.extensions.yaml_enabled = v)
                .build(cx),
            ui::text_w(tk.text.body.size, on_l) + 2.0 * tk.control_h,
        ))
        .build(app, cx);

    let validation = match &st.yaml_validation {
        Ok(parsed) => note_line(
            cx,
            "extensions-yaml-valid",
            format!(
                "Valid. {} check {}, severity {}; {}.",
                if parsed.active.is_some() {
                    "Active"
                } else {
                    "Passive"
                },
                parsed.id,
                parsed.severity,
                if parsed.active.is_some() {
                    "it runs in scans and the bench"
                } else {
                    "it runs over History without sending anything"
                }
            ),
            t.colors.text_muted,
        ),
        Err(err) => note_line(cx, "extensions-yaml-invalid", err.clone(), t.colors.danger),
    };

    let editor = ui::code_editor(
        cx,
        "extensions-yaml-ed",
        CodeEditor::new(
            "extensions-yaml-source",
            "YAML check",
            st.yaml_draft.as_str(),
        )
        .language("yaml")
        .on_change(|app: &mut App, _, next| app.extensions.set_yaml_draft(next)),
    );

    let detail = col()
        .key("extensions-tpl-right")
        .child(bar)
        .child(ui::divider(t))
        .child(validation)
        .child(ui::divider(t))
        .child(col().w_full().grow(1.0).h(0.0).child(editor));

    col()
        .key("extensions-yaml-tab")
        .grow(1.0)
        .h(0.0)
        .w_full()
        .child(
            split_at
                .build(cx, master, detail, |s| {
                    s.extensions.splits.at("extensions-tpl-split")
                })
                .grow(1.0)
                .h(0.0),
        )
}

// ---- Check runs --------------------------------------------------------------------------

fn view_check_runs(app: &App, cx: &Cx, width: f32, size: Size) -> El<App> {
    let t = cx.theme();
    let tk = Tokens::of(t);
    let st = &app.extensions;
    let ink = grid::Ink::of(t);

    let passive: Vec<&AuditTemplateRecord> = st
        .passive_templates()
        .into_iter()
        .filter(|t| t.enabled)
        .collect();
    let checks: El<App> = if passive.is_empty() {
        col()
            .w_full()
            .gap(tk.gap)
            .child(role::body(t, "No passive check is on.").color(t.colors.text_muted))
            .child(
                ui::button(cx, "extensions-runs-new-check", "New check", Kind::Quiet)
                    .on_press(|app: &mut App, _| new_check(app))
                    .build(cx),
            )
    } else {
        let ids: Vec<String> = passive.iter().map(|t| t.id.clone()).collect();
        let ids_all = ids.clone();
        let mut list = ui::option_list("extensions-run-tpls", "Passive checks");
        for tpl in &passive {
            list = list.option(
                format!("extensions-run-tpl-{}", tpl.id),
                tpl.name.as_str(),
                capitalized(&tpl.severity),
                st.chosen_templates.contains(&tpl.id),
            );
        }
        list.on_toggle(move |app: &mut App, _, i, on| {
            let Some(id) = ids.get(i).cloned() else {
                return;
            };
            if on {
                app.extensions.chosen_templates.insert(id);
            } else {
                app.extensions.chosen_templates.remove(&id);
            }
        })
        .on_all(move |app: &mut App, _, all| {
            app.extensions.chosen_templates = if all {
                ids_all.iter().cloned().collect()
            } else {
                BTreeSet::new()
            };
        })
        .build(cx)
    };

    let hosts: El<App> = if st.hosts.is_empty() {
        role::body(
            t,
            "No hosts captured yet; every stored exchange is checked.",
        )
        .color(t.colors.text_muted)
    } else {
        let mut list = ui::option_list("extensions-run-hosts", "Hosts");
        for host in &st.hosts {
            list = list.option(
                format!("extensions-run-host-{host}"),
                host.as_str(),
                "",
                st.chosen_hosts.contains(host),
            );
        }
        list.on_toggle(|app: &mut App, _, i, on| {
            let Some(host) = app.extensions.hosts.get(i).cloned() else {
                return;
            };
            if on {
                app.extensions.chosen_hosts.insert(host);
            } else {
                app.extensions.chosen_hosts.remove(&host);
            }
        })
        .on_all(|app: &mut App, _, all| {
            app.extensions.chosen_hosts = if all {
                app.extensions.hosts.iter().cloned().collect()
            } else {
                BTreeSet::new()
            };
        })
        .build(cx)
    };

    let split_at = split(
        app,
        "extensions-runs-split",
        (width, app.below_toolbar(cx, Pane::Extensions)),
    )
    .master(size);
    let config = col()
        .key("extensions-runs-cfg")
        .w_full()
        .grow(1.0)
        .h(0.0)
        .fade_scroll_y(cx, "extensions-runs-left", ui::Surface::Island)
        .pad_xy(tk.inset, tk.inset)
        .gap(space::XL)
        .child(form::section(
            cx,
            "extensions-runs-checks",
            "Checks",
            None,
            [checks],
        ))
        .child(form::section(
            cx,
            "extensions-runs-hosts",
            "Hosts",
            Some("With none chosen, every host is checked."),
            [hosts],
        ))
        .child(form::section(
            cx,
            "extensions-runs-limits",
            "Run",
            Some("Checks stored responses; nothing is sent."),
            [form::stacked(
                cx,
                "extensions-run-limit-row",
                "Max exchanges",
                "",
                ui::field(
                    cx,
                    "extensions-run-limit",
                    "Max exchanges",
                    st.check_limit_text.as_str(),
                )
                .placeholder("1000")
                .on_change(|app, _, v| app.extensions.check_limit_text = v)
                .build(cx)
                .w(120.0),
            )],
        ));
    let master = col().key("extensions-runs-master").child(config);

    let detail_w = split_at.layout().second.0;
    let summary = if st.check_running {
        "Running…".to_string()
    } else {
        match &st.last_run_outcome {
            Some(o) if o.stopped => {
                format!("Stopped after {} exchanges, {} matched.", o.done, o.matched)
            }
            Some(o) => format!("Checked {} exchanges, {} matched.", o.done, o.matched),
            None => format!("{} stored matches.", st.check_matches.len()),
        }
    };

    let (id_w, sev_w, status_w, check_w) = (88.0, 80.0, 72.0, 180.0);
    let cols: [super::workflows::Column; 5] = [
        ("Exchange", id_w, true),
        ("Check", check_w, false),
        ("Severity", sev_w, false),
        ("Status", status_w, true),
        (
            "Request",
            super::workflows::flex_w(detail_w, &[id_w, check_w, sev_w, status_w]),
            false,
        ),
    ];
    let mut rows = col()
        .key("extensions-runs-matches")
        .w_full()
        .grow(1.0)
        .h(0.0)
        .fade_scroll_y(cx, "extensions-matches-scroll", ui::Surface::Island);
    if st.check_matches.is_empty() {
        rows = rows.child(ui::empty_state(
            cx,
            "extensions-runs-empty",
            "No matches yet",
            Some("Choose checks and run them over History."),
            Some(
                ui::button(
                    cx,
                    "extensions-runs-start-empty",
                    "Run over History",
                    Kind::Quiet,
                )
                .icon(Builtin::Play)
                .disabled(st.check_running || st.chosen_templates.is_empty())
                .on_press(|app: &mut App, _| start_check_run_action(app))
                .build(cx),
            ),
        ));
    }
    let chosen = st.match_sel.filter(|i| *i < st.check_matches.len());
    for (idx, m) in st.check_matches.iter().enumerate().rev() {
        let req = format!("{} {}{}", m.method, m.host, m.path);
        let cells = [
            grid::cell(
                &ink,
                0,
                id_w,
                Some(
                    grid::data(&ink, format!("#{}", m.traffic_id), ink.muted)
                        .text_align(TextAlign::End),
                ),
            ),
            grid::cell(
                &ink,
                1,
                check_w,
                Some(
                    super::workflows::cell_words(t, m.template_name.as_str(), ink.strong)
                        .tooltip(m.template_id.clone()),
                ),
            ),
            grid::cell(
                &ink,
                2,
                sev_w,
                Some(super::workflows::cell_words(
                    t,
                    capitalized(&m.severity),
                    super::workflows::tone_ink(t, severity_tone(&m.severity)),
                )),
            ),
            grid::cell(
                &ink,
                3,
                status_w,
                Some(
                    grid::data(&ink, m.status_code.to_string(), ink.body)
                        .text_align(TextAlign::End),
                ),
            ),
            grid::cell(
                &ink,
                4,
                cols[4].1,
                Some(grid::data(&ink, req.clone(), ink.body).tooltip(req)),
            ),
        ];
        rows = rows.child(
            grid::row_of(&ink, chosen == Some(idx), None, 0.0, cells)
                .key(format!("extensions-match-{}-{idx}", m.traffic_id))
                .label(m.template_name.clone())
                .cursor(Cursor::Pointer)
                .on_press(move |app: &mut App| app.extensions.match_sel = Some(idx)),
        );
    }
    let evidence = chosen.and_then(|i| st.check_matches.get(i)).map(|m| {
        col()
            .key("extensions-match-detail")
            .w_full()
            .h_full()
            .child(
                col()
                    .w_full()
                    .grow(1.0)
                    .h(0.0)
                    .fade_scroll_y(cx, "extensions-match-detail-scroll", ui::Surface::Island)
                    .pad_xy(tk.inset, tk.block)
                    .gap(tk.gap)
                    .child(ui::text::title(t, m.template_name.as_str()))
                    .child(role::data(t, format!("{} {}{}", m.method, m.host, m.path)))
                    .child(role::body(t, m.evidence.as_str())),
            )
    });

    let detail = col()
        .key("extensions-runs-right")
        .child(note_line(
            cx,
            "extensions-runs-summary",
            summary,
            t.colors.text_muted,
        ))
        .child(ui::divider(t))
        .child(super::workflows::table_head(
            cx,
            "extensions-runs-head",
            &cols,
        ))
        .child(match evidence {
            Some(evidence) => split(app, "extensions-match-split", split_at.layout().second)
                .axis(ui::Axis::Vertical)
                .initial(0.6)
                .build(cx, col().child(rows), evidence, |s| {
                    s.extensions.splits.at("extensions-match-split")
                })
                .grow(1.0)
                .h(0.0),
            None => rows,
        });

    col()
        .key("extensions-runs-tab")
        .grow(1.0)
        .h(0.0)
        .w_full()
        .child(
            split_at
                .build(cx, master, detail, |s| {
                    s.extensions.splits.at("extensions-runs-split")
                })
                .grow(1.0)
                .h(0.0),
        )
}

// ---- Check bench -------------------------------------------------------------------------

fn view_active_bench(app: &App, cx: &Cx, width: f32, size: Size) -> El<App> {
    let t = cx.theme();
    let tk = Tokens::of(t);
    let st = &app.extensions;
    let ink = grid::Ink::of(t);

    let active: Vec<(String, String)> = st
        .active_templates()
        .into_iter()
        .map(|tpl| (tpl.name.clone(), tpl.yaml_text.clone()))
        .collect();
    let active_names: Vec<String> = active.iter().map(|(n, _)| n.clone()).collect();
    let active_yamls: Vec<String> = active.into_iter().map(|(_, y)| y).collect();
    let hist_labels: Vec<String> = st.history_choices.iter().map(|h| h.label.clone()).collect();
    let hist_seeds: Vec<(String, String)> = st
        .history_choices
        .iter()
        .map(|h| (h.origin.clone(), h.raw_request.clone()))
        .collect();

    let sample_l = "Active sample";
    let mut bar = ui::toolbar("extensions-bench-controls", width);
    if !active_names.is_empty() {
        bar = bar.start(Item::new(
            ui::select("extensions-bench-tpl", "Saved active check")
                .options(active_names)
                .open(st.open_menu == Some(OpenMenu::BenchTemplate))
                .on_open(|app, open| {
                    app.extensions.open_menu = open.then_some(OpenMenu::BenchTemplate);
                })
                .on_choose(move |app, idx| {
                    if let Some(yaml) = active_yamls.get(idx) {
                        app.extensions.bench_yaml = yaml.clone();
                        app.extensions.bench_error = None;
                    }
                    app.extensions.open_menu = None;
                })
                .max_w(200.0)
                .build(cx),
            200.0,
        ));
    }
    bar = bar.start(
        Item::new(
            ui::button(cx, "extensions-bench-sample", sample_l, Kind::Quiet)
                .on_press(|app, _| {
                    app.extensions.bench_yaml = sample_active_template_yaml().to_string();
                    app.extensions.bench_error = None;
                })
                .build(cx),
            ui::control_w(cx.theme(), sample_l, false),
        )
        .fold(
            1,
            MenuOption::new(sample_l).on_press(|app: &mut App, _| {
                app.extensions.bench_yaml = sample_active_template_yaml().to_string();
                app.extensions.bench_error = None;
            }),
        ),
    );
    if !hist_labels.is_empty() {
        bar = bar.end(Item::new(
            ui::select("extensions-bench-hist", "Request from History")
                .options(hist_labels)
                .open(st.open_menu == Some(OpenMenu::BenchHistory))
                .on_open(|app, open| {
                    app.extensions.open_menu = open.then_some(OpenMenu::BenchHistory);
                })
                .on_choose(move |app, idx| {
                    if let Some((origin, raw)) = hist_seeds.get(idx) {
                        app.extensions.bench_origin = origin.clone();
                        app.extensions.bench_raw_request = raw.clone();
                        app.extensions.bench_error = None;
                    }
                    app.extensions.open_menu = None;
                })
                .max_w(240.0)
                .build(cx),
            240.0,
        ));
    }
    let bar = bar.build(app, cx);

    let active_valid = parse_yaml_template(&st.bench_yaml)
        .ok()
        .is_some_and(|p| p.active.is_some());
    let yaml_pane = col()
        .key("extensions-bench-yaml-col")
        .child(note_line(
            cx,
            "extensions-bench-yaml-state",
            if active_valid {
                "A valid active check."
            } else {
                "This YAML has no valid active section."
            },
            if active_valid {
                t.colors.text_muted
            } else {
                t.colors.warning
            },
        ))
        .child(ui::divider(t))
        .child(
            col().w_full().grow(1.0).h(0.0).child(ui::code_editor(
                cx,
                "extensions-bench-yaml-ed",
                CodeEditor::new(
                    "extensions-bench-yaml",
                    "Active check YAML",
                    st.bench_yaml.as_str(),
                )
                .language("yaml")
                .on_change(|app: &mut App, _, v| app.extensions.bench_yaml = v),
            )),
        );

    let req_pane = col()
        .key("extensions-bench-req-col")
        .fade_scroll_y(cx, "extensions-bench-req-scroll", ui::Surface::Island)
        .pad_xy(tk.inset, tk.inset)
        .child(form::section(
            cx,
            "extensions-bench-target",
            "Target request",
            Some("Sent in scope, through the workspace pacer."),
            [
                form::stacked(
                    cx,
                    "extensions-bench-origin-row",
                    "Origin",
                    "",
                    ui::field(
                        cx,
                        "extensions-bench-origin",
                        "Target origin",
                        st.bench_origin.as_str(),
                    )
                    .placeholder("http://127.0.0.1:3000")
                    .on_change(|app, _, v| app.extensions.bench_origin = v)
                    .build(cx)
                    .w_full(),
                ),
                form::stacked(
                    cx,
                    "extensions-bench-headers-row",
                    "Extra insertion headers",
                    "Comma separated.",
                    ui::field(
                        cx,
                        "extensions-bench-headers",
                        "Extra insertion headers",
                        st.bench_extra_headers.as_str(),
                    )
                    .placeholder("X-Forwarded-Host, X-Original-URL")
                    .on_change(|app, _, v| app.extensions.bench_extra_headers = v)
                    .build(cx)
                    .w_full(),
                ),
                form::stacked(
                    cx,
                    "extensions-bench-raw-row",
                    "Raw request",
                    "",
                    ui::text_area(
                        "extensions-bench-raw",
                        "Raw HTTP request",
                        st.bench_raw_request.as_str(),
                    )
                    .mono()
                    .height(140.0)
                    .on_change(|app: &mut App, _, v: String| app.extensions.bench_raw_request = v)
                    .build(cx),
                ),
            ],
        ));

    let editors_h = match size {
        Size::Compact => 420.0,
        Size::Regular => 340.0,
        Size::Wide => 380.0,
    };
    let editors = col().w_full().h(editors_h).shrink(0.0).child(
        split(app, "extensions-bench-split", (width, editors_h))
            .stack(size == Size::Compact)
            .build(cx, yaml_pane, req_pane, |s| {
                s.extensions.splits.at("extensions-bench-split")
            }),
    );

    let mut results = col()
        .key("extensions-bench-results")
        .w_full()
        .pad_xy(tk.inset, tk.inset)
        .gap(space::XL);
    if st.bench_busy {
        results = results.child(role::body(t, "Sending probes…").color(t.colors.text_muted));
    } else if let Some(err) = &st.bench_error {
        results = results.child(
            row()
                .key("extensions-bench-err")
                .w_full()
                .gap(tk.gap)
                .align(Align::Center)
                .child(
                    role::body(t, err.as_str())
                        .color(t.colors.danger)
                        .min_w(0.0)
                        .grow(1.0),
                )
                .child(
                    ui::button(cx, "extensions-bench-retry", "Retry", Kind::Quiet)
                        .disabled(app.host.is_none())
                        .on_press(|app: &mut App, _| run_active_bench_action(app))
                        .build(cx),
                ),
        );
    } else if let Some(report) = &st.bench_report {
        let baseline = report
            .baseline_status
            .map_or_else(|| "No response".to_string(), |s| format!("HTTP {s}"));
        let (verdict, color) = if !report.issues.is_empty() {
            ("Issue confirmed", t.colors.danger)
        } else if report.steps.iter().any(|s| s.matched) {
            ("Probes matched, nothing confirmed", t.colors.warning)
        } else {
            ("No issue confirmed", t.colors.success)
        };
        results = results.child(form::section(
            cx,
            "extensions-bench-verdict",
            "Verdict",
            None,
            [
                form::row(
                    cx,
                    "extensions-bench-verdict-row",
                    size,
                    "Result",
                    "",
                    super::workflows::value(t, verdict).color(color),
                ),
                form::row(
                    cx,
                    "extensions-bench-baseline",
                    size,
                    "Baseline",
                    if report.baseline_matched {
                        "It already matched, so probes were skipped."
                    } else {
                        ""
                    },
                    super::workflows::value(t, baseline),
                ),
                form::row(
                    cx,
                    "extensions-bench-sent",
                    size,
                    "Requests sent",
                    "",
                    ui::text::figure(t, report.requests_sent.to_string()),
                ),
            ],
        ));
        if !report.issues.is_empty() {
            let issues: Vec<El<App>> = report
                .issues
                .iter()
                .enumerate()
                .map(|(i, issue)| {
                    let proof = if issue.evidence.is_empty() {
                        issue.detail.clone()
                    } else {
                        format!("{} Evidence: {}", issue.detail, issue.evidence.join("; "))
                    };
                    col()
                        .key(format!("extensions-bench-issue-{i}"))
                        .w_full()
                        .pad_xy(0.0, tk.gap)
                        .gap(space::XXS)
                        .child(
                            row()
                                .w_full()
                                .gap(tk.gap)
                                .child(role::body_strong(t, issue.title.as_str()).min_w(0.0))
                                .child(role::label(t, capitalized(&issue.severity)).color(
                                    super::workflows::tone_ink(t, severity_tone(&issue.severity)),
                                ))
                                .child(role::label(
                                    t,
                                    format!("{:?} confidence", issue.confidence),
                                )),
                        )
                        .child(role::body(t, proof))
                })
                .collect();
            results = results.child(form::section(
                cx,
                "extensions-bench-issues",
                "Issues",
                None,
                issues,
            ));
        }
        if !report.steps.is_empty() {
            let results_w = width - 2.0 * tk.inset;
            let (point_w, match_w, st_w, len_w) = (140.0, 72.0, 64.0, 80.0);
            let cols: [super::workflows::Column; 5] = [
                ("Insertion point", point_w, false),
                ("Match", match_w, false),
                ("Status", st_w, true),
                ("Length", len_w, true),
                (
                    "Request",
                    super::workflows::flex_w(results_w, &[point_w, match_w, st_w, len_w]),
                    false,
                ),
            ];
            let mut steps = col().key("extensions-bench-steps").w_full();
            for (idx, step) in report.steps.iter().enumerate() {
                let req = format!("{} {}", step.method, step.url);
                let tip = format!("Payload {}\n{}", step.payload, step.evidence);
                let cells = [
                    grid::cell(
                        &ink,
                        0,
                        point_w,
                        Some(super::workflows::cell_words(
                            t,
                            step.insertion_point
                                .clone()
                                .unwrap_or_else(|| "Request".to_string()),
                            ink.body,
                        )),
                    ),
                    grid::cell(
                        &ink,
                        1,
                        match_w,
                        Some(if step.matched {
                            super::workflows::cell_words(t, "Match", t.colors.warning)
                        } else {
                            super::workflows::cell_words(t, "None", ink.muted)
                        }),
                    ),
                    grid::cell(
                        &ink,
                        2,
                        st_w,
                        Some(
                            grid::data(
                                &ink,
                                step.status
                                    .map_or_else(|| "—".to_string(), |c| c.to_string()),
                                ink.body,
                            )
                            .text_align(TextAlign::End),
                        ),
                    ),
                    grid::cell(
                        &ink,
                        3,
                        len_w,
                        Some(
                            grid::data(&ink, step.length.to_string(), ink.body)
                                .text_align(TextAlign::End),
                        ),
                    ),
                    grid::cell(
                        &ink,
                        4,
                        cols[4].1,
                        Some(grid::data(&ink, req, ink.body).tooltip(tip)),
                    ),
                ];
                steps = steps.child(
                    grid::row_of(&ink, false, None, 0.0, cells)
                        .key(format!("extensions-bench-step-{idx}")),
                );
            }
            results = results.child(
                col()
                    .key("extensions-bench-steps-section")
                    .w_full()
                    .gap(tk.gap)
                    .child(ui::text::title(t, "Probe steps"))
                    .child(super::workflows::table_head(
                        cx,
                        "extensions-bench-steps-head",
                        &cols,
                    ))
                    .child(steps),
            );
        }
    } else {
        results = results.child(
            role::body(t, "Run sends the check's probes to the target and shows the baseline, each probe and the proof. Nothing is saved as a finding.")
                .color(t.colors.text_muted),
        );
    }

    col()
        .key("extensions-bench-tab")
        .grow(1.0)
        .h(0.0)
        .w_full()
        .child(bar)
        .child(ui::divider(t))
        .child(editors)
        .child(ui::divider(t))
        .child(
            col()
                .w_full()
                .grow(1.0)
                .h(0.0)
                .fade_scroll_y(cx, "extensions-bench-results-scroll", ui::Surface::Island)
                .child(results),
        )
}

// ---- Unit tests --------------------------------------------------------------------------

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;
    use penta_core::{TrafficScheme, TrafficState, TrafficTool};

    #[test]
    fn installed_lists_scripts_and_checks_and_flags_broken_yaml() {
        let mut st = State {
            scripts: vec![ScriptRecord {
                id: "s1".into(),
                name: "Inspect message".into(),
                source: "function run(m) return m end".into(),
                updated_at_ms: 1,
            }],
            templates: vec![
                AuditTemplateRecord {
                    id: "good".into(),
                    name: "Server banner".into(),
                    severity: "low".into(),
                    enabled: false,
                    yaml_text: sample_audit_template_yaml().to_string(),
                    updated_at_ms: 2,
                },
                AuditTemplateRecord {
                    id: "bad".into(),
                    name: "Broken".into(),
                    severity: "high".into(),
                    enabled: true,
                    yaml_text: "id: [".into(),
                    updated_at_ms: 3,
                },
            ],
            ..State::default()
        };
        let rows = installed_rows(&st);
        assert_eq!(rows.len(), 3);
        assert_eq!(rows[0].enabled, None, "scripts have no on switch");
        assert_eq!(rows[1].enabled, Some(false));
        assert!(rows[1].error.is_none());
        assert!(
            rows[2].error.is_some(),
            "a check that does not parse reads Invalid"
        );

        st.installed_query = "passive".into();
        let rows = installed_rows(&st);
        assert!(rows.iter().all(|r| r.kind == "Passive check"));
        assert_eq!(rows.len(), 2);
    }

    #[test]
    fn luau_script_storage_enforces_caps_and_executes_sandboxed() {
        let store = WorkspaceStore::open_in_memory().expect("store");
        assert!(load_scripts(&store).expect("empty").is_empty());

        // Rejects empty name and oversized script (> 64 KiB).
        assert!(upsert_script(&store, None, "   ", "function run(m) return 1 end".into()).is_err());
        assert!(upsert_script(&store, None, "big", "a".repeat(MAX_SCRIPT_BYTES + 1)).is_err());

        // Create, update, list, delete round-trip.
        let saved = upsert_script(
            &store,
            None,
            " Inspect URL ",
            "function run(m) return { url = m.url, n = #(m.body or '') } end".into(),
        )
        .expect("create");
        assert_eq!(saved.name, "Inspect URL");

        let updated = upsert_script(
            &store,
            Some(saved.id.clone()),
            "Inspect URL v2",
            saved.source.clone(),
        )
        .expect("update");
        assert_eq!(updated.id, saved.id);
        assert_eq!(load_scripts(&store).expect("list").len(), 1);

        // Execute Luau hook against sample message.
        let msg = sample_script_message();
        let out = run_luau_http_hook(&updated.source, "run", &msg).expect("run luau");
        assert_eq!(out["url"], "http://127.0.0.1:3000/api/invoices/101");
        assert!(out["n"].as_u64().unwrap_or(0) > 0);

        // Infinite loop is terminated by instruction budget.
        let hang = "function run(m) while true do end end";
        assert!(run_luau_http_hook(hang, "run", &msg).is_err());

        assert!(delete_script(&store, &saved.id).expect("delete"));
        assert!(load_scripts(&store).expect("empty after delete").is_empty());
    }

    #[test]
    fn yaml_templates_validate_and_passive_check_run_persists_matches() {
        let passive = parse_yaml_template(sample_audit_template_yaml()).expect("passive sample");
        assert!(passive.active.is_none());

        let active = parse_yaml_template(sample_active_template_yaml()).expect("active sample");
        assert!(active.active.is_some());

        assert!(parse_yaml_template("not: [valid: yaml").is_err());

        // Offline check evaluation over stored traffic + KV persistence.
        let dir = tempfile::tempdir().expect("tempdir");
        let store = WorkspaceStore::open_in_memory().expect("store");
        let blobs = BlobStore::open(dir.path().join("blobs")).expect("blobs");

        let mk = |path: &str, body: &str| TrafficRecord {
            id: 0,
            timestamp_ms: 1,
            method: "GET".to_string(),
            host: "shop.test:443".to_string(),
            path: path.to_string(),
            status_code: 500,
            request_blob_hash: None,
            response_blob_hash: Some(
                blobs
                    .put(body.as_bytes(), &penta_core::blobs::pin())
                    .expect("blob"),
            ),
            request_headers_json: "{}".to_string(),
            response_headers_json: "{}".to_string(),
            scheme: TrafficScheme::Https,
            tool: TrafficTool::Proxy,
            http_version: "HTTP/1.1".to_string(),
            state: TrafficState::Complete,
            state_reason: String::new(),
        };
        let hit_id = store
            .record_traffic(&mk("/debug", "Error: Werkzeug Debugger active"))
            .expect("hit");
        store.record_traffic(&mk("/ok", "All good")).expect("miss");

        let (matches, done, stopped) = evaluate_history_offline(
            &store,
            &blobs,
            std::slice::from_ref(&passive),
            &[],
            100,
            42,
            &AtomicBool::new(false),
        )
        .expect("eval");
        assert!(!stopped);
        assert_eq!(done, 2);
        assert_eq!(matches.len(), 1);
        assert_eq!(matches[0].traffic_id, hit_id);

        let persisted = append_check_matches(&store, &matches).expect("append");
        assert_eq!(persisted.len(), 1);
        assert_eq!(load_check_matches(&store).len(), 1);
        assert_eq!(clear_check_matches(&store).expect("clear"), 1);
        assert!(load_check_matches(&store).is_empty());

        // Active Check Bench request parser resolves relative path + Host header.
        let req = build_audit_request(DEFAULT_BENCH_RAW, "").expect("audit req");
        assert_eq!(req.method, "GET");
        assert_eq!(req.url, "http://127.0.0.1:3000/?q=test");
    }
}
