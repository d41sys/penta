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
use weft::kit::{Banner, Checkbox, CodeEditor, MenuOption, Tone};
use weft::{Act, Align, Builtin, Cx, El, Role, col, el, row, text_area, wrap_row};

use crate::App;
use crate::host::{Host, now_ms, record_url};
use crate::http_text::parse_request;
use crate::panes::Pane;
use crate::ui::{self, Item, Kind, Size, Tokens, space, text as role};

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
    LuauScripts,
    YamlTemplates,
    CheckRuns,
    ActiveCheckBench,
}

impl ExtensionsTab {
    const LABELS: [&'static str; 4] = [
        "Luau Scripts",
        "YAML Templates",
        "Check Runs",
        "Active Check Bench",
    ];

    fn index(self) -> usize {
        match self {
            Self::LuauScripts => 0,
            Self::YamlTemplates => 1,
            Self::CheckRuns => 2,
            Self::ActiveCheckBench => 3,
        }
    }

    fn from_index(idx: usize) -> Self {
        match idx {
            1 => Self::YamlTemplates,
            2 => Self::CheckRuns,
            3 => Self::ActiveCheckBench,
            _ => Self::LuauScripts,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum OpenMenu {
    SubTab,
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

    // Active Check Bench
    bench_yaml: String,
    bench_origin: String,
    bench_raw_request: String,
    bench_extra_headers: String,
    bench_busy: bool,
    bench_error: Option<String>,
    bench_report: Option<CustomCheckTestReport>,
}

impl Default for State {
    fn default() -> Self {
        let initial_yaml = sample_audit_template_yaml().to_string();
        let yaml_validation = parse_yaml_template(&initial_yaml);
        let bench_yaml = sample_active_template_yaml().to_string();
        Self {
            tab: ExtensionsTab::LuauScripts,
            open_menu: None,
            loaded: false,
            history_choices: Vec::new(),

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

            bench_yaml,
            bench_origin: "http://127.0.0.1:3000".to_string(),
            bench_raw_request: DEFAULT_BENCH_RAW.to_string(),
            bench_extra_headers: String::new(),
            bench_busy: false,
            bench_error: None,
            bench_report: None,
        }
    }
}

impl State {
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
                (scripts, templates, hosts, matches, history_rows, errors)
            })
            .await
            .map_err(|e| e.to_string())
        },
        |app, _, res| match res {
            Ok((scripts, templates, hosts, matches, history_rows, errors)) => {
                for err in errors {
                    app.toast(Tone::Danger, format!("Failed to load {err}"));
                }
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

pub fn view(app: &App, cx: &Cx) -> El<App> {
    let t = cx.theme();
    let tk = Tokens::of(t);
    let width = app.pane_width(cx, Pane::Extensions).max(320.0);
    let size = Size::of(width);

    let subtab = ui::segmented(
        "extensions-subtab",
        "Extensions section",
        ExtensionsTab::LABELS,
    )
    .selected(Some(app.extensions.tab.index()))
    .on_select(|app, _, idx| {
        app.extensions.tab = ExtensionsTab::from_index(idx);
        app.extensions.open_menu = None;
    })
    .fold(
        size,
        app.extensions.open_menu == Some(OpenMenu::SubTab),
        |app, open| {
            app.extensions.open_menu = open.then_some(OpenMenu::SubTab);
        },
    )
    .build(cx);

    let subtab_w = if size == Size::Compact { 180.0 } else { 460.0 };
    let count_label = match app.extensions.tab {
        ExtensionsTab::LuauScripts => format!("{} scripts", app.extensions.scripts.len()),
        ExtensionsTab::YamlTemplates => format!("{} templates", app.extensions.templates.len()),
        ExtensionsTab::CheckRuns => format!("{} matches", app.extensions.check_matches.len()),
        ExtensionsTab::ActiveCheckBench => {
            format!("{} active", app.extensions.active_templates().len())
        }
    };
    let count_tag = ui::tag(cx, count_label.clone(), Tone::Neutral);
    let count_w = ui::text_w(tk.text.label.size, &count_label) + 20.0;

    let refresh_btn = ui::icon_button(cx, "extensions-refresh", "Refresh", Builtin::Refresh)
        .on_press(|app, _| refresh_workspace_data(app))
        .build(cx);

    let tb = ui::toolbar("extensions-toolbar", width)
        .start(Item::new(subtab, subtab_w))
        .end(Item::new(count_tag, count_w).fold(
            1,
            MenuOption::new(count_label).on_press(|app, _| refresh_workspace_data(app)),
        ))
        .end(Item::new(refresh_btn, tk.control_h))
        .build(app, cx);

    let body = match app.extensions.tab {
        ExtensionsTab::LuauScripts => view_luau_scripts(app, cx, size),
        ExtensionsTab::YamlTemplates => view_yaml_templates(app, cx, size),
        ExtensionsTab::CheckRuns => view_check_runs(app, cx, size),
        ExtensionsTab::ActiveCheckBench => view_active_bench(app, cx, size),
    };

    col()
        .key("extensions-root")
        .w_full()
        .h_full()
        .child(tb)
        .child(ui::divider(t))
        .child(body)
}

// ---- Sub-tab 1: Luau Scripts -------------------------------------------------------------

fn view_luau_scripts(app: &App, cx: &Cx, size: Size) -> El<App> {
    let t = cx.theme();
    let tk = Tokens::of(t);

    // Left script library list
    let mut left_list = col().key("extensions-scripts-list").w_full();
    left_list = left_list.child(ui::section_header(
        cx,
        "extensions-scripts-head",
        "Saved Scripts",
        [ui::button(cx, "extensions-script-new", "New", Kind::Quiet)
            .icon(Builtin::Plus)
            .on_press(|app, _| app.extensions.select_script(None))
            .build(cx)],
    ));
    if app.extensions.scripts.is_empty() {
        left_list = left_list.child(
            row()
                .pad_xy(tk.inset, tk.block)
                .child(role::caption(t, "No saved scripts yet.")),
        );
    } else {
        for script in &app.extensions.scripts {
            let selected = app.extensions.selected_script_id.as_deref() == Some(script.id.as_str());
            let script_clone = script.clone();
            let mut item = row()
                .key(format!("extensions-script-row-{}", script.id))
                .role(Role::ListItem)
                .w_full()
                .h(tk.row_h)
                .pad_xy(tk.inset, 0.0)
                .gap(space::SM)
                .align(Align::Center)
                .hover_fill(if selected {
                    ui::color::selection(t)
                } else {
                    ui::color::hover(t)
                })
                .on_press(move |app: &mut App| app.extensions.select_script(Some(&script_clone)))
                .child(
                    role::body_strong(t, script.name.clone())
                        .tooltip(script.name.clone())
                        .min_w(0.0)
                        .grow(1.0),
                )
                .child(role::caption(t, format!("{} B", script.source.len())));
            if selected {
                item = item.fill(ui::color::selection(t));
            }
            left_list = left_list.child(item).child(ui::divider(t));
        }
    }

    let left_pane = if size == Size::Compact {
        col()
            .key("extensions-scripts-left")
            .w_full()
            .h(140.0)
            .scroll_y()
            .child(left_list)
    } else {
        col()
            .key("extensions-scripts-left-wide")
            .w(230.0)
            .shrink(0.0)
            .h_full()
            .scroll_y()
            .child(left_list)
    };

    // Right script editor + runner
    let has_selected = app.extensions.selected_script_id.is_some();
    let name_bar = row()
        .key("extensions-script-bar")
        .shrink(0.0)
        .w_full()
        .pad_xy(tk.inset, space::SM)
        .gap(tk.gap)
        .align(Align::Center)
        .child(
            ui::field(
                cx,
                "extensions-script-name",
                "Script name",
                app.extensions.script_name.as_str(),
            )
            .placeholder("Script name")
            .on_change(|app, _, v| app.extensions.script_name = v)
            .build(cx)
            .grow(1.0)
            .min_w(0.0),
        )
        .child(
            ui::field(
                cx,
                "extensions-script-entry",
                "Entry fn",
                app.extensions.script_entry.as_str(),
            )
            .placeholder("run")
            .on_change(|app, _, v| app.extensions.script_entry = v)
            .build(cx)
            .w(96.0),
        )
        .child(
            ui::button(cx, "extensions-script-save", "Save", Kind::Primary)
                .disabled(app.extensions.script_name.trim().is_empty())
                .on_press(|app, _| save_script_action(app, false))
                .build(cx),
        )
        .children((size != Size::Compact).then(|| {
            ui::button(cx, "extensions-script-dup", "Duplicate", Kind::Quiet)
                .disabled(!has_selected)
                .on_press(|app, _| save_script_action(app, true))
                .build(cx)
        }))
        .child(
            ui::button(cx, "extensions-script-del", "Delete", Kind::Danger)
                .disabled(!has_selected)
                .on_press(|app, _| delete_script_action(app))
                .build(cx),
        );

    let editor = ui::code_editor(
        cx,
        "extensions-luau-ed",
        CodeEditor::new(
            "extensions-luau-source",
            "Luau script source",
            app.extensions.script_source.as_str(),
        )
        .language("lua")
        .on_change(|app: &mut App, _, next| app.extensions.script_source = next),
    );

    let mut history_opts = vec!["Sample exchange (GET /api/invoices/101)".to_string()];
    history_opts.extend(
        app.extensions
            .history_choices
            .iter()
            .map(|h| h.label.clone()),
    );

    let run_bar = row()
        .key("extensions-script-runbar")
        .shrink(0.0)
        .w_full()
        .pad_xy(tk.inset, space::SM)
        .gap(tk.gap)
        .align(Align::Center)
        .child(role::label(t, "Message"))
        .child(
            ui::select("extensions-script-msg", "Target exchange")
                .options(history_opts)
                .selected(Some(app.extensions.script_history_idx))
                .open(app.extensions.open_menu == Some(OpenMenu::ScriptHistory))
                .on_open(|app, open| {
                    app.extensions.open_menu = open.then_some(OpenMenu::ScriptHistory);
                })
                .on_choose(|app, idx| app.extensions.script_history_idx = idx)
                .max_w(if size == Size::Compact { 180.0 } else { 360.0 })
                .build(cx),
        )
        .child(el().grow(1.0))
        .child(
            ui::button(
                cx,
                "extensions-script-run",
                if app.extensions.script_running {
                    "Running…"
                } else {
                    "Run Script"
                },
                Kind::Quiet,
            )
            .icon(Builtin::Play)
            .disabled(app.extensions.script_running)
            .on_press(|app, _| run_script_action(app))
            .build(cx),
        );

    let output_panel = match &app.extensions.script_output {
        Some(out) if out.failed => col()
            .key("extensions-script-out-err")
            .shrink(0.0)
            .w_full()
            .pad_xy(tk.inset, space::SM)
            .child(
                Banner::callout(
                    "extensions-script-err-banner",
                    Tone::Danger,
                    out.output_pretty.clone(),
                )
                .title(format!("Script error ({} ms)", out.duration_ms))
                .build(cx),
            ),
        Some(out) => col()
            .key("extensions-script-out-ok")
            .shrink(0.0)
            .w_full()
            .h(180.0)
            .child(ui::section_header(
                cx,
                "extensions-script-out-head",
                "Script Result",
                [ui::tag(cx, format!("{} ms", out.duration_ms), Tone::Success)],
            ))
            .child(ui::code_editor(
                cx,
                "extensions-script-result",
                CodeEditor::new(
                    "extensions-script-result-ed",
                    "JSON Output",
                    out.output_pretty.as_str(),
                )
                .language("json")
                .read_only(true),
            )),
        None => col()
            .key("extensions-script-out-idle")
            .shrink(0.0)
            .w_full()
            .align(Align::Start)
            .pad_xy(tk.inset, space::SM)
            .child(
                role::body(
                    t,
                    "Output appears here. Scripts run sandboxed (no OS/network access) with a hard instruction budget.",
                )
                .color(t.colors.text_muted),
            ),
    };

    let right_pane = col()
        .key("extensions-scripts-right")
        .grow(1.0)
        .child(name_bar)
        .child(ui::divider(t))
        .child(editor)
        .child(ui::divider(t))
        .child(run_bar)
        .child(ui::divider(t))
        .child(output_panel);
    let right_pane = if size == Size::Compact {
        right_pane.h(0.0).w_full()
    } else {
        right_pane.w(0.0).min_w(0.0).h_full()
    };

    if size == Size::Compact {
        col()
            .key("extensions-luau-tab")
            .grow(1.0)
            .h(0.0)
            .w_full()
            .child(left_pane)
            .child(ui::divider(t))
            .child(right_pane)
    } else {
        row()
            .key("extensions-luau-tab")
            .grow(1.0)
            .h(0.0)
            .w_full()
            .child(left_pane)
            .child(ui::vdivider(t))
            .child(right_pane)
    }
}

// ---- Sub-tab 2: YAML Templates -----------------------------------------------------------

fn view_yaml_templates(app: &App, cx: &Cx, size: Size) -> El<App> {
    let t = cx.theme();
    let tk = Tokens::of(t);

    // Left list of saved audit templates
    let mut list_col = col().key("extensions-tpl-list").w_full();
    list_col = list_col.child(ui::section_header(
        cx,
        "extensions-tpl-list-head",
        "YAML Checks",
        [ui::tag(
            cx,
            format!("{} saved", app.extensions.templates.len()),
            Tone::Neutral,
        )],
    ));

    if app.extensions.templates.is_empty() {
        list_col = list_col.child(
            col()
                .w_full()
                .align(Align::Start)
                .pad_xy(tk.inset, tk.block)
                .child(
                    role::body(t, "No YAML templates saved yet. Load a sample and save.")
                        .color(t.colors.text_muted),
                ),
        );
    } else {
        for tpl in &app.extensions.templates {
            let selected = app.extensions.selected_template_id.as_deref() == Some(tpl.id.as_str());
            let is_active = parse_yaml_template(&tpl.yaml_text)
                .ok()
                .is_some_and(|p| p.active.is_some());
            let tpl_click = tpl.clone();
            let tpl_del = tpl.id.clone();

            let mut item = row()
                .key(format!("extensions-tpl-row-{}", tpl.id))
                .role(Role::ListItem)
                .w_full()
                .h(tk.row_h + space::XS)
                .pad_xy(tk.inset, 0.0)
                .gap(space::SM)
                .align(Align::Center)
                .hover_fill(if selected {
                    ui::color::selection(t)
                } else {
                    ui::color::hover(t)
                })
                .on_press(move |app: &mut App| app.extensions.select_template(&tpl_click))
                .child(
                    role::body_strong(t, tpl.name.clone())
                        .tooltip(tpl.name.clone())
                        .min_w(0.0)
                        .grow(1.0),
                )
                .child(ui::tag(
                    cx,
                    if is_active { "Active" } else { "Passive" },
                    if is_active {
                        Tone::Accent
                    } else {
                        Tone::Neutral
                    },
                ))
                .child(ui::tag(
                    cx,
                    tpl.severity.clone(),
                    severity_tone(&tpl.severity),
                ))
                .child(
                    ui::icon_button(
                        cx,
                        &format!("extensions-tpl-del-{}", tpl.id),
                        &format!("Delete {}", tpl.name),
                        Builtin::Trash,
                    )
                    .on_press(move |app, _| delete_yaml_template_action(app, tpl_del.clone()))
                    .build(cx),
                );
            if selected {
                item = item.fill(ui::color::selection(t));
            }
            list_col = list_col.child(item).child(ui::divider(t));
        }
    }

    let left_pane = if size == Size::Compact {
        col()
            .key("extensions-tpl-left")
            .w_full()
            .h(160.0)
            .scroll_y()
            .child(list_col)
    } else {
        col()
            .key("extensions-tpl-left")
            .w(290.0)
            .shrink(0.0)
            .h_full()
            .scroll_y()
            .child(list_col)
    };

    // Right YAML editor with live validation
    let action_bar = wrap_row()
        .key("extensions-tpl-actions")
        .shrink(0.0)
        .w_full()
        .pad_xy(tk.inset, space::SM)
        .gap(tk.gap)
        .align(Align::Center)
        .child(
            ui::button(
                cx,
                "extensions-tpl-sample-passive",
                "Load Sample Passive",
                Kind::Quiet,
            )
            .on_press(|app, _| {
                app.extensions.selected_template_id = None;
                app.extensions.yaml_enabled = true;
                app.extensions
                    .set_yaml_draft(sample_audit_template_yaml().to_string());
            })
            .build(cx),
        )
        .child(
            ui::button(
                cx,
                "extensions-tpl-sample-active",
                "Load Sample Active",
                Kind::Quiet,
            )
            .on_press(|app, _| {
                app.extensions.selected_template_id = None;
                app.extensions.yaml_enabled = true;
                app.extensions
                    .set_yaml_draft(sample_active_template_yaml().to_string());
            })
            .build(cx),
        )
        .child(
            Checkbox::new("extensions-tpl-enabled", "Enabled")
                .state(app.extensions.yaml_enabled)
                .on_change(|app: &mut App, _, c| app.extensions.yaml_enabled = c.is_on())
                .build(cx),
        )
        .child(
            ui::button(cx, "extensions-tpl-save", "Save", Kind::Primary)
                .disabled(app.extensions.yaml_validation.is_err())
                .on_press(|app, _| save_yaml_template_action(app))
                .build(cx),
        );

    let validation_banner = match &app.extensions.yaml_validation {
        Ok(parsed) => {
            let mode = if parsed.active.is_some() {
                "Active (runs in scans & bench)"
            } else {
                "Passive (runs offline over history)"
            };
            let summary = format!(
                "id: {} — name: {} — severity: {} — {}",
                parsed.id, parsed.name, parsed.severity, mode
            );
            col()
                .key("extensions-yaml-valid")
                .shrink(0.0)
                .w_full()
                .align(Align::Start)
                .pad_xy(tk.inset, space::SM)
                .gap(space::XS)
                .child(
                    row()
                        .w_full()
                        .gap(space::SM)
                        .align(Align::Center)
                        .child(ui::tag(cx, "YAML valid", Tone::Success))
                        .child(
                            role::data_muted(t, parsed.id.as_str())
                                .min_w(0.0)
                                .tooltip(parsed.id.clone()),
                        ),
                )
                .child(role::body(t, summary).color(t.colors.text_muted))
        }
        Err(err) => col()
            .key("extensions-yaml-invalid")
            .shrink(0.0)
            .w_full()
            .align(Align::Start)
            .pad_xy(tk.inset, space::SM)
            .gap(space::XS)
            .child(ui::tag(cx, "YAML syntax / schema error", Tone::Danger))
            .child(role::body(t, err.as_str()).color(t.colors.danger)),
    };

    let yaml_editor = ui::code_editor(
        cx,
        "extensions-yaml-ed",
        CodeEditor::new(
            "extensions-yaml-source",
            "YAML Check Template",
            app.extensions.yaml_draft.as_str(),
        )
        .language("yaml")
        .on_change(|app: &mut App, _, next| app.extensions.set_yaml_draft(next)),
    );

    let right_pane = col()
        .key("extensions-tpl-right")
        .grow(1.0)
        .child(action_bar)
        .child(validation_banner)
        .child(ui::divider(t))
        .child(yaml_editor);
    let right_pane = if size == Size::Compact {
        right_pane.h(0.0).w_full()
    } else {
        right_pane.w(0.0).min_w(0.0).h_full()
    };

    if size == Size::Compact {
        col()
            .key("extensions-yaml-tab")
            .grow(1.0)
            .h(0.0)
            .w_full()
            .child(left_pane)
            .child(ui::divider(t))
            .child(right_pane)
    } else {
        row()
            .key("extensions-yaml-tab")
            .grow(1.0)
            .h(0.0)
            .w_full()
            .child(left_pane)
            .child(ui::vdivider(t))
            .child(right_pane)
    }
}

// ---- Sub-tab 3: Check Runs ---------------------------------------------------------------

fn view_check_runs(app: &App, cx: &Cx, size: Size) -> El<App> {
    let t = cx.theme();
    let tk = Tokens::of(t);

    // Config panel (templates, hosts, limit, Run / Stop)
    let mut cfg_col = col()
        .key("extensions-runs-cfg")
        .w_full()
        .pad_xy(tk.inset, tk.block)
        .gap(tk.block);

    let mut tpl_box = col().w_full().align(Align::Start).gap(space::XS);
    tpl_box = tpl_box.child(role::body_strong(t, "Passive YAML Templates"));
    let passive = app.extensions.passive_templates();
    if passive.is_empty() {
        tpl_box = tpl_box.child(
            role::body(
                t,
                "No passive templates saved. Create one under YAML Templates.",
            )
            .color(t.colors.text_muted),
        );
    } else {
        for tpl in passive {
            let checked = app.extensions.chosen_templates.contains(&tpl.id);
            let id_cb = tpl.id.clone();
            tpl_box = tpl_box.child(
                row()
                    .w_full()
                    .gap(space::SM)
                    .align(Align::Center)
                    .child(
                        Checkbox::new(format!("extensions-run-tpl-{}", tpl.id), tpl.name.as_str())
                            .state(checked)
                            .on_change(move |app: &mut App, _, c| {
                                if c.is_on() {
                                    app.extensions.chosen_templates.insert(id_cb.clone());
                                } else {
                                    app.extensions.chosen_templates.remove(&id_cb);
                                }
                            })
                            .build(cx),
                    )
                    .child(el().grow(1.0))
                    .child(ui::tag(
                        cx,
                        tpl.severity.clone(),
                        severity_tone(&tpl.severity),
                    )),
            );
        }
    }

    let mut host_box = col().w_full().gap(space::XS);
    host_box = host_box.child(role::body_strong(t, "Hosts (none selected = all)"));
    if app.extensions.hosts.is_empty() {
        host_box = host_box.child(role::caption(t, "No captured traffic hosts yet."));
    } else {
        for host in &app.extensions.hosts {
            let checked = app.extensions.chosen_hosts.contains(host);
            let h_cb = host.clone();
            host_box = host_box.child(
                Checkbox::new(format!("extensions-run-host-{host}"), host.as_str())
                    .state(checked)
                    .on_change(move |app: &mut App, _, c| {
                        if c.is_on() {
                            app.extensions.chosen_hosts.insert(h_cb.clone());
                        } else {
                            app.extensions.chosen_hosts.remove(&h_cb);
                        }
                    })
                    .build(cx),
            );
        }
    }

    let run_controls = row()
        .w_full()
        .gap(tk.gap)
        .align(Align::Center)
        .child(
            ui::field(
                cx,
                "extensions-run-limit",
                "Max exchanges",
                app.extensions.check_limit_text.as_str(),
            )
            .placeholder("1000")
            .on_change(|app, _, v| app.extensions.check_limit_text = v)
            .build(cx)
            .w(110.0),
        )
        .child(
            ui::button(
                cx,
                "extensions-run-start",
                if app.extensions.check_running {
                    "Running…"
                } else {
                    "Run over History"
                },
                Kind::Primary,
            )
            .icon(Builtin::Play)
            .disabled(app.extensions.check_running || app.extensions.chosen_templates.is_empty())
            .on_press(|app, _| start_check_run_action(app))
            .build(cx),
        )
        .children(app.extensions.check_running.then(|| {
            ui::button(cx, "extensions-run-stop", "Stop", Kind::Danger)
                .on_press(|app, _| stop_check_run_action(app))
                .build(cx)
        }));

    cfg_col = cfg_col
        .child(tpl_box)
        .child(ui::divider(t))
        .child(host_box)
        .child(ui::divider(t))
        .child(run_controls)
        .child(
            col().w_full().align(Align::Start).child(
                role::body(
                    t,
                    "Evaluates stored responses offline — zero network traffic is sent.",
                )
                .color(t.colors.text_muted),
            ),
        );

    let left_pane = if size == Size::Compact {
        col()
            .key("extensions-runs-left")
            .w_full()
            .h(220.0)
            .scroll_y()
            .child(cfg_col)
    } else {
        col()
            .key("extensions-runs-left")
            .w(300.0)
            .shrink(0.0)
            .h_full()
            .scroll_y()
            .child(cfg_col)
    };

    // Right matches view
    let mut header_trailing = Vec::new();
    if let Some(ref outcome) = app.extensions.last_run_outcome {
        header_trailing.push(ui::tag(
            cx,
            format!("{} checked · {} matched", outcome.done, outcome.matched),
            Tone::Accent,
        ));
    }
    header_trailing.push(
        ui::button(cx, "extensions-runs-clear", "Clear Results", Kind::Danger)
            .disabled(app.extensions.check_matches.is_empty())
            .on_press(|app, _| clear_check_results_action(app))
            .build(cx),
    );

    let matches_head = ui::section_header(
        cx,
        "extensions-runs-matches-head",
        "Matched Findings",
        header_trailing,
    );

    let mut matches_list = col().key("extensions-runs-matches").w_full();
    if app.extensions.check_matches.is_empty() {
        matches_list = matches_list.child(ui::empty_state(
            cx,
            "extensions-runs-empty",
            "No check matches yet",
            Some("Pick one or more passive YAML templates on the left and click Run over History."),
            None,
        ));
    } else {
        for (idx, m) in app.extensions.check_matches.iter().rev().enumerate() {
            let req_str = format!("{} {}{}", m.method, m.host, m.path);
            let ev_str = m.evidence.clone();
            matches_list = matches_list
                .child(
                    col()
                        .key(format!("extensions-match-{}-{idx}", m.traffic_id))
                        .w_full()
                        .pad_xy(tk.inset, space::SM)
                        .gap(space::XS)
                        .child(
                            row()
                                .w_full()
                                .gap(tk.gap)
                                .align(Align::Center)
                                .child(role::data_muted(t, format!("#{}", m.traffic_id)))
                                .child(
                                    role::body_strong(t, m.template_name.clone())
                                        .tooltip(m.template_id.clone())
                                        .min_w(0.0),
                                )
                                .child(ui::tag(cx, m.severity.clone(), severity_tone(&m.severity)))
                                .child(ui::tag(
                                    cx,
                                    format!("HTTP {}", m.status_code),
                                    Tone::Neutral,
                                ))
                                .child(
                                    role::data(t, req_str.clone())
                                        .tooltip(req_str)
                                        .min_w(0.0)
                                        .grow(1.0),
                                ),
                        )
                        .child(
                            role::caption(t, ev_str.clone())
                                .tooltip(ev_str)
                                .min_w(0.0)
                                .w_full(),
                        ),
                )
                .child(ui::divider(t));
        }
    }

    let right_pane = col()
        .key("extensions-runs-right")
        .grow(1.0)
        .child(matches_head)
        .child(
            col()
                .grow(1.0)
                .h(0.0)
                .w_full()
                .scroll_y()
                .child(matches_list),
        );
    let right_pane = if size == Size::Compact {
        right_pane.h(0.0).w_full()
    } else {
        right_pane.w(0.0).min_w(0.0).h_full()
    };

    if size == Size::Compact {
        col()
            .key("extensions-runs-tab")
            .grow(1.0)
            .h(0.0)
            .w_full()
            .child(left_pane)
            .child(ui::divider(t))
            .child(right_pane)
    } else {
        row()
            .key("extensions-runs-tab")
            .grow(1.0)
            .h(0.0)
            .w_full()
            .child(left_pane)
            .child(ui::vdivider(t))
            .child(right_pane)
    }
}

// ---- Sub-tab 4: Active Check Bench -------------------------------------------------------

fn view_active_bench(app: &App, cx: &Cx, size: Size) -> El<App> {
    let t = cx.theme();
    let tk = Tokens::of(t);

    let active_tpls: Vec<(String, String)> = app
        .extensions
        .active_templates()
        .into_iter()
        .map(|tpl| (tpl.name.clone(), tpl.yaml_text.clone()))
        .collect();
    let active_names: Vec<String> = active_tpls.iter().map(|(n, _)| n.clone()).collect();
    let active_yamls: Vec<String> = active_tpls.iter().map(|(_, y)| y.clone()).collect();

    let tpl_picker = (!active_names.is_empty()).then(|| {
        ui::select("extensions-bench-tpl", "Saved active template")
            .options(active_names)
            .open(app.extensions.open_menu == Some(OpenMenu::BenchTemplate))
            .on_open(|app, open| {
                app.extensions.open_menu = open.then_some(OpenMenu::BenchTemplate);
            })
            .on_choose(move |app, idx| {
                if let Some(yaml) = active_yamls.get(idx) {
                    app.extensions.bench_yaml = yaml.clone();
                    app.extensions.bench_error = None;
                }
            })
            .max_w(210.0)
            .build(cx)
    });

    let hist_labels: Vec<String> = app
        .extensions
        .history_choices
        .iter()
        .map(|h| h.label.clone())
        .collect();
    let hist_seeds: Vec<(String, String)> = app
        .extensions
        .history_choices
        .iter()
        .map(|h| (h.origin.clone(), h.raw_request.clone()))
        .collect();

    let history_picker = (!hist_labels.is_empty()).then(|| {
        ui::select("extensions-bench-hist", "Load from History")
            .options(hist_labels)
            .open(app.extensions.open_menu == Some(OpenMenu::BenchHistory))
            .on_open(|app, open| {
                app.extensions.open_menu = open.then_some(OpenMenu::BenchHistory);
            })
            .on_choose(move |app, idx| {
                if let Some((origin, raw)) = hist_seeds.get(idx) {
                    app.extensions.bench_origin = origin.clone();
                    app.extensions.bench_raw_request = raw.clone();
                    app.extensions.bench_error = None;
                }
            })
            .max_w(240.0)
            .build(cx)
    });

    let top_controls = wrap_row()
        .key("extensions-bench-controls")
        .shrink(0.0)
        .w_full()
        .pad_xy(tk.inset, space::SM)
        .gap(tk.gap)
        .align(Align::Center)
        .children(tpl_picker)
        .child(
            ui::button(
                cx,
                "extensions-bench-sample",
                "Load Active Sample",
                Kind::Quiet,
            )
            .on_press(|app, _| {
                app.extensions.bench_yaml = sample_active_template_yaml().to_string();
                app.extensions.bench_error = None;
            })
            .build(cx),
        )
        .children(history_picker)
        .child(
            ui::button(
                cx,
                "extensions-bench-run",
                if app.extensions.bench_busy {
                    "Running…"
                } else {
                    "Run Active Bench"
                },
                Kind::Primary,
            )
            .icon(Builtin::Play)
            .disabled(app.extensions.bench_busy || app.host.is_none())
            .on_press(|app, _| run_active_bench_action(app))
            .build(cx),
        );

    let active_valid = parse_yaml_template(&app.extensions.bench_yaml)
        .ok()
        .is_some_and(|p| p.active.is_some());
    let yaml_pane = col()
        .key("extensions-bench-yaml-col")
        .grow(1.0)
        .h(if size == Size::Compact { 200.0 } else { 240.0 })
        .w_full()
        .child(ui::section_header(
            cx,
            "extensions-bench-yaml-head",
            "Active YAML Check",
            [if active_valid {
                ui::tag(cx, "Active valid", Tone::Success)
            } else {
                ui::tag(cx, "Needs active YAML", Tone::Warning)
            }],
        ))
        .child(ui::code_editor(
            cx,
            "extensions-bench-yaml-ed",
            CodeEditor::new(
                "extensions-bench-yaml",
                "Active Check YAML",
                app.extensions.bench_yaml.as_str(),
            )
            .language("yaml")
            .on_change(|app: &mut App, _, v| app.extensions.bench_yaml = v),
        ));

    // Side by side the request column is half the pane: the two fields only share a line
    // when the pane is wide enough for both placeholders.
    let wide = size == Size::Wide;
    let target_fields = if wide { row() } else { col() };
    let fit = |field: El<App>| {
        if wide {
            field.grow(1.0).min_w(0.0)
        } else {
            field.w_full()
        }
    };
    let req_pane = col()
        .key("extensions-bench-req-col")
        .grow(1.0)
        .w_full()
        .pad_xy(tk.inset, space::SM)
        .gap(space::SM)
        .child(role::body_strong(
            t,
            "Target Request (scoped operator send)",
        ))
        .child(
            target_fields
                .w_full()
                .gap(tk.gap)
                .child(fit(ui::field(
                    cx,
                    "extensions-bench-origin",
                    "Target origin",
                    app.extensions.bench_origin.as_str(),
                )
                .placeholder("http://127.0.0.1:3000")
                .on_change(|app, _, v| app.extensions.bench_origin = v)
                .build(cx)))
                .child(fit(ui::field(
                    cx,
                    "extensions-bench-headers",
                    "Extra header points",
                    app.extensions.bench_extra_headers.as_str(),
                )
                .placeholder("X-Forwarded-Host, X-Original-URL")
                .on_change(|app, _, v| app.extensions.bench_extra_headers = v)
                .build(cx))),
        )
        .child(
            text_area("extensions-bench-raw")
                .label("Raw HTTP Request")
                .value(app.extensions.bench_raw_request.as_str())
                .family(weft::Family::Mono)
                .font_size(ui::text::data_size(t))
                .color(t.colors.text_body)
                .fill(ui::color::well(t))
                .pad(space::SM)
                .w_full()
                .h(140.0)
                .on_change(|app: &mut App, _, v: &str| {
                    app.extensions.bench_raw_request = v.to_string();
                }),
        );

    let editors = if size == Size::Compact {
        col()
            .w_full()
            .child(yaml_pane)
            .child(ui::divider(t))
            .child(req_pane)
    } else {
        row()
            .w_full()
            .child(yaml_pane)
            .child(ui::vdivider(t))
            .child(req_pane)
    };

    // Verdict & proof output section
    let mut results_col = col()
        .key("extensions-bench-results")
        .w_full()
        .pad_xy(tk.inset, tk.block)
        .gap(space::SM);

    if let Some(ref err) = app.extensions.bench_error {
        results_col = results_col.child(
            Banner::callout("extensions-bench-err", Tone::Danger, err.clone())
                .title("Active Check Bench failed")
                .build(cx),
        );
    }

    if let Some(ref report) = app.extensions.bench_report {
        let baseline_str = report
            .baseline_status
            .map_or_else(|| "no response".to_string(), |s| format!("HTTP {s}"));
        let baseline_note = if report.baseline_matched {
            " · baseline already matched (skipped)"
        } else {
            ""
        };
        let verdict_tone = if !report.issues.is_empty() {
            Tone::Danger
        } else if report.steps.iter().any(|s| s.matched) {
            Tone::Warning
        } else {
            Tone::Success
        };
        results_col = results_col.child(
            Banner::callout(
                "extensions-bench-verdict",
                verdict_tone,
                format!(
                    "Baseline: {baseline_str}{baseline_note} · {} probe request(s) sent · {} issue(s) confirmed",
                    report.requests_sent,
                    report.issues.len()
                ),
            )
            .title(if report.issues.is_empty() {
                "Verdict: No issue confirmed"
            } else {
                "Verdict: Issue confirmed"
            })
            .build(cx),
        );

        for (i, issue) in report.issues.iter().enumerate() {
            let proof = if issue.evidence.is_empty() {
                issue.detail.clone()
            } else {
                format!(
                    "{} — evidence: {}",
                    issue.detail,
                    issue.evidence.join(" | ")
                )
            };
            results_col = results_col.child(
                col()
                    .key(format!("extensions-bench-issue-{i}"))
                    .w_full()
                    .gap(space::XS)
                    .child(
                        row()
                            .w_full()
                            .gap(space::SM)
                            .align(Align::Center)
                            .child(role::body_strong(t, issue.title.clone()))
                            .child(ui::tag(
                                cx,
                                issue.severity.clone(),
                                severity_tone(&issue.severity),
                            ))
                            .child(ui::tag(cx, format!("{:?}", issue.confidence), Tone::Accent)),
                    )
                    .child(role::body(t, proof)),
            );
        }

        if !report.steps.is_empty() {
            results_col = results_col.child(role::body_strong(t, "Probe Steps"));
            for (idx, step) in report.steps.iter().enumerate() {
                let point = step
                    .insertion_point
                    .as_deref()
                    .unwrap_or("request")
                    .to_string();
                let req_summary = format!("{} {}", step.method, step.url);
                let status_str = step
                    .status
                    .map_or_else(|| "—".to_string(), |c| format!("{c}"));
                let ev = step.evidence.clone();
                results_col = results_col
                    .child(
                        col()
                            .key(format!("extensions-bench-step-{idx}"))
                            .w_full()
                            .gap(space::XXS)
                            .child(
                                row()
                                    .w_full()
                                    .gap(space::SM)
                                    .align(Align::Center)
                                    .child(ui::tag(cx, point, Tone::Neutral))
                                    .child(ui::tag(
                                        cx,
                                        if step.matched { "MATCH" } else { "no match" },
                                        if step.matched {
                                            Tone::Warning
                                        } else {
                                            Tone::Neutral
                                        },
                                    ))
                                    .child(role::data_muted(
                                        t,
                                        format!("{status_str} · {} B", step.length),
                                    ))
                                    .child(
                                        role::data(t, req_summary.clone())
                                            .tooltip(req_summary)
                                            .min_w(0.0)
                                            .grow(1.0),
                                    ),
                            )
                            .child(
                                role::caption(t, format!("payload: {} · {}", step.payload, ev))
                                    .tooltip(format!("payload: {} · {}", step.payload, ev))
                                    .min_w(0.0)
                                    .w_full(),
                            ),
                    )
                    .child(ui::divider(t));
            }
        }
    } else if app.extensions.bench_error.is_none() {
        results_col = results_col.child(role::caption(
            t,
            "Sends scoped active probes through the workspace pacer without persisting findings. Run Active Bench to view baseline, probes, and proof evidence.",
        ));
    }

    col()
        .key("extensions-bench-tab")
        .grow(1.0)
        .h(0.0)
        .w_full()
        .scroll_y()
        .child(top_controls)
        .child(ui::divider(t))
        .child(editors)
        .child(ui::divider(t))
        .child(results_col)
}

// ---- Unit tests --------------------------------------------------------------------------

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;
    use penta_core::{TrafficScheme, TrafficState, TrafficTool};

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
            response_blob_hash: Some(blobs.put(body.as_bytes()).expect("blob")),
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
