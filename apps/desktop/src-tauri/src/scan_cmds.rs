//! Scan tasks: crawl, crawl-and-audit, and audit-selected-requests runs with a lifecycle
//! (pause, resume, stop, rename, rerun, delete) and live progress on `penta://scan`.
//!
//! Tasks live for the app session; the findings they confirm are stored in the workspace and
//! survive deleting the task.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, LazyLock, Mutex};

use penta_proxy::active::{
    ActiveAuditConfig, AuditEvent, AuditIssue, AuditRequest, run_active_audit,
};
use penta_proxy::audit_config::AuditStrategy;
use penta_proxy::crawler::{CrawlConfig, CrawlOptions, CrawlReport, crawl_targets};
use penta_proxy::discovery::{
    DiscoveredPath, DiscoveryConfig, DiscoveryEvent, run_content_discovery,
};
use penta_proxy::intruder::{AttackContext, AttackControl};
use serde::{Deserialize, Serialize};
use tauri::{AppHandle, Emitter};

use crate::{DesktopState, now_ms, traffic_detail};

const MAX_TASKS: usize = 64;
const MAX_LOG_LINES: usize = 500;
const SCAN_EVENT: &str = "penta://scan";

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ScanKind {
    Crawl,
    CrawlAndAudit,
    Audit,
    Discovery,
}

/// Content discovery settings; the start URLs are the directories searched.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct DiscoveryOptions {
    /// Names to try; empty uses Penta's built-in list.
    pub wordlist: Vec<String>,
    pub extensions: Vec<String>,
    pub max_depth: usize,
    pub max_requests: usize,
    pub concurrency: usize,
}

impl Default for DiscoveryOptions {
    fn default() -> Self {
        Self {
            wordlist: Vec::new(),
            extensions: Vec::new(),
            max_depth: 1,
            max_requests: 5_000,
            concurrency: 8,
        }
    }
}

/// Crawl limits the operator can set; everything else uses the crawler defaults.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct CrawlLimits {
    pub max_depth: usize,
    pub max_pages: usize,
    pub request_timeout_ms: u64,
    pub respect_robots_txt: bool,
}

impl Default for CrawlLimits {
    fn default() -> Self {
        let base = CrawlConfig::default();
        Self {
            max_depth: base.max_depth,
            max_pages: base.max_pages,
            request_timeout_ms: base.request_timeout_ms,
            respect_robots_txt: base.respect_robots_txt,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ScanTaskSpec {
    pub name: String,
    pub kind: ScanKind,
    /// Start URLs for crawls (and audited as-is by crawl-and-audit).
    #[serde(default)]
    pub seeds: Vec<String>,
    /// Recorded exchanges to audit.
    #[serde(default)]
    pub traffic_ids: Vec<i64>,
    /// Requests not in history (e.g. a Repeater tab).
    #[serde(default)]
    pub requests: Vec<AuditRequest>,
    #[serde(default)]
    pub crawl: CrawlLimits,
    #[serde(default)]
    pub audit: ActiveAuditConfig,
    /// Send out-of-band probes to the running callback catcher.
    #[serde(default)]
    pub use_oast: bool,
    #[serde(default)]
    pub discovery: DiscoveryOptions,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum ScanState {
    Crawling,
    Discovering,
    Auditing,
    Paused,
    Finished,
    Stopped,
    Failed,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ScanTaskSummary {
    pub id: u64,
    pub name: String,
    pub kind: ScanKind,
    pub state: ScanState,
    pub created_at_ms: i64,
    pub finished_at_ms: Option<i64>,
    pub pages_crawled: usize,
    pub paths_found: usize,
    pub items_total: usize,
    pub items_done: usize,
    pub requests_sent: usize,
    pub current_url: Option<String>,
    pub issue_counts: BTreeMap<String, usize>,
    pub error: Option<String>,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ScanLogLine {
    pub seq: u64,
    pub time_ms: i64,
    pub level: &'static str,
    pub message: String,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ScanTaskDetail {
    pub summary: ScanTaskSummary,
    pub spec: ScanTaskSpec,
    pub log: Vec<ScanLogLine>,
    pub issues: Vec<AuditIssue>,
    pub crawl: Option<CrawlReport>,
    pub discovered: Vec<DiscoveredPath>,
}

#[derive(Debug, Clone, Serialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
enum ScanEvent {
    Updated {
        task: ScanTaskSummary,
    },
    Issue {
        task_id: u64,
        issue: Box<AuditIssue>,
    },
    Removed {
        task_id: u64,
    },
}

struct TaskEntry {
    spec: ScanTaskSpec,
    summary: ScanTaskSummary,
    control: Arc<AttackControl>,
    log: Vec<ScanLogLine>,
    issues: Vec<AuditIssue>,
    crawl: Option<CrawlReport>,
    discovered: Vec<DiscoveredPath>,
    running: bool,
    log_seq: u64,
}

impl TaskEntry {
    fn snapshot(&self) -> ScanTaskSummary {
        let mut summary = self.summary.clone();
        if self.running && self.control.is_paused() {
            summary.state = ScanState::Paused;
        }
        summary
    }

    fn log(&mut self, level: &'static str, message: impl Into<String>) {
        if self.log.len() >= MAX_LOG_LINES {
            self.log.remove(0);
        }
        self.log_seq += 1;
        self.log.push(ScanLogLine {
            seq: self.log_seq,
            time_ms: now_ms(),
            level,
            message: message.into(),
        });
    }
}

static TASKS: LazyLock<Mutex<BTreeMap<u64, TaskEntry>>> =
    LazyLock::new(|| Mutex::new(BTreeMap::new()));
static NEXT_TASK_ID: AtomicU64 = AtomicU64::new(1);

fn tasks() -> std::sync::MutexGuard<'static, BTreeMap<u64, TaskEntry>> {
    TASKS
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
}

/// Apply `change` to task `id` and broadcast the new summary.
fn update(app: &AppHandle, id: u64, change: impl FnOnce(&mut TaskEntry)) {
    let summary = {
        let mut guard = tasks();
        let Some(entry) = guard.get_mut(&id) else {
            return;
        };
        change(entry);
        entry.snapshot()
    };
    let _ = app.emit(SCAN_EVENT, ScanEvent::Updated { task: summary });
}

fn encode_component(text: &str) -> String {
    let mut out = String::new();
    for byte in text.bytes() {
        if byte.is_ascii_alphanumeric() || b"-._~".contains(&byte) {
            out.push(char::from(byte));
        } else {
            out.push_str(&format!("%{byte:02X}"));
        }
    }
    out
}

/// Audit targets derived from a crawl: parameterised URLs, every form, and the seeds.
fn requests_from_crawl(
    report: &CrawlReport,
    seeds: &[String],
    thorough: bool,
) -> Vec<AuditRequest> {
    let mut out = Vec::new();
    let mut seen = BTreeSet::new();
    let mut push = |req: AuditRequest| {
        if seen.insert((req.method.clone(), req.url.clone(), req.body.clone())) {
            out.push(req);
        }
    };
    let get = |url: &str| AuditRequest {
        method: "GET".into(),
        url: url.to_string(),
        headers: BTreeMap::new(),
        body: String::new(),
    };
    for url in seeds.iter().chain(&report.discovered_urls) {
        if thorough || url.contains('?') || seeds.contains(url) {
            push(get(url));
        }
    }
    for form in &report.forms_discovered {
        let fields: Vec<String> = form
            .field_names
            .iter()
            .map(|name| format!("{}=1", encode_component(name)))
            .collect();
        let query = fields.join("&");
        if form.method.eq_ignore_ascii_case("post") {
            push(AuditRequest {
                method: "POST".into(),
                url: form.action_url.clone(),
                headers: BTreeMap::from([(
                    "Content-Type".to_string(),
                    "application/x-www-form-urlencoded".to_string(),
                )]),
                body: query,
            });
        } else {
            let sep = if form.action_url.contains('?') {
                '&'
            } else {
                '?'
            };
            push(get(&format!("{}{sep}{query}", form.action_url)));
        }
    }
    out
}

fn request_from_traffic(state: &DesktopState, id: i64) -> Option<AuditRequest> {
    let record = state.store.get_traffic_by_id(id).ok()??;
    let scheme = record.scheme.as_http_str().unwrap_or("http");
    let url = format!("{scheme}://{}{}", record.host, record.path);
    let detail = traffic_detail(state, record);
    let headers =
        serde_json::from_str::<BTreeMap<String, String>>(&detail.record.request_headers_json)
            .unwrap_or_default()
            .into_iter()
            .filter(|(k, _)| {
                ![
                    "host",
                    "content-length",
                    "transfer-encoding",
                    "connection",
                    "content-encoding",
                ]
                .iter()
                .any(|skip| k.eq_ignore_ascii_case(skip))
            })
            .collect();
    Some(AuditRequest {
        method: detail.record.method,
        url,
        headers,
        body: detail.request_body,
    })
}

async fn run_task(
    app: AppHandle,
    state: Arc<DesktopState>,
    id: u64,
    spec: ScanTaskSpec,
    control: Arc<AttackControl>,
) {
    let policy = state.scope.lock().await.clone();
    let pacer = state.pacer.lock().await.clone();
    let mut requests: Vec<AuditRequest> = spec
        .traffic_ids
        .iter()
        .filter_map(|tid| request_from_traffic(&state, *tid))
        .collect();
    requests.extend(spec.requests.iter().cloned());

    if matches!(spec.kind, ScanKind::Crawl | ScanKind::CrawlAndAudit) {
        update(&app, id, |e| {
            e.summary.state = ScanState::Crawling;
            e.log("info", format!("Crawling {} seed URL(s)", spec.seeds.len()));
        });
        let config = CrawlConfig {
            max_depth: spec.crawl.max_depth,
            max_pages: spec.crawl.max_pages,
            request_timeout_ms: spec.crawl.request_timeout_ms,
            respect_robots_txt: spec.crawl.respect_robots_txt,
            ..CrawlConfig::default()
        };
        let options = CrawlOptions::default()
            .with_pacer(Arc::new(pacer.clone()))
            .with_control(Arc::clone(&control));
        match crawl_targets(&spec.seeds, &policy, &config, &options).await {
            Ok(report) => {
                if spec.kind == ScanKind::CrawlAndAudit && !control.is_stopped() {
                    requests.extend(requests_from_crawl(
                        &report,
                        &spec.seeds,
                        spec.audit.strategy == AuditStrategy::Thorough,
                    ));
                }
                update(&app, id, |e| {
                    e.summary.pages_crawled = report.pages_crawled;
                    e.log(
                        "info",
                        format!(
                            "Crawl finished: {} pages, {} URLs, {} forms, {} out of scope skipped{}",
                            report.pages_crawled,
                            report.discovered_urls.len(),
                            report.forms_discovered.len(),
                            report.skipped_out_of_scope,
                            if report.truncated { " (limit reached)" } else { "" }
                        ),
                    );
                    e.crawl = Some(report);
                });
            }
            Err(err) => {
                update(&app, id, |e| {
                    e.summary.state = ScanState::Failed;
                    e.summary.error = Some(err.to_string());
                    e.summary.finished_at_ms = Some(now_ms());
                    e.running = false;
                    e.log("error", format!("Crawl failed: {err}"));
                });
                return;
            }
        }
    }

    if spec.kind == ScanKind::Discovery {
        let ctx = AttackContext {
            policy: &policy,
            pacer: &pacer,
            store: &state.store,
            blobs: Some(&state.blobs),
            bus: Some(&state.bus),
        };
        let mut sent_before = 0usize;
        for base in &spec.seeds {
            if control.is_stopped() {
                break;
            }
            let cfg = DiscoveryConfig {
                base_url: base.clone(),
                wordlist: spec.discovery.wordlist.clone(),
                extensions: spec.discovery.extensions.clone(),
                max_depth: spec.discovery.max_depth,
                max_requests: spec.discovery.max_requests,
                concurrency: spec.discovery.concurrency,
            };
            let report = run_content_discovery(&cfg, ctx, &control, |event| match event {
                DiscoveryEvent::Directory { url, candidates } => update(&app, id, |e| {
                    e.summary.current_url = Some(url.clone());
                    e.log("info", format!("Searching {url} ({candidates} names)"));
                }),
                DiscoveryEvent::Found { item } => update(&app, id, |e| {
                    e.summary.paths_found += 1;
                    e.log(
                        "issue",
                        format!(
                            "{} {}{}",
                            item.status,
                            item.url,
                            if item.is_directory {
                                " (directory)"
                            } else {
                                ""
                            }
                        ),
                    );
                    e.discovered.push(item);
                }),
                DiscoveryEvent::Progress { requests_sent } => update(&app, id, |e| {
                    e.summary.requests_sent = sent_before + requests_sent;
                }),
            })
            .await;
            sent_before += report.requests_sent;
            update(&app, id, |e| {
                e.summary.items_done += 1;
                if let Some(err) = &report.error {
                    e.log("error", format!("{base}: {err}"));
                    e.summary.error = Some(err.clone());
                }
            });
        }
    }

    if matches!(spec.kind, ScanKind::CrawlAndAudit | ScanKind::Audit) && !control.is_stopped() {
        let mut audit = spec.audit.clone();
        if spec.use_oast {
            audit.oast_callback_base =
                crate::collaborator_cmds::collaborator_callback_base(&state).await;
        }
        update(&app, id, |e| {
            e.summary.state = ScanState::Auditing;
            e.summary.items_total = requests.len();
            e.log(
                "info",
                format!(
                    "Auditing {} request(s), strategy {:?}",
                    requests.len(),
                    audit.strategy
                ),
            );
            if spec.use_oast && audit.oast_callback_base.is_none() {
                e.log(
                    "warn",
                    "Out-of-band probes skipped: the callback catcher is not running",
                );
            }
        });
        let ctx = AttackContext {
            policy: &policy,
            pacer: &pacer,
            store: &state.store,
            blobs: Some(&state.blobs),
            bus: Some(&state.bus),
        };
        let report = run_active_audit(&requests, &audit, ctx, &control, |event| match event {
            AuditEvent::Item {
                index,
                total,
                url,
                insertion_points,
            } => update(&app, id, |e| {
                e.summary.items_done = index;
                e.summary.current_url = Some(url.clone());
                e.log(
                    "debug",
                    format!(
                        "[{}/{total}] {url}: {insertion_points} insertion point(s)",
                        index + 1
                    ),
                );
            }),
            AuditEvent::Progress { requests_sent } => update(&app, id, |e| {
                e.summary.requests_sent = requests_sent;
            }),
            AuditEvent::Issue { issue } => {
                update(&app, id, |e| {
                    *e.summary
                        .issue_counts
                        .entry(issue.severity.clone())
                        .or_default() += 1;
                    e.log(
                        "issue",
                        format!(
                            "{} in `{}` at {}",
                            issue.title, issue.insertion_point.name, issue.url
                        ),
                    );
                    e.issues.push((*issue).clone());
                });
                let _ = app.emit(SCAN_EVENT, ScanEvent::Issue { task_id: id, issue });
            }
        })
        .await;
        update(&app, id, |e| {
            e.summary.items_done = report.items_done;
            e.summary.requests_sent = report.requests_sent;
            e.summary.error.clone_from(&report.error);
            if let Some(err) = &report.error {
                e.log("error", err.clone());
            }
            if report.suppressed_issues > 0 {
                e.log(
                    "info",
                    format!("{} repeated issue(s) suppressed", report.suppressed_issues),
                );
            }
        });
    }

    update(&app, id, |e| {
        e.running = false;
        e.summary.current_url = None;
        e.summary.finished_at_ms = Some(now_ms());
        e.summary.state = if e.summary.error.is_some() {
            ScanState::Failed
        } else if control.is_stopped() {
            ScanState::Stopped
        } else {
            ScanState::Finished
        };
        let state = e.summary.state;
        e.log("info", format!("Task {state:?}").to_lowercase());
    });
}

fn spawn_task(app: AppHandle, state: Arc<DesktopState>, spec: ScanTaskSpec) -> Result<u64, String> {
    if spec.kind != ScanKind::Audit && spec.seeds.is_empty() {
        return Err("Enter at least one start URL.".into());
    }
    if spec.kind == ScanKind::Audit && spec.traffic_ids.is_empty() && spec.requests.is_empty() {
        return Err("Select at least one request to audit.".into());
    }
    let id = NEXT_TASK_ID.fetch_add(1, Ordering::Relaxed);
    let control = Arc::new(AttackControl::default());
    let summary = ScanTaskSummary {
        id,
        name: if spec.name.trim().is_empty() {
            format!("Scan {id}")
        } else {
            spec.name.trim().to_string()
        },
        kind: spec.kind,
        state: match spec.kind {
            ScanKind::Audit => ScanState::Auditing,
            ScanKind::Discovery => ScanState::Discovering,
            ScanKind::Crawl | ScanKind::CrawlAndAudit => ScanState::Crawling,
        },
        created_at_ms: now_ms(),
        finished_at_ms: None,
        pages_crawled: 0,
        paths_found: 0,
        items_total: if spec.kind == ScanKind::Discovery {
            spec.seeds.len()
        } else {
            0
        },
        items_done: 0,
        requests_sent: 0,
        current_url: None,
        issue_counts: BTreeMap::new(),
        error: None,
    };
    {
        let mut guard = tasks();
        while guard.len() >= MAX_TASKS {
            let Some(oldest) = guard.iter().find(|(_, e)| !e.running).map(|(id, _)| *id) else {
                return Err(format!("{MAX_TASKS} scans are running; stop one first"));
            };
            guard.remove(&oldest);
        }
        guard.insert(
            id,
            TaskEntry {
                spec: spec.clone(),
                summary: summary.clone(),
                control: Arc::clone(&control),
                log: Vec::new(),
                issues: Vec::new(),
                crawl: None,
                discovered: Vec::new(),
                running: true,
                log_seq: 0,
            },
        );
    }
    let _ = app.emit(SCAN_EVENT, ScanEvent::Updated { task: summary });
    tauri::async_runtime::spawn(run_task(app, state, id, spec, control));
    Ok(id)
}

#[tauri::command]
pub(crate) fn start_scan_task(
    app: AppHandle,
    state: tauri::State<'_, Arc<DesktopState>>,
    spec: ScanTaskSpec,
) -> Result<u64, String> {
    spawn_task(app, state.inner().clone(), spec)
}

#[tauri::command]
pub(crate) fn list_scan_tasks() -> Vec<ScanTaskSummary> {
    tasks().values().rev().map(TaskEntry::snapshot).collect()
}

#[tauri::command]
pub(crate) fn get_scan_task(task_id: u64) -> Option<ScanTaskDetail> {
    tasks().get(&task_id).map(|e| ScanTaskDetail {
        summary: e.snapshot(),
        spec: e.spec.clone(),
        log: e.log.clone(),
        issues: e.issues.clone(),
        crawl: e.crawl.clone(),
        discovered: e.discovered.clone(),
    })
}

#[derive(Debug, Clone, Copy, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ScanControlAction {
    Pause,
    Resume,
    Stop,
}

/// Pause, resume or stop one task, or every running task when `task_id` is omitted.
#[tauri::command]
pub(crate) fn control_scan_task(app: AppHandle, task_id: Option<u64>, action: ScanControlAction) {
    let ids: Vec<u64> = {
        let guard = tasks();
        guard
            .iter()
            .filter(|(id, e)| e.running && task_id.is_none_or(|want| want == **id))
            .map(|(id, _)| *id)
            .collect()
    };
    for id in ids {
        update(&app, id, |e| {
            match action {
                ScanControlAction::Pause => e.control.pause(),
                ScanControlAction::Resume => e.control.resume(),
                ScanControlAction::Stop => e.control.stop(),
            }
            e.log("info", format!("{action:?} requested").to_lowercase());
        });
    }
}

#[tauri::command]
pub(crate) fn rename_scan_task(app: AppHandle, task_id: u64, name: String) {
    let name = name.trim().to_string();
    if !name.is_empty() {
        update(&app, task_id, |e| e.summary.name = name);
    }
}

/// Remove a task (stopping it first). Its findings stay in the workspace.
#[tauri::command]
pub(crate) fn delete_scan_task(app: AppHandle, task_id: u64) {
    if let Some(entry) = tasks().remove(&task_id) {
        entry.control.stop();
    }
    let _ = app.emit(SCAN_EVENT, ScanEvent::Removed { task_id });
}

/// Start a new task with the same configuration as `task_id`.
#[tauri::command]
pub(crate) fn rerun_scan_task(
    app: AppHandle,
    state: tauri::State<'_, Arc<DesktopState>>,
    task_id: u64,
) -> Result<u64, String> {
    let spec = tasks()
        .get(&task_id)
        .map(|e| e.spec.clone())
        .ok_or_else(|| "scan task not found".to_string())?;
    spawn_task(app, state.inner().clone(), spec)
}

#[cfg(test)]
mod tests {
    use super::*;
    use penta_proxy::crawler::DiscoveredForm;

    #[test]
    fn crawl_targets_become_parameterised_gets_forms_and_seeds() {
        let report = CrawlReport {
            discovered_urls: vec![
                "http://t/".into(),
                "http://t/about".into(),
                "http://t/item?id=1".into(),
            ],
            forms_discovered: vec![
                DiscoveredForm {
                    action_url: "http://t/login".into(),
                    method: "post".into(),
                    field_names: vec!["user".into(), "pass word".into()],
                },
                DiscoveredForm {
                    action_url: "http://t/search?lang=en".into(),
                    method: "get".into(),
                    field_names: vec!["q".into()],
                },
            ],
            ..CrawlReport::default()
        };
        let got: Vec<(String, String, String)> =
            requests_from_crawl(&report, &["http://t/".into()], false)
                .into_iter()
                .map(|r| (r.method, r.url, r.body))
                .collect();
        assert_eq!(
            got,
            [
                ("GET".to_string(), "http://t/".to_string(), String::new()),
                ("GET".into(), "http://t/item?id=1".into(), String::new()),
                (
                    "POST".into(),
                    "http://t/login".into(),
                    "user=1&pass%20word=1".into()
                ),
                (
                    "GET".into(),
                    "http://t/search?lang=en&q=1".into(),
                    String::new()
                ),
            ]
        );
        assert_eq!(
            requests_from_crawl(&report, &["http://t/".into()], true).len(),
            5
        );
    }
}
