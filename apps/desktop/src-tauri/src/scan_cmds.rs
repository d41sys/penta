//! Scan tasks: crawl, browser crawl (each optionally followed by an audit),
//! audit-selected-requests, content discovery, API definition and request-smuggling runs with a
//! lifecycle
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
use penta_proxy::api_scan::{
    ApiScanEvent, ApiScanOptions, EndpointFinding, requests_from_spec, run_api_scan,
};
use penta_proxy::audit_config::AuditStrategy;
use penta_proxy::browser::{
    Browser, BrowserCrawlConfig, BrowserCrawlEvent, BrowserCrawlReport, browser_crawl,
    find_chromium,
};
use penta_proxy::crawler::{CrawlConfig, CrawlOptions, CrawlReport, crawl_targets};
use penta_proxy::desync::{DesyncEvent, DesyncOptions, run_desync_scan};
use penta_proxy::discovery::{
    DiscoveredPath, DiscoveryConfig, DiscoveryEvent, run_content_discovery,
};
use penta_proxy::intruder::{AttackContext, AttackControl};
use penta_proxy::param_miner::{
    DiscoveredParam, ParamMinerConfig, ParamMinerEvent, run_param_miner,
};
use penta_proxy::replay::ReplayRequest;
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
    Api,
    /// HTTP request smuggling probes against the selected requests' endpoints.
    Desync,
    /// Crawl in a headless browser that runs page scripts, recording XHR/fetch calls and
    /// DOM sink hits.
    BrowserCrawl,
    /// Browser crawl, then audit the pages, forms and XHR/fetch calls it found.
    BrowserCrawlAndAudit,
    /// Guess hidden query, header and body parameters of the selected requests.
    ParamDiscovery,
}

/// API scan settings: endpoints come from `spec` (OpenAPI/Swagger/GraphQL) and the selected
/// requests.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct ApiOptions {
    pub spec: String,
    /// Overrides the servers in the spec when set.
    pub base_url: String,
    /// Added to every spec endpoint request.
    pub headers: BTreeMap<String, String>,
    /// Send POST/PUT/PATCH/DELETE spec endpoints too; off sends only GET/HEAD/OPTIONS.
    pub include_unsafe_methods: bool,
    pub probe_cors: bool,
    pub probe_graphql: bool,
    /// Run the active audit on the same requests afterwards.
    pub active_audit: bool,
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
    #[serde(default)]
    pub api: ApiOptions,
    #[serde(default)]
    pub desync: DesyncOptions,
    #[serde(default)]
    pub browser: BrowserCrawlConfig,
    #[serde(default)]
    pub params: ParamMinerConfig,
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
    pub endpoint_findings: Vec<EndpointFinding>,
    pub browser: Option<BrowserCrawlReport>,
    pub params: Vec<DiscoveredParam>,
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
    EndpointFinding {
        task_id: u64,
        finding: Box<EndpointFinding>,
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
    endpoint_findings: Vec<EndpointFinding>,
    browser: Option<BrowserCrawlReport>,
    params: Vec<DiscoveredParam>,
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
    spec_requests: Vec<AuditRequest>,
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
    requests.extend(spec_requests);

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

    if matches!(
        spec.kind,
        ScanKind::BrowserCrawl | ScanKind::BrowserCrawlAndAudit
    ) {
        update(&app, id, |e| {
            e.summary.state = ScanState::Crawling;
            e.log(
                "info",
                format!("Browser crawl of {} seed URL(s)", spec.seeds.len()),
            );
        });
        let ctx = AttackContext {
            policy: &policy,
            pacer: &pacer,
            store: &state.store,
            blobs: Some(&state.blobs),
            bus: Some(&state.bus),
        };
        match run_browser_crawl(&app, &state, id, &spec, ctx, &control).await {
            Ok(report) => {
                if spec.kind == ScanKind::BrowserCrawlAndAudit && !control.is_stopped() {
                    requests.extend(requests_from_browser_crawl(&report, &spec.seeds));
                }
                update(&app, id, |e| {
                    e.log(
                        "info",
                        format!(
                            "Browser crawl finished: {} pages, {} XHR/fetch calls, {} forms, {} DOM sink hits, {} out of scope skipped{}",
                            report.pages.len(),
                            report.script_requests.len(),
                            report.forms.len(),
                            report.dom_hits.len(),
                            report.skipped_out_of_scope,
                            if report.truncated { " (limit reached)" } else { "" }
                        ),
                    );
                    e.browser = Some(report);
                });
            }
            Err(err) => {
                update(&app, id, |e| {
                    e.summary.state = ScanState::Failed;
                    e.summary.error = Some(err.clone());
                    e.summary.finished_at_ms = Some(now_ms());
                    e.running = false;
                    e.log("error", format!("Browser crawl failed: {err}"));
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

    let mut api_sent = 0;
    if spec.kind == ScanKind::Api {
        update(&app, id, |e| {
            e.summary.items_total = requests.len();
            e.log("info", format!("Sending {} API request(s)", requests.len()));
        });
        let ctx = AttackContext {
            policy: &policy,
            pacer: &pacer,
            store: &state.store,
            blobs: Some(&state.blobs),
            bus: Some(&state.bus),
        };
        let options = ApiScanOptions {
            probe_cors: spec.api.probe_cors,
            probe_graphql: spec.api.probe_graphql,
        };
        let report = run_api_scan(&requests, options, ctx, &control, |event| match event {
            ApiScanEvent::Item { index, total, url } => update(&app, id, |e| {
                e.summary.items_done = index;
                e.summary.current_url = Some(url.clone());
                e.log("debug", format!("[{}/{total}] {url}", index + 1));
            }),
            ApiScanEvent::Progress { requests_sent } => update(&app, id, |e| {
                e.summary.requests_sent = requests_sent;
            }),
            ApiScanEvent::Finding { finding } => record_endpoint_finding(&app, id, finding),
        })
        .await;
        api_sent = report.requests_sent;
        update(&app, id, |e| {
            e.summary.items_done = report.items_done;
            e.summary.requests_sent = report.requests_sent;
            if report.not_sent > 0 {
                e.log(
                    "warn",
                    format!(
                        "{} request(s) not sent: outside the scope or failed",
                        report.not_sent
                    ),
                );
            }
        });
    }

    if spec.kind == ScanKind::Desync {
        let targets: Vec<ReplayRequest> = requests
            .iter()
            .map(|r| ReplayRequest {
                method: r.method.clone(),
                url: r.url.clone(),
                headers: r.headers.clone(),
                body: r.body.clone().into_bytes(),
            })
            .collect();
        update(&app, id, |e| {
            e.summary.items_total = targets.len();
            e.log(
                "info",
                format!(
                    "Probing {} endpoint(s) for request smuggling",
                    targets.len()
                ),
            );
        });
        let ctx = AttackContext {
            policy: &policy,
            pacer: &pacer,
            store: &state.store,
            blobs: Some(&state.blobs),
            bus: Some(&state.bus),
        };
        let report = run_desync_scan(&targets, spec.desync, ctx, &control, |event| match event {
            DesyncEvent::Item { index, total, url } => update(&app, id, |e| {
                e.summary.items_done = index;
                e.summary.items_total = total;
                e.summary.current_url = Some(url.clone());
                e.log("debug", format!("[{}/{total}] {url}", index + 1));
            }),
            DesyncEvent::Skipped { url, reason } => update(&app, id, |e| {
                e.log("warn", format!("{url}: {reason}"));
            }),
            DesyncEvent::Progress { requests_sent } => update(&app, id, |e| {
                e.summary.requests_sent = requests_sent;
            }),
            DesyncEvent::Finding { finding } => record_endpoint_finding(&app, id, finding),
        })
        .await;
        update(&app, id, |e| {
            e.summary.items_done = report.items_done;
            e.summary.requests_sent = report.requests_sent;
        });
    }

    if spec.kind == ScanKind::ParamDiscovery {
        update(&app, id, |e| {
            e.summary.items_total = requests.len();
            e.log(
                "info",
                format!(
                    "Guessing hidden parameters on {} request(s)",
                    requests.len()
                ),
            );
        });
        let ctx = AttackContext {
            policy: &policy,
            pacer: &pacer,
            store: &state.store,
            blobs: Some(&state.blobs),
            bus: Some(&state.bus),
        };
        let report = run_param_miner(
            &requests,
            &spec.params,
            ctx,
            &control,
            |event| match event {
                ParamMinerEvent::Item { index, total, url } => update(&app, id, |e| {
                    e.summary.items_done = index;
                    e.summary.items_total = total;
                    e.summary.current_url = Some(url.clone());
                    e.log("debug", format!("[{}/{total}] {url}", index + 1));
                }),
                ParamMinerEvent::Found { param } => update(&app, id, |e| {
                    e.log(
                        "issue",
                        format!(
                            "{:?} parameter `{}` on {} {} ({})",
                            param.location, param.name, param.method, param.url, param.reason
                        ),
                    );
                    e.summary.paths_found += 1;
                    e.params.push(param.clone());
                }),
                ParamMinerEvent::Progress { requests_sent } => update(&app, id, |e| {
                    e.summary.requests_sent = requests_sent;
                }),
            },
        )
        .await;
        update(&app, id, |e| {
            e.summary.items_done = report.items_done;
            e.summary.requests_sent = report.requests_sent;
            if let Some(error) = &report.error {
                e.log("error", error.clone());
            }
        });
    }

    let audits = matches!(
        spec.kind,
        ScanKind::CrawlAndAudit | ScanKind::Audit | ScanKind::BrowserCrawlAndAudit
    ) || (spec.kind == ScanKind::Api && spec.api.active_audit);
    if audits && !control.is_stopped() {
        let mut audit = spec.audit.clone();
        audit.custom_checks = crate::extensibility_cmds::enabled_active_checks(&state.store);
        if spec.use_oast {
            audit.oast_callback_base =
                crate::collaborator_cmds::collaborator_callback_base(&state).await;
            audit.oast_dns_zone = crate::collaborator_cmds::collaborator_dns_zone(&state).await;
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
            if spec.use_oast && audit.oast_callback_base.is_none() && audit.oast_dns_zone.is_none()
            {
                e.log(
                    "warn",
                    "Out-of-band probes skipped: neither the HTTP nor the DNS callback catcher is running",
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
                e.summary.requests_sent = api_sent + requests_sent;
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
            e.summary.requests_sent = api_sent + report.requests_sent;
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

/// Launch a headless browser through the recording proxy and crawl the task's seeds.
async fn run_browser_crawl(
    app: &AppHandle,
    state: &DesktopState,
    id: u64,
    spec: &ScanTaskSpec,
    ctx: AttackContext<'_>,
    control: &AttackControl,
) -> Result<BrowserCrawlReport, String> {
    let executable =
        find_chromium().ok_or("Browser crawls need Chrome, Chromium, Edge or Brave installed.")?;
    let (proxy_addr, spki) = crate::running_proxy(state).await?;
    let profile = state
        .workspace_dir
        .join(format!("browser-crawl-profile-{id}"));
    let _ = std::fs::remove_dir_all(&profile);
    let browser = Browser::launch(
        &executable,
        &profile,
        &crate::proxy_browser_flags(&proxy_addr, &spki),
    )
    .await
    .map_err(|e| e.to_string())?
    .via_penta_proxy();
    let result = browser_crawl(
        &browser,
        &spec.seeds,
        &spec.browser,
        ctx,
        control,
        |event| match event {
            BrowserCrawlEvent::Page { page } => update(app, id, |e| {
                e.summary.pages_crawled += 1;
                e.summary.current_url = Some(page.url.clone());
                e.log(
                    "debug",
                    format!("Visited {} ({} links)", page.url, page.links),
                );
            }),
            BrowserCrawlEvent::ScriptRequest { request } => update(app, id, |e| {
                e.log(
                    "info",
                    format!("{} call {} {}", request.kind, request.method, request.url),
                );
            }),
            BrowserCrawlEvent::DomHit { finding } => record_endpoint_finding(app, id, finding),
            BrowserCrawlEvent::Error { url, message } => update(app, id, |e| {
                e.log("warn", format!("{url}: {message}"));
            }),
        },
    )
    .await
    .map_err(|e| e.to_string());
    drop(browser);
    let _ = std::fs::remove_dir_all(&profile);
    result
}

/// Audit targets from a browser crawl: seeds, pages with parameters, forms and XHR/fetch calls.
fn requests_from_browser_crawl(report: &BrowserCrawlReport, seeds: &[String]) -> Vec<AuditRequest> {
    let mut seen = BTreeSet::new();
    let get = |url: &str| AuditRequest {
        method: "GET".into(),
        url: url.to_string(),
        headers: BTreeMap::new(),
        body: String::new(),
    };
    let pages = report
        .pages
        .iter()
        .filter(|p| p.url.contains('?') || seeds.contains(&p.url))
        .map(|p| get(&p.url));
    let forms = report.forms.iter().map(|form| {
        let query = form
            .fields
            .iter()
            .map(|name| format!("{}=1", encode_component(name)))
            .collect::<Vec<_>>()
            .join("&");
        if form.method == "POST" {
            AuditRequest {
                method: "POST".into(),
                url: form.action.clone(),
                headers: BTreeMap::from([(
                    "Content-Type".to_string(),
                    "application/x-www-form-urlencoded".to_string(),
                )]),
                body: query,
            }
        } else {
            let sep = if form.action.contains('?') { '&' } else { '?' };
            get(&format!("{}{sep}{query}", form.action))
        }
    });
    // Browser-managed headers are recomputed on send.
    let calls = report.script_requests.iter().map(|r| AuditRequest {
        method: r.method.clone(),
        url: r.url.clone(),
        headers: r
            .headers
            .iter()
            .filter(|(k, _)| !k.starts_with(':') && !k.eq_ignore_ascii_case("content-length"))
            .map(|(k, v)| (k.clone(), v.clone()))
            .collect(),
        body: r.body.clone(),
    });
    pages
        .chain(forms)
        .chain(calls)
        .filter(|r| seen.insert((r.method.clone(), r.url.clone(), r.body.clone())))
        .collect()
}

fn record_endpoint_finding(app: &AppHandle, id: u64, finding: Box<EndpointFinding>) {
    update(app, id, |e| {
        *e.summary
            .issue_counts
            .entry(severity_name(&finding))
            .or_default() += 1;
        e.log(
            "issue",
            format!(
                "{} ({}) at {} {}",
                finding.title, finding.category, finding.method, finding.url
            ),
        );
        e.endpoint_findings.push((*finding).clone());
    });
    let _ = app.emit(
        SCAN_EVENT,
        ScanEvent::EndpointFinding {
            task_id: id,
            finding,
        },
    );
}

fn severity_name(finding: &EndpointFinding) -> String {
    serde_json::to_value(finding.severity)
        .ok()
        .and_then(|v| v.as_str().map(str::to_string))
        .unwrap_or_default()
}

/// The spec endpoints an API task sends, and how many unsafe-method ones were left out.
fn api_spec_requests(api: &ApiOptions) -> Result<(Vec<AuditRequest>, Vec<String>), String> {
    if api.spec.trim().is_empty() {
        return Ok((Vec::new(), Vec::new()));
    }
    let all = requests_from_spec(&api.spec, &api.base_url, &api.headers)?;
    if api.include_unsafe_methods {
        return Ok((all, Vec::new()));
    }
    let (safe, unsafe_): (Vec<_>, Vec<_>) = all.into_iter().partition(|r| {
        ["GET", "HEAD", "OPTIONS"]
            .iter()
            .any(|m| r.method.eq_ignore_ascii_case(m))
    });
    Ok((
        safe,
        unsafe_
            .into_iter()
            .map(|r| format!("{} {}", r.method, r.url))
            .collect(),
    ))
}

fn spawn_task(app: AppHandle, state: Arc<DesktopState>, spec: ScanTaskSpec) -> Result<u64, String> {
    let selected = !spec.traffic_ids.is_empty() || !spec.requests.is_empty();
    match spec.kind {
        ScanKind::Audit | ScanKind::Desync | ScanKind::ParamDiscovery if !selected => {
            return Err("Select at least one request to scan.".into());
        }
        ScanKind::Api if !selected && spec.api.spec.trim().is_empty() => {
            return Err("Paste an API definition or select requests.".into());
        }
        ScanKind::Crawl
        | ScanKind::CrawlAndAudit
        | ScanKind::Discovery
        | ScanKind::BrowserCrawl
        | ScanKind::BrowserCrawlAndAudit
            if spec.seeds.is_empty() =>
        {
            return Err("Enter at least one start URL.".into());
        }
        _ => {}
    }
    let (spec_requests, skipped) = if spec.kind == ScanKind::Api {
        api_spec_requests(&spec.api)?
    } else {
        (Vec::new(), Vec::new())
    };
    if spec.kind == ScanKind::Api && !selected && spec_requests.is_empty() {
        return Err(if skipped.is_empty() {
            "The API definition has no endpoints.".into()
        } else {
            format!(
                "All {} endpoints change data (POST/PUT/PATCH/DELETE); allow unsafe methods to send them.",
                skipped.len()
            )
        });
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
            ScanKind::Audit | ScanKind::Api | ScanKind::Desync | ScanKind::ParamDiscovery => {
                ScanState::Auditing
            }
            ScanKind::Discovery => ScanState::Discovering,
            ScanKind::Crawl
            | ScanKind::CrawlAndAudit
            | ScanKind::BrowserCrawl
            | ScanKind::BrowserCrawlAndAudit => ScanState::Crawling,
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
                endpoint_findings: Vec::new(),
                params: Vec::new(),
                browser: None,
                running: true,
                log_seq: 0,
            },
        );
    }
    if !skipped.is_empty() {
        update(&app, id, |e| {
            e.log(
                "info",
                format!(
                    "{} endpoint(s) that change data were not sent (unsafe methods are off): {}",
                    skipped.len(),
                    skipped.join(", ")
                ),
            );
        });
    }
    let _ = app.emit(SCAN_EVENT, ScanEvent::Updated { task: summary });
    tauri::async_runtime::spawn(run_task(app, state, id, spec, spec_requests, control));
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
        endpoint_findings: e.endpoint_findings.clone(),
        params: e.params.clone(),
        browser: e.browser.clone(),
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

    #[test]
    fn api_spec_endpoints_that_change_data_need_opt_in() -> Result<(), String> {
        let mut api = ApiOptions {
            spec: r#"{"openapi":"3.0.0","info":{"title":"t","version":"1"},
                "paths":{"/users/{id}":{"get":{},"delete":{}},"/users":{"post":{}}}}"#
                .into(),
            base_url: "http://127.0.0.1:9".into(),
            ..ApiOptions::default()
        };
        let (send, skipped) = api_spec_requests(&api)?;
        assert_eq!(send.len(), 1);
        assert_eq!(send[0].method, "GET");
        assert_eq!(skipped.len(), 2);
        api.include_unsafe_methods = true;
        let (send, skipped) = api_spec_requests(&api)?;
        assert_eq!(send.len(), 3);
        assert!(skipped.is_empty());
        Ok(())
    }
}
