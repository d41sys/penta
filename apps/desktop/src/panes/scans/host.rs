//! Pure-Rust scan task orchestrator and `impl Host` methods for the Scans pane.
//!
//! Manages up to `MAX_TASKS` (64) session scan tasks with per-task `AttackControl`, bounded
//! `MAX_LOG_LINES` (500) live logs, and real execution across every `penta-proxy` scan engine
//! while strictly enforcing `host.scope.lock().await.for_operator()` and `host.pacer`.

use std::collections::BTreeMap;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex as StdMutex};
use std::time::Duration;

use domain::store::{TrafficPage, TrafficQueryFilter, TrafficSort};
use domain::{BlobStore, EventBus, HeaderList, TrafficRecord, WorkspaceStore};
use policy::{EgressPacer, ScopePolicy};
use proxy::LoginBudget;
use proxy::SessionRegistry;
use proxy::active::{AuditAccount, AuditEvent, AuditRequest, FoldedAlert, run_active_audit};
use proxy::ai_probe::{
    AiCheckResult, AiProbeEvent, AiSample, AiTarget, KnownText, NoBaseline, run_ai_probe,
    try_ai_target,
};
use proxy::api_scan::{ApiScanEvent, ApiScanOptions, EndpointFinding, run_api_scan};
use proxy::audit_config::AuditStrategy;
use proxy::browser::{
    Browser, BrowserCrawlEvent, BrowserCrawlReport, browser_crawl, find_chromium,
};
use proxy::crawler::{CrawlAccount, CrawlConfig, CrawlOptions, CrawlReport, crawl_targets};
use proxy::desync::{DesyncEvent, run_desync_scan};
use proxy::discovery::DiscoveredPath;
use proxy::intruder::{AttackContext, AttackControl};
use proxy::oast::RunningOastCatcher;
use proxy::oast_dns::RunningDnsCatcher;
use proxy::param_miner::DiscoveredParam;
use proxy::replay::ReplayRequest;
use proxy::scan_report::{ScanEnding, Untested, UntestedReason};
use proxy::{
    AuditTemplate, DEFAULT_MAX_DECODED_BYTES, EncodingError, RunningProxy, asks_for_host,
    decode_body_for_text, decode_http_body, out_of_scope, parse_yaml_template,
};
use serde::Deserialize;
use tokio::sync::Mutex;
use weft::Proxy;

use super::guess_run::{self, Guessed};
use super::model::{
    ApiRequests, ScanControlAction, ScanKind, ScanLogLine, ScanState, ScanTaskDetail, ScanTaskSpec,
    ScanTaskSummary, ScanUiEvent, api_spec_requests, now_ms, requests_from_browser_crawl,
    requests_from_crawl, scope_to_seed_urls, seed_requests, severity_name_from_api, validate_spec,
};
use crate::App;
use protect::AgentVaultBroker;

use crate::host::Host;

pub const MAX_TASKS: usize = 64;
pub const MAX_LOG_LINES: usize = 500;
/// The longest a headless run waits for a scan it started.
const HEADLESS_SCAN_WAIT: Duration = Duration::from_secs(30);

const POC_HOST: &str = "penta-poc.localhost";

#[derive(Debug, Default, Deserialize)]
#[serde(default)]
struct CollaboratorPublicSettings {
    public_base_url: String,
}

pub(crate) struct TaskEntry {
    pub(crate) spec: ScanTaskSpec,
    pub(crate) summary: ScanTaskSummary,
    pub(crate) control: Arc<AttackControl>,
    pub(crate) log: Vec<ScanLogLine>,
    pub(crate) issues: Vec<proxy::active::AuditIssue>,
    pub(crate) crawl: Option<CrawlReport>,
    pub(crate) discovered: Vec<Arc<DiscoveredPath>>,
    pub(crate) endpoint_findings: Vec<EndpointFinding>,
    pub(crate) browser: Option<BrowserCrawlReport>,
    pub(crate) params: Vec<Arc<DiscoveredParam>>,
    pub(crate) ai: Vec<AiCheckResult>,
    pub(crate) ai_none: Option<NoBaseline>,
    pub(crate) untested: Untested,
    pub(crate) folded: Vec<FoldedAlert>,
    pub(super) guessed: Guessed,
    /// How the audit or the guessing of names ended, once one did.
    pub(crate) ending: Option<ScanEnding>,
    /// A crawl as an account could not stay signed in.
    pub(crate) signed_out: bool,
    /// Why the audit of an account could not.
    pub(crate) audit_signed_out: Option<String>,
    pub(crate) running: bool,
    pub(crate) log_seq: u64,
}

impl TaskEntry {
    fn snapshot(&self) -> ScanTaskSummary {
        let mut summary = self.summary.clone();
        if self.running && self.control.is_paused() {
            summary.state = ScanState::Paused;
        }
        summary.can_go_on = !self.running && self.guessed.can_go_on();
        summary
    }

    fn detail(&self) -> ScanTaskDetail {
        ScanTaskDetail {
            summary: self.snapshot(),
            spec: self.spec.clone(),
            log: self.log.clone(),
            issues: self.issues.clone(),
            crawl: self.crawl.clone(),
            discovered: self.discovered.clone(),
            nothing: self.guessed.nothing(),
            learned: self.guessed.learned(),
            tally: self.guessed.tally(),
            unlisted: self.guessed.unlisted(),
            endpoint_findings: self.endpoint_findings.clone(),
            browser: self.browser.clone(),
            params: self.params.clone(),
            ai: self.ai.clone(),
            ai_none: self.ai_none.clone(),
            audit_signed_out: self.audit_signed_out.clone(),
            untested: self.untested.clone(),
            folded: self.folded.clone(),
        }
    }

    /// Take over how an audit or a run that guesses names ended and what it left out.
    pub(super) fn end(&mut self, ending: ScanEnding, untested: Untested) {
        if let Some(err) = ending.error() {
            self.summary.error = Some(err.to_string());
            self.log("error", err);
        }
        if let ScanEnding::Halted { halt } = ending {
            self.summary.halt = Some(halt);
            self.log("warn", format!("Ended early: {halt}"));
        }
        self.summary.untested = untested.total();
        if self.summary.untested > 0 {
            self.log("info", format!("{} not tested", self.summary.untested));
        }
        self.untested = untested;
        self.ending = Some(ending);
    }

    /// Whether it ended because its signed scope no longer holds. A run that is refused by it
    /// stops itself, before the stop of all that sends comes.
    pub(super) fn stopped_by_scope(&self) -> bool {
        self.control.stopped_by_scope()
            || self.ending == Some(ScanEnding::Stopped) && !self.control.is_stopped()
    }

    /// The state a task that is through its work ends in.
    fn final_state(&self) -> ScanState {
        if self.summary.error.is_some() {
            return ScanState::Failed;
        }
        if self.signed_out && !self.control.is_stopped() {
            return ScanState::Incomplete;
        }
        match &self.ending {
            Some(ScanEnding::HistoryFailed { .. } | ScanEnding::Refused { .. }) => {
                ScanState::Failed
            }
            Some(ScanEnding::BudgetSpent | ScanEnding::Halted { .. }) => ScanState::Incomplete,
            Some(ScanEnding::Stopped) => ScanState::Stopped,
            Some(ScanEnding::Completed) if self.untested.is_incomplete() => ScanState::Incomplete,
            Some(ScanEnding::Completed) => ScanState::Finished,
            None if self.control.is_stopped() => ScanState::Stopped,
            None => ScanState::Finished,
        }
    }

    pub(crate) fn log(&mut self, level: &str, message: impl Into<String>) {
        if self.log.len() >= MAX_LOG_LINES {
            self.log.remove(0);
        }
        self.log_seq += 1;
        self.log.push(ScanLogLine {
            seq: self.log_seq,
            time_ms: now_ms(),
            level: level.to_string(),
            message: message.into(),
        });
    }
}

/// Session-scoped scan task registry with bounded task history (`MAX_TASKS`) and log ring
/// (`MAX_LOG_LINES`).
pub struct ScanRegistry {
    tasks: StdMutex<BTreeMap<u64, TaskEntry>>,
}

/// Task ids are unique across the registries of a run, so an event from a workspace that was
/// switched away never names a task of the open one.
static NEXT_TASK_ID: AtomicU64 = AtomicU64::new(1);

impl ScanRegistry {
    pub fn new() -> Self {
        Self {
            tasks: StdMutex::new(BTreeMap::new()),
        }
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, BTreeMap<u64, TaskEntry>> {
        self.tasks
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    pub fn list(&self) -> Vec<ScanTaskSummary> {
        self.lock()
            .values()
            .rev()
            .map(TaskEntry::snapshot)
            .collect()
    }

    pub fn contains(&self, task_id: u64) -> bool {
        self.lock().contains_key(&task_id)
    }

    pub fn get(&self, task_id: u64) -> Option<ScanTaskDetail> {
        self.lock().get(&task_id).map(TaskEntry::detail)
    }

    pub fn spec_of(&self, task_id: u64) -> Option<ScanTaskSpec> {
        self.lock().get(&task_id).map(|e| e.spec.clone())
    }

    pub fn insert_task(
        &self,
        spec: ScanTaskSpec,
    ) -> Result<(u64, ScanTaskSummary, Arc<AttackControl>), String> {
        let id = NEXT_TASK_ID.fetch_add(1, Ordering::Relaxed);
        let control = Arc::new(AttackControl::default());
        let now = now_ms();
        let summary = ScanTaskSummary {
            id,
            name: if spec.name.trim().is_empty() {
                format!("Scan {id}")
            } else {
                spec.name.trim().to_string()
            },
            target: super::model::target_label(&spec),
            kind: spec.kind,
            state: spec.kind.first_state(),
            created_at_ms: now,
            started_at_ms: now,
            finished_at_ms: None,
            pages_crawled: 0,
            paths_found: 0,
            hidden: 0,
            items_total: if spec.kind.guesses_names() {
                spec.seeds.len()
            } else {
                0
            },
            items_done: 0,
            requests_sent: 0,
            current_url: None,
            issue_counts: BTreeMap::new(),
            untested: 0,
            halt: None,
            can_go_on: false,
            stopped_by_scope: false,
            error: None,
        };
        let mut guard = self.lock();
        while guard.len() >= MAX_TASKS {
            let Some(oldest) = guard.iter().find(|(_, e)| !e.running).map(|(k, _)| *k) else {
                return Err(crate::i18n::format(
                    "scans.error.too_many",
                    &[("count", &MAX_TASKS)],
                ));
            };
            guard.remove(&oldest);
        }
        guard.insert(
            id,
            TaskEntry {
                spec,
                summary: summary.clone(),
                control: Arc::clone(&control),
                log: Vec::new(),
                issues: Vec::new(),
                crawl: None,
                discovered: Vec::new(),
                endpoint_findings: Vec::new(),
                browser: None,
                params: Vec::new(),
                ai: Vec::new(),
                ai_none: None,
                untested: Untested::default(),
                folded: Vec::new(),
                guessed: Guessed::default(),
                ending: None,
                signed_out: false,
                audit_signed_out: None,
                running: true,
                log_seq: 0,
            },
        );
        Ok((id, summary, control))
    }

    /// Task `id`, which runs, begins where an earlier run of it ended.
    fn goes_on(&self, id: u64) -> bool {
        self.lock()
            .get(&id)
            .is_some_and(|entry| entry.guessed.can_go_on())
    }

    /// A task that ended early runs again from where it was; `None` when it cannot.
    pub(super) fn go_on(
        &self,
        id: u64,
    ) -> Option<(ScanTaskSpec, ScanTaskSummary, Arc<AttackControl>)> {
        let mut guard = self.lock();
        let entry = guard.get_mut(&id)?;
        if entry.running || !entry.guessed.can_go_on() {
            return None;
        }
        entry.control = Arc::new(AttackControl::default());
        entry.running = true;
        entry.ending = None;
        entry.untested = Untested::default();
        entry.summary.state = entry.spec.kind.first_state();
        entry.summary.started_at_ms = now_ms();
        entry.summary.finished_at_ms = None;
        entry.summary.stopped_by_scope = false;
        entry.summary.untested = 0;
        entry.summary.halt = None;
        entry.summary.error = None;
        entry.log("info", "Going on where it ended");
        Some((
            entry.spec.clone(),
            entry.snapshot(),
            Arc::clone(&entry.control),
        ))
    }

    pub(crate) fn update(
        &self,
        id: u64,
        change: impl FnOnce(&mut TaskEntry),
    ) -> Option<ScanTaskSummary> {
        let mut guard = self.lock();
        let entry = guard.get_mut(&id)?;
        change(entry);
        Some(entry.snapshot())
    }

    pub fn control(&self, task_id: Option<u64>, action: ScanControlAction) -> Vec<ScanTaskSummary> {
        let mut guard = self.lock();
        let mut updated = Vec::new();
        for (&id, entry) in guard.iter_mut() {
            if !entry.running || task_id.is_some_and(|want| want != id) {
                continue;
            }
            match action {
                ScanControlAction::Pause => entry.control.pause(),
                ScanControlAction::Resume => entry.control.resume(),
                ScanControlAction::Stop => entry.control.stop(),
            }
            entry.log("info", format!("{action:?} requested").to_ascii_lowercase());
            updated.push(entry.snapshot());
        }
        updated
    }

    pub fn rename(&self, task_id: u64, name: &str) -> Option<ScanTaskSummary> {
        let trimmed = name.trim();
        if trimmed.is_empty() {
            return None;
        }
        self.update(task_id, |e| e.summary.name = trimmed.to_string())
    }

    pub fn delete(&self, task_id: u64) -> bool {
        if let Some(entry) = self.lock().remove(&task_id) {
            entry.control.stop();
            true
        } else {
            false
        }
    }
}

fn emit_ui(ui: &Option<Proxy<App>>, event: ScanUiEvent) {
    if let Some(proxy) = ui {
        proxy.send(move |app: &mut App, _| {
            super::on_task_event(app, event);
        });
    }
}

pub(super) fn update_and_emit(
    registry: &ScanRegistry,
    ui: &Option<Proxy<App>>,
    id: u64,
    change: impl FnOnce(&mut TaskEntry),
) {
    if let Some(summary) = registry.update(id, change) {
        emit_ui(
            ui,
            ScanUiEvent::Updated {
                task: Box::new(summary),
            },
        );
    }
}

/// Say which forms no scan submits, and which requests a crawl saw it does not send again.
fn log_held_as_destructive(entry: &mut TaskEntry, held_back: &Untested) {
    let forms = held_back.count(UntestedReason::FormDestroys);
    if forms > 0 {
        entry.log(
            "info",
            format!("{forms} form(s) not audited: they may sign out or delete"),
        );
    }
    let requests = held_back.count(UntestedReason::RequestDestroys);
    if requests > 0 {
        entry.log(
            "info",
            format!("{requests} request(s) not audited: they may sign out or delete"),
        );
    }
}

/// Say which requests may have left the crawl's test value on the server.
pub(crate) fn log_marked_requests(entry: &mut TaskEntry, report: &BrowserCrawlReport) {
    if report.second_visits == 0 {
        return;
    }
    entry.log(
        "info",
        format!(
            "Pages opened a second time, with a test value in the storage and cookies they read: \
             {}. What they sent over a WebSocket, from workers, from other windows or sites' \
             frames, or while they were left is not seen, so it is not listed.",
            report.second_visits
        ),
    );
    let marked = &report.marked_requests;
    if marked.is_empty() {
        return;
    }
    entry.log(
        "warn",
        "They sent the test value, or may have, and the server may have saved it. Check what \
         these requests changed:",
    );
    for request in marked {
        let unsure = if request.body_unread {
            " (not sure: its body could not be read)"
        } else {
            ""
        };
        entry.log(
            "warn",
            format!("{} {}{unsure}", request.method, request.url),
        );
    }
    if report.marked_requests_unlisted > 0 {
        entry.log(
            "warn",
            format!("and {} more", report.marked_requests_unlisted),
        );
    }
}

/// Enabled custom checks with an `active` section from the workspace store.
///
/// With them comes what was left out of all that are turned on, and why.
pub(crate) fn enabled_active_checks(store: &WorkspaceStore) -> (Vec<AuditTemplate>, Vec<String>) {
    let (mut checks, mut skipped) = (Vec::new(), Vec::new());
    match store.list_audit_templates() {
        Ok(templates) => {
            for template in templates.into_iter().filter(|t| t.enabled) {
                match parse_yaml_template(&template.yaml_text) {
                    Ok(check) if check.active.is_some() => checks.push(check),
                    Ok(_) => {}
                    Err(why) => skipped.push(format!(
                        "The custom check {} was left out: {why}",
                        template.name
                    )),
                }
            }
        }
        Err(why) => skipped.push(format!(
            "Custom checks were left out, as they could not be read: {why}"
        )),
    }
    (checks, skipped)
}

/// Effective OAST HTTP callback base (`<base>/cb`), or `None` if the catcher is stopped.
async fn collaborator_callback_base(
    store: &WorkspaceStore,
    active_oast: &Arc<Mutex<Option<RunningOastCatcher>>>,
) -> Option<String> {
    let guard = active_oast.lock().await;
    let catcher = guard.as_ref()?;
    let public_base = store
        .get_kv(domain::COLLABORATOR_SETTINGS_KEY)
        .ok()
        .flatten()
        .and_then(|raw| serde_json::from_str::<CollaboratorPublicSettings>(&raw).ok())
        .map(|s| s.public_base_url.trim().trim_end_matches('/').to_string())
        .filter(|s| !s.is_empty());
    match public_base {
        Some(base) => Some(format!("{base}/cb")),
        None => Some(catcher.callback_base()),
    }
}

/// Effective OAST DNS zone when the DNS catcher is running.
async fn collaborator_dns_zone(
    active_oast_dns: &Arc<Mutex<Option<RunningDnsCatcher>>>,
) -> Option<String> {
    active_oast_dns
        .lock()
        .await
        .as_ref()
        .map(|d| d.zone.clone())
}

fn proxy_browser_flags(proxy_addr: SocketAddr, ca_spki_sha256: &str) -> Vec<String> {
    vec![
        format!("--proxy-server=http://{proxy_addr}"),
        format!("--proxy-bypass-list=<-loopback>;{POC_HOST}"),
        format!("--ignore-certificate-errors-spki-list={ca_spki_sha256}"),
    ]
}

/// A chosen History row the scan leaves out, and what the log says of it.
pub(crate) struct LeftOut {
    pub(crate) request: AuditRequest,
    reason: UntestedReason,
    why: String,
}

impl LeftOut {
    fn new(
        method: String,
        url: String,
        headers: HeaderList,
        reason: UntestedReason,
        why: &str,
    ) -> Box<Self> {
        let named = if method.is_empty() {
            url.clone()
        } else {
            format!("{method} {}", proxy::shown_url(&url))
        };
        Box::new(Self {
            why: format!("{named}: {why}, so it is not tested"),
            request: AuditRequest {
                method,
                url,
                headers,
                body: Vec::new(),
            },
            reason,
        })
    }
}

/// The History row `id`. One that is not there, or cannot be read, is named `History #id`.
fn history_record(store: &WorkspaceStore, id: i64) -> Result<TrafficRecord, Box<LeftOut>> {
    let left = |reason, why: &str| {
        let name = format!("History #{id}");
        LeftOut::new(String::new(), name, HeaderList::default(), reason, why)
    };
    match store.get_traffic_by_id(id) {
        Ok(Some(record)) => Ok(record),
        Ok(None) => Err(left(UntestedReason::Gone, "no longer in History")),
        Err(err) => Err(left(
            UntestedReason::NotRead,
            &format!("History could not be read: {err}"),
        )),
    }
}

/// The request History holds under `id`.
pub(crate) fn request_from_traffic(
    store: &WorkspaceStore,
    blobs: &BlobStore,
    id: i64,
) -> Result<AuditRequest, Box<LeftOut>> {
    let record = history_record(store, id)?;
    let url = crate::host::record_url(&record);
    let request_headers = HeaderList::from_json(&record.request_headers_json).unwrap_or_default();
    let raw_body = match record.request_blob_hash.as_deref() {
        _ if record.request_body_missing => Err("History does not hold its body".to_string()),
        Some(hash) => blobs
            .get(hash)
            .map_err(|err| format!("its body could not be read: {err}")),
        None => Ok(Vec::new()),
    };
    let raw_body = match raw_body {
        Ok(body) => body,
        Err(why) => {
            return Err(LeftOut::new(
                record.method,
                url,
                request_headers,
                UntestedReason::NotRead,
                &why,
            ));
        }
    };
    // The bytes as the application reads them: decompressed where that can be done, and as
    // they were sent, still saying how they are coded, where it cannot.
    let coding = request_headers.get_joined("content-encoding");
    let (body, decoded) =
        match decode_http_body(coding.as_deref(), &raw_body, DEFAULT_MAX_DECODED_BYTES) {
            Ok(decoded) => (decoded.bytes, true),
            Err(EncodingError::LimitExceeded { .. }) => {
                return Err(LeftOut::new(
                    record.method,
                    url,
                    request_headers,
                    UntestedReason::Unreadable,
                    &format!("its body is larger than {DEFAULT_MAX_DECODED_BYTES} bytes"),
                ));
            }
            Err(_) => (raw_body, false),
        };
    // A virtual host found at an address is only reached by its `Host`.
    let virtual_host = record.tool == domain::TrafficTool::Discovery
        && url::Url::parse(&url).is_ok_and(|url| {
            url.host_str()
                .zip(url.port_or_known_default())
                .is_some_and(|(host, port)| !asks_for_host(&request_headers, host, port))
        });
    let headers = request_headers
        .into_iter()
        .filter(|(k, _)| {
            if k.eq_ignore_ascii_case("host") {
                return virtual_host;
            }
            !(["content-length", "transfer-encoding", "connection"]
                .iter()
                .any(|skip| k.eq_ignore_ascii_case(skip))
                || decoded && k.eq_ignore_ascii_case("content-encoding"))
        })
        .collect();
    Ok(AuditRequest {
        method: record.method,
        url,
        headers,
        body,
    })
}

/// Count a History row the scan leaves out, and say why.
fn hold_back(
    registry: &ScanRegistry,
    ui: &Option<Proxy<App>>,
    id: u64,
    held_back: &mut Untested,
    left: &LeftOut,
) {
    held_back.add_request(&left.request, left.reason);
    update_and_emit(registry, ui, id, |e| e.log("error", left.why.clone()));
}

/// The first of `items`, and how many are not named.
fn listed(items: &[String]) -> String {
    const NAMED: usize = 20;
    let mut said = items[..items.len().min(NAMED)].join(", ");
    if items.len() > NAMED {
        said.push_str(&format!(" and {} more", items.len() - NAMED));
    }
    said
}

#[derive(Clone)]
pub(crate) struct ScanDeps {
    pub(crate) workspace_dir: PathBuf,
    pub(crate) store: WorkspaceStore,
    pub(crate) blobs: BlobStore,
    pub(crate) bus: EventBus,
    pub(crate) scope: Arc<Mutex<ScopePolicy>>,
    pub(crate) pacer: Arc<Mutex<EgressPacer>>,
    pub(crate) sessions: Arc<SessionRegistry>,
    /// The person's vault, for a login step of an account a crawl acts as.
    pub(crate) vault: AgentVaultBroker,
    pub(crate) proxy: Arc<Mutex<Option<RunningProxy>>>,
    pub(crate) active_oast: Arc<Mutex<Option<RunningOastCatcher>>>,
    pub(crate) active_oast_dns: Arc<Mutex<Option<RunningDnsCatcher>>>,
    /// The callback server new payloads name in place of this computer's listeners.
    pub(crate) callback_server: Option<proxy::oast_server::CallbackServer>,
}

impl ScanDeps {
    pub(crate) fn from_host(host: &Host) -> Self {
        Self {
            workspace_dir: host.workspace_dir.clone(),
            store: host.store.clone(),
            blobs: host.blobs.clone(),
            bus: host.bus.clone(),
            scope: Arc::clone(&host.scope),
            pacer: Arc::clone(&host.pacer),
            sessions: Arc::clone(&host.sessions),
            vault: host.vault.for_operator(),
            proxy: Arc::clone(&host.proxy),
            active_oast: Arc::clone(&host.active_oast),
            active_oast_dns: Arc::clone(&host.active_oast_dns),
            callback_server: Some(host.callback_server.clone()),
        }
    }
}

fn record_endpoint_finding(
    registry: &ScanRegistry,
    ui: &Option<Proxy<App>>,
    id: u64,
    finding: EndpointFinding,
) {
    update_and_emit(registry, ui, id, |e| {
        *e.summary
            .issue_counts
            .entry(severity_name_from_api(finding.severity))
            .or_default() += 1;
        e.log(
            "issue",
            format!(
                "{} ({}) at {} {}",
                finding.title, finding.category, finding.method, finding.url
            ),
        );
        e.endpoint_findings.push(finding);
    });
}

async fn run_browser_crawl_task(
    registry: &ScanRegistry,
    ui: &Option<Proxy<App>>,
    deps: &ScanDeps,
    id: u64,
    spec: &ScanTaskSpec,
    ctx: AttackContext<'_>,
    control: &AttackControl,
) -> Result<BrowserCrawlReport, String> {
    let executable =
        find_chromium().ok_or("Browser crawls need Chrome, Chromium, Edge or Brave installed.")?;
    // Kept until the crawl ends: the browser sends through it.
    let (listener, spki) = {
        let guard = deps.proxy.lock().await;
        let proxy = guard
            .as_ref()
            .ok_or("Start the MITM proxy before launching a browser crawl.")?;
        let listener = proxy
            .crawler_listener()
            .await
            .map_err(|e| format!("The proxy could not open a port for the crawl: {e}"))?;
        (listener, proxy.ca_spki_sha256.clone())
    };
    let profile = deps
        .workspace_dir
        .join(format!("browser-crawl-profile-{id}"));
    let _ = std::fs::remove_dir_all(&profile);
    let browser = Browser::launch(
        &executable,
        &profile,
        &proxy_browser_flags(listener.addr, &spki),
    )
    .await
    .map_err(|e| e.to_string())?;

    let result = browser_crawl(
        &browser,
        &spec.seeds,
        &spec.browser,
        ctx,
        control,
        |event| match event {
            BrowserCrawlEvent::Page { page } => update_and_emit(registry, ui, id, |e| {
                e.summary.pages_crawled += 1;
                e.summary.current_url = Some(page.url.clone());
                e.log(
                    "debug",
                    format!("Visited {} ({} links)", page.url, page.links),
                );
            }),
            BrowserCrawlEvent::ScriptRequest { request } => {
                update_and_emit(registry, ui, id, |e| {
                    e.log(
                        "info",
                        format!("{} call {} {}", request.kind, request.method, request.url),
                    );
                })
            }
            BrowserCrawlEvent::DomHit { finding } => {
                record_endpoint_finding(registry, ui, id, *finding);
            }
            BrowserCrawlEvent::Error { url, message } => update_and_emit(registry, ui, id, |e| {
                e.log("warn", format!("{url}: {message}"));
            }),
        },
    )
    .await
    .map_err(|e| e.to_string());

    browser.close().await;
    result
}

/// One response a passive scan reads.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct PassiveInput {
    traffic_id: Option<i64>,
    host: String,
    path: String,
    status: Option<u16>,
    https: bool,
    origin: Option<String>,
    headers: HeaderList,
    pub(super) body: String,
}

/// A History exchange's response, for the passive rules.
fn passive_from_traffic(
    store: &WorkspaceStore,
    blobs: &BlobStore,
    id: i64,
) -> Result<PassiveInput, Box<LeftOut>> {
    let record = history_record(store, id)?;
    let headers = HeaderList::from_json(&record.response_headers_json).unwrap_or_default();
    let request_headers = HeaderList::from_json(&record.request_headers_json).unwrap_or_default();
    if record.answered_by_penta() {
        return Err(LeftOut::new(
            record.method.clone(),
            crate::host::record_url(&record),
            request_headers,
            UntestedReason::NoAnswer,
            "a match and replace rule answered it, not the server",
        ));
    }
    let raw_body = match record.response_blob_hash.as_deref().map(|h| blobs.get(h)) {
        Some(Ok(body)) => body,
        None => Vec::new(),
        Some(Err(err)) => {
            return Err(LeftOut::new(
                record.method.clone(),
                crate::host::record_url(&record),
                request_headers,
                UntestedReason::NotRead,
                &format!("its response body could not be read: {err}"),
            ));
        }
    };
    let body = decode_body_for_text(headers.get_joined("content-encoding").as_deref(), &raw_body);
    Ok(PassiveInput {
        traffic_id: Some(id),
        host: record.host.clone(),
        path: record.path.clone(),
        status: (record.status_code > 0).then_some(record.status_code),
        https: record.scheme == domain::store::TrafficScheme::Https,
        origin: request_headers.get("origin").map(str::to_string),
        headers,
        body,
    })
}

/// A message with no History record: its request's URL and its raw response.
fn passive_from_raw(url: &str, origin: Option<&str>, response: &str) -> PassiveInput {
    let raw = crate::panes::editor::raw::Raw::parse(response);
    let status = raw
        .start
        .split_whitespace()
        .nth(1)
        .and_then(|s| s.parse::<u16>().ok());
    let (scheme, rest) = url.split_once("://").unwrap_or(("http", url));
    let split = rest.find(['/', '?', '#']).unwrap_or(rest.len());
    let path = rest[split..].split('#').next().unwrap_or_default();
    PassiveInput {
        traffic_id: None,
        host: rest[..split].to_string(),
        path: if path.starts_with('/') {
            path.to_string()
        } else {
            format!("/{path}")
        },
        status,
        https: scheme.eq_ignore_ascii_case("https"),
        origin: origin.map(str::to_string),
        headers: raw
            .headers()
            .into_iter()
            .map(|(n, v)| (n.to_string(), v.to_string()))
            .collect(),
        body: raw.body,
    }
}

/// The passive rules over the task's responses, nothing sent: alerts are stored with the other
/// passive alerts (Findings) and counted on the task.
fn run_passive_scan(
    registry: &Arc<ScanRegistry>,
    ui: &Option<Proxy<App>>,
    deps: &ScanDeps,
    id: u64,
    spec: &ScanTaskSpec,
) {
    let mut inputs = Vec::new();
    let mut left_out = Untested::default();
    for tid in &spec.traffic_ids {
        match passive_from_traffic(&deps.store, &deps.blobs, *tid) {
            Ok(input) => inputs.push(input),
            Err(left) => hold_back(registry, ui, id, &mut left_out, &left),
        }
    }
    if let (Some(response), Some(request)) = (&spec.response, spec.requests.first()) {
        inputs.push(passive_from_raw(
            &request.url,
            request.headers.get("origin"),
            response,
        ));
    }
    let (_, skipped) = enabled_active_checks(&deps.store);
    update_and_emit(registry, ui, id, |e| {
        e.summary.items_total = inputs.len();
        e.log(
            "info",
            format!("Reading {} response(s) passively", inputs.len()),
        );
        for why in skipped {
            e.log("warn", why);
        }
    });
    for (index, input) in inputs.iter().enumerate() {
        let ctx = proxy::passive::PassiveScanContext {
            status_code: input.status,
            request_origin: input.origin.as_deref(),
            is_https: input.https,
            set_cookie_headers: &[],
            timestamp_ms: now_ms(),
        };
        let (alerts, stored) = match input.traffic_id {
            Some(tid) => proxy::passive::scan_and_persist_passive_alerts_with_context(
                &deps.store,
                tid,
                &input.host,
                &input.path,
                &input.headers,
                &input.body,
                &ctx,
            ),
            None => {
                let alerts = proxy::passive::analyze_response_with_context(
                    None,
                    &input.host,
                    &input.path,
                    &input.headers,
                    &input.body,
                    &ctx,
                );
                let stored = proxy::passive::persist_passive_alerts(&deps.store, &alerts);
                (alerts, stored)
            }
        };
        update_and_emit(registry, ui, id, |e| {
            e.summary.items_done = index + 1;
            for a in &alerts {
                *e.summary
                    .issue_counts
                    .entry(a.severity.clone())
                    .or_default() += 1;
                e.log(
                    "issue",
                    format!("{} at {}{} ({})", a.title, a.host, a.path, a.rule_id),
                );
            }
            if let Err(why) = stored {
                let error = format!(
                    "An alert at {}{} could not be saved: {why}",
                    input.host, input.path
                );
                e.log("error", error.as_str());
                e.summary.error = Some(error);
            }
            if alerts.is_empty() {
                e.log(
                    "info",
                    format!("No passive alerts at {}{}", input.host, input.path),
                );
            }
        });
    }
    if inputs.is_empty() {
        let error = if left_out.count(UntestedReason::NotRead) > 0 {
            "The exchange could not be read from History."
        } else {
            "The exchange is no longer in History."
        };
        update_and_emit(registry, ui, id, |e| {
            e.summary.error = Some(error.to_string());
            e.log("error", error);
        });
    }
    if left_out.total() > 0 {
        update_and_emit(registry, ui, id, |e| {
            e.end(ending_of(&e.control), left_out);
        });
    }
}

/// How a phase whose report names no ending of its own ended.
fn ending_of(control: &AttackControl) -> ScanEnding {
    if control.is_stopped() {
        ScanEnding::Stopped
    } else {
        ScanEnding::Completed
    }
}

pub(crate) async fn run_task_in_registry(
    registry: Arc<ScanRegistry>,
    ui: Option<Proxy<App>>,
    deps: ScanDeps,
    id: u64,
    spec: ScanTaskSpec,
    spec_requests: Vec<AuditRequest>,
    control: Arc<AttackControl>,
) {
    // Always enforce operator scope policy and workspace egress pacer.
    let policy = deps.scope.lock().await.for_operator();
    let pacer = deps.pacer.lock().await.clone();

    if spec.kind == ScanKind::Passive {
        run_passive_scan(&registry, &ui, &deps, id, &spec);
    }
    let mut requests: Vec<AuditRequest> = Vec::new();
    // What was left out before the last phase, listed with what that one leaves.
    let mut held_back = Untested::default();
    // What a run that goes on left out was said before, and it may be through with a row that
    // is gone since.
    let goes_on = registry.goes_on(id);
    if spec.kind != ScanKind::Passive {
        let (mut rows, mut unread) = (Vec::new(), Vec::new());
        for tid in &spec.traffic_ids {
            match request_from_traffic(&deps.store, &deps.blobs, *tid) {
                Ok(request) => {
                    requests.push(request);
                    rows.push(*tid);
                }
                Err(left) if goes_on => {
                    if left.reason != UntestedReason::Gone {
                        unread.push(*tid);
                    }
                }
                Err(left) => hold_back(&registry, &ui, id, &mut held_back, &left),
            }
        }
        registry.update(id, |e| e.guessed.read_rows(rows, &unread));
    }
    let outside = out_of_scope(
        &policy,
        spec_requests
            .iter()
            .map(|r| (r.method.as_str(), r.url.as_str(), r.url.as_str())),
    );
    if !outside.is_empty() {
        update_and_emit(&registry, &ui, id, |e| {
            e.log(
                "info",
                format!(
                    "{} endpoint(s) of the API definition are out of scope and are not tested: {}",
                    outside.len(),
                    listed(&outside)
                ),
            );
        });
    }
    requests.extend(spec.requests.iter().cloned());
    requests.extend(spec_requests);
    if spec.kind.is_request_based() && !spec.seeds.is_empty() {
        requests.extend(seed_requests(&spec.seeds));
    }

    // Set once a phase failed: a later one sends nothing.
    let mut failed = false;
    // Set once a login could not sign in: another phase would try it again, and each try
    // counts against the account.
    let mut signed_out = false;
    // One limit of sign-ins for the crawl and the audit after it.
    let budget = Arc::new(LoginBudget::default());
    // The requests among the audit's that a crawled form makes.
    let mut form_requests = Vec::new();
    if matches!(spec.kind, ScanKind::Crawl | ScanKind::CrawlAndAudit) {
        update_and_emit(&registry, &ui, id, |e| {
            e.summary.state = ScanState::Crawling;
            e.log(
                "info",
                format!(
                    "Crawling {}",
                    ui::count_label(spec.seeds.len(), "seed URL", "seed URLs")
                ),
            );
        });
        let config = CrawlConfig {
            max_depth: spec.crawl.max_depth,
            max_pages: spec.crawl.max_pages,
            request_timeout_ms: spec.crawl.request_timeout_ms,
            respect_robots_txt: spec.crawl.respect_robots_txt,
            ..CrawlConfig::default()
        };
        let mut options = CrawlOptions::default()
            .with_pacer(Arc::new(pacer.clone()))
            .with_control(Arc::clone(&control));
        options.account = spec.account.as_ref().map(|name| CrawlAccount {
            name: name.clone(),
            store: deps.store.clone(),
            sessions: Arc::clone(&deps.sessions),
            blobs: Some(deps.blobs.clone()),
            bus: Some(deps.bus.clone()),
            budget: Arc::clone(&budget),
            vault_broker: Some(deps.vault.clone()),
        });
        let crawled = match proxy::Upstream::load(&deps.store) {
            Ok(upstream) => crawl_targets(&spec.seeds, &policy, &upstream, &config, &options)
                .await
                .map_err(|e| e.to_string()),
            Err(e) => Err(e),
        };
        match crawled {
            Ok(report) => {
                if spec.kind == ScanKind::CrawlAndAudit {
                    let targets = requests_from_crawl(
                        &report,
                        &spec.seeds,
                        spec.audit.strategy == AuditStrategy::Thorough,
                        spec.account.is_some(),
                    );
                    requests.extend(targets.requests);
                    form_requests = targets.forms;
                    for (form, reason) in &targets.held {
                        held_back.add_request(form, *reason);
                    }
                }
                update_and_emit(&registry, &ui, id, |e| {
                    e.summary.pages_crawled = report.pages_crawled;
                    if let Some(out) = &report.signed_out {
                        e.signed_out = true;
                        e.log(
                            "error",
                            format!(
                                "Signed out as {}: {}. {} address(es) not visited; nothing more \
                                 is sent",
                                out.account, out.why, report.not_visited_count
                            ),
                        );
                    }
                    if let Some(reason) = &report.history_failed {
                        let error = format!("History could not record a request: {reason}");
                        e.summary.error = Some(error.clone());
                        e.log("error", error);
                    }
                    if report.signed_out.is_none()
                        && report.history_failed.is_none()
                        && let Some(first) = report.not_visited.first()
                    {
                        let level = match report.pages_crawled {
                            0 => "error",
                            _ => "info",
                        };
                        e.log(
                            level,
                            format!(
                                "{} address(es) not read. {}: {}",
                                report.not_visited_count, first.url, first.why
                            ),
                        );
                    }
                    let forms = held_back.count(UntestedReason::FormAsAccount);
                    if forms > 0 {
                        e.log(
                            "info",
                            format!(
                                "{forms} form(s) not audited: a form that is not a GET is not \
                                 sent as an account"
                            ),
                        );
                    }
                    log_held_as_destructive(e, &held_back);
                    if report.left_out_count > 0 {
                        e.log(
                            "info",
                            format!(
                                "{} address(es) left out: another host, or they \
                                 may sign out or delete",
                                report.left_out_count
                            ),
                        );
                    }
                    e.log(
                        "info",
                        format!(
                            "Crawl finished: {} pages, {} URLs, {} forms, {} out of scope skipped{}",
                            report.pages_crawled,
                            report.discovered_urls.len(),
                            report.forms_discovered.len(),
                            report.skipped_out_of_scope,
                            if report.truncated {
                                " (limit reached)"
                            } else {
                                ""
                            }
                        ),
                    );
                    if report.signed_out.is_some() && spec.kind == ScanKind::CrawlAndAudit {
                        let mut untested = Untested::default();
                        for request in &requests {
                            untested.add_request(request, UntestedReason::SignInFailed);
                        }
                        untested.merge(held_back.clone());
                        e.end(ScanEnding::Completed, untested);
                    }
                    signed_out = report.signed_out.is_some();
                    failed = report.history_failed.is_some();
                    e.crawl = Some(report);
                });
            }
            Err(err) => {
                update_and_emit(&registry, &ui, id, |e| {
                    e.summary.error = Some(err.clone());
                    e.log("error", format!("Crawl failed: {err}"));
                });
                failed = true;
            }
        }
    }

    if matches!(
        spec.kind,
        ScanKind::BrowserCrawl | ScanKind::BrowserCrawlAndAudit
    ) {
        update_and_emit(&registry, &ui, id, |e| {
            e.summary.state = ScanState::Crawling;
            e.log(
                "info",
                format!(
                    "Browser crawl of {}",
                    ui::count_label(spec.seeds.len(), "seed URL", "seed URLs")
                ),
            );
        });
        let ctx = AttackContext {
            policy: &policy,
            pacer: &pacer,
            store: &deps.store,
            blobs: Some(&deps.blobs),
            bus: Some(&deps.bus),
            sessions: Some(&deps.sessions),
        };
        match run_browser_crawl_task(&registry, &ui, &deps, id, &spec, ctx, &control).await {
            Ok(report) => {
                if spec.kind == ScanKind::BrowserCrawlAndAudit {
                    let targets = requests_from_browser_crawl(&report, &spec.seeds);
                    requests.extend(targets.requests);
                    form_requests = targets.forms;
                    for (form, reason) in &targets.held {
                        held_back.add_request(form, *reason);
                    }
                }
                update_and_emit(&registry, &ui, id, |e| {
                    log_held_as_destructive(e, &held_back);
                    log_marked_requests(e, &report);
                    e.log(
                        "info",
                        format!(
                            "Browser crawl finished: {} pages, {} XHR/fetch calls, {} forms, {} DOM sink hits, {} out of scope skipped{}",
                            report.pages.len(),
                            report.script_requests.len(),
                            report.forms.len(),
                            report.dom_hits.len(),
                            report.skipped_out_of_scope,
                            if report.truncated {
                                " (limit reached)"
                            } else {
                                ""
                            }
                        ),
                    );
                    e.browser = Some(report);
                });
            }
            Err(err) => {
                update_and_emit(&registry, &ui, id, |e| {
                    e.summary.error = Some(err.clone());
                    e.log("error", format!("Browser crawl failed: {err}"));
                });
                failed = true;
            }
        }
    }

    if spec.kind.guesses_names() {
        let ctx = AttackContext {
            policy: &policy,
            pacer: &pacer,
            store: &deps.store,
            blobs: Some(&deps.blobs),
            bus: Some(&deps.bus),
            sessions: Some(&deps.sessions),
        };
        guess_run::search(&registry, &ui, id, &spec, ctx, &control).await;
    }

    let mut api_sent = 0usize;
    // What the API scan left out: the audit after it may list the same requests.
    let mut api_untested = Untested::default();
    if spec.kind == ScanKind::Api {
        update_and_emit(&registry, &ui, id, |e| {
            e.summary.items_total = requests.len();
            e.log("info", format!("Sending {} API request(s)", requests.len()));
        });
        let ctx = AttackContext {
            policy: &policy,
            pacer: &pacer,
            store: &deps.store,
            blobs: Some(&deps.blobs),
            bus: Some(&deps.bus),
            sessions: Some(&deps.sessions),
        };
        let options = ApiScanOptions {
            probe_cors: spec.api.probe_cors,
            probe_graphql: spec.api.probe_graphql,
        };
        let report = run_api_scan(&requests, options, ctx, &control, |event| match event {
            ApiScanEvent::Item { index, total, url } => update_and_emit(&registry, &ui, id, |e| {
                e.summary.items_done = index;
                e.summary.current_url = Some(url.clone());
                e.log("debug", format!("[{}/{total}] {url}", index + 1));
            }),
            ApiScanEvent::Progress { requests_sent } => update_and_emit(&registry, &ui, id, |e| {
                e.summary.requests_sent = requests_sent;
            }),
            ApiScanEvent::Finding { finding } => {
                record_endpoint_finding(&registry, &ui, id, *finding);
            }
        })
        .await;
        api_sent = report.requests_sent;
        failed = report.error.is_some();
        signed_out = report.signed_out;
        api_untested = report.untested;
        if signed_out || !spec.kind.uses_audit(spec.api.active_audit) {
            held_back.merge(std::mem::take(&mut api_untested));
        }
        update_and_emit(&registry, &ui, id, |e| {
            e.summary.items_done = report.items_done;
            e.summary.requests_sent = report.requests_sent;
            if let Some(warning) = &report.warning {
                e.log("warn", warning.clone());
            }
            if let Some(err) = &report.error {
                e.summary.error = Some(err.clone());
                e.log("error", err.clone());
            }
            if report.not_sent > 0 {
                e.log(
                    "warn",
                    format!(
                        "{} request(s) not sent: outside scope or failed",
                        report.not_sent
                    ),
                );
            }
            if (signed_out || !spec.kind.uses_audit(spec.api.active_audit)) && held_back.total() > 0
            {
                e.end(ending_of(&control), held_back.clone());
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
                body: r.body.clone(),
            })
            .collect();
        update_and_emit(&registry, &ui, id, |e| {
            e.summary.items_total = targets.len();
            e.log(
                "info",
                format!(
                    "Probing {} endpoint(s) for HTTP request smuggling",
                    targets.len()
                ),
            );
        });
        let ctx = AttackContext {
            policy: &policy,
            pacer: &pacer,
            store: &deps.store,
            blobs: Some(&deps.blobs),
            bus: Some(&deps.bus),
            sessions: Some(&deps.sessions),
        };
        let report = run_desync_scan(&targets, spec.desync, ctx, &control, |event| match event {
            DesyncEvent::Item { index, total, url } => update_and_emit(&registry, &ui, id, |e| {
                e.summary.items_done = index;
                e.summary.items_total = total;
                e.summary.current_url = Some(url.clone());
                e.log("debug", format!("[{}/{total}] {url}", index + 1));
            }),
            DesyncEvent::Skipped { url, reason } => update_and_emit(&registry, &ui, id, |e| {
                e.log("warn", format!("{url}: {reason}"));
            }),
            DesyncEvent::Progress { requests_sent } => update_and_emit(&registry, &ui, id, |e| {
                e.summary.requests_sent = requests_sent;
            }),
            DesyncEvent::Finding { finding } => {
                record_endpoint_finding(&registry, &ui, id, *finding);
            }
        })
        .await;
        held_back.merge(report.untested);
        update_and_emit(&registry, &ui, id, |e| {
            e.summary.items_done = report.items_done;
            e.summary.requests_sent = report.requests_sent;
            if let Some(err) = &report.error {
                e.summary.error = Some(err.clone());
                e.log("error", err.clone());
            }
            if held_back.total() > 0 {
                e.end(ending_of(&control), held_back.clone());
            }
        });
    }

    if spec.kind == ScanKind::ParamDiscovery {
        let ctx = AttackContext {
            policy: &policy,
            pacer: &pacer,
            store: &deps.store,
            blobs: Some(&deps.blobs),
            bus: Some(&deps.bus),
            sessions: Some(&deps.sessions),
        };
        let held_back = held_back.clone();
        guess_run::mine(
            &registry,
            &ui,
            id,
            &spec,
            (&requests, held_back),
            ctx,
            &control,
        )
        .await;
    }

    if spec.kind == ScanKind::AiApp
        && let Some(request) = requests.first()
    {
        let planned = spec.ai.requests();
        update_and_emit(&registry, &ui, id, |e| {
            e.summary.items_total = planned;
            e.summary.current_url = Some(request.url.clone());
            e.log(
                "info",
                format!(
                    "Testing the AI feature at {} {} with {} check(s), about {planned} requests",
                    request.method,
                    request.url,
                    spec.ai.checks.len()
                ),
            );
        });
        let ctx = AttackContext {
            policy: &policy,
            pacer: &pacer,
            store: &deps.store,
            blobs: Some(&deps.blobs),
            bus: Some(&deps.bus),
            sessions: Some(&deps.sessions),
        };
        let report = run_ai_probe(request, &spec.ai, ctx, &control, |event| match event {
            AiProbeEvent::Baseline { sample } => update_and_emit(&registry, &ui, id, |e| {
                e.log(
                    "info",
                    format!(
                        "Harmless questions answered: message in `{}`, answer at `{}`",
                        sample.input.name, sample.answer
                    ),
                );
            }),
            AiProbeEvent::Check { check } => update_and_emit(&registry, &ui, id, |e| {
                e.log("debug", format!("Check {}", check.slug()));
            }),
            AiProbeEvent::Progress { requests_sent } => update_and_emit(&registry, &ui, id, |e| {
                e.summary.items_done = requests_sent.min(planned);
                e.summary.requests_sent = requests_sent;
            }),
            AiProbeEvent::Checked { result } => update_and_emit(&registry, &ui, id, |e| {
                e.log(
                    "info",
                    format!("{}: {}", result.check.slug(), result.rates()),
                );
                e.ai.push(*result);
            }),
            AiProbeEvent::Finding { finding } => {
                record_endpoint_finding(&registry, &ui, id, *finding);
            }
        })
        .await;
        update_and_emit(&registry, &ui, id, |e| {
            e.summary.requests_sent = report.requests_sent;
            if let Some(warning) = &report.warning {
                e.log("warn", warning.clone());
            }
            let completed = report.ending == ScanEnding::Completed;
            e.end(report.ending, report.untested);
            if let Some(why) = report.no_baseline.filter(|_| completed) {
                let words = why.words();
                e.log("error", words.clone());
                e.summary.error = Some(words);
                e.ai_none = Some(why);
            }
        });
    }

    if spec.kind.uses_audit(spec.api.active_audit) && failed {
        let mut untested = Untested::default();
        for request in &requests {
            untested.add_request(request, UntestedReason::Stopped);
        }
        untested.merge(held_back);
        untested.merge_unlisted(api_untested);
        update_and_emit(&registry, &ui, id, |e| {
            e.summary.untested = untested.total();
            e.untested = untested;
        });
    } else if spec.kind.uses_audit(spec.api.active_audit) && !signed_out {
        // A stopped task still goes through the audit: it sends nothing and lists what was left.
        let mut audit = spec.audit.clone();
        audit.account = spec.account.as_ref().map(|name| AuditAccount {
            name: name.clone(),
            budget: Arc::clone(&budget),
        });
        let (custom_checks, skipped) = enabled_active_checks(&deps.store);
        audit.custom_checks = custom_checks;
        if !skipped.is_empty() {
            update_and_emit(&registry, &ui, id, |e| {
                for why in skipped {
                    e.log("warn", why);
                }
            });
        }
        audit.form_requests = form_requests;
        // As it is set now: the crawl before may have taken long.
        let callback_server = deps
            .callback_server
            .clone()
            .filter(|server| spec.use_oast && server.zone_for_new().is_some());
        let silent = callback_server.as_ref().and_then(|server| server.silent());
        if callback_server.is_some() {
            audit.oast_server = callback_server;
        } else if spec.use_oast {
            audit.oast_callback_base =
                collaborator_callback_base(&deps.store, &deps.active_oast).await;
            audit.oast_dns_zone = collaborator_dns_zone(&deps.active_oast_dns).await;
        }
        update_and_emit(&registry, &ui, id, |e| {
            e.summary.state = ScanState::Auditing;
            e.summary.items_total = requests.len();
            if control.is_stopped() {
                return;
            }
            e.log(
                "info",
                format!(
                    "Auditing {} request(s), strategy {:?} ({} custom template(s))",
                    requests.len(),
                    audit.strategy,
                    audit.custom_checks.len()
                ),
            );
            if let Some(why) = &silent {
                e.log(
                    "warn",
                    format!(
                        "Callbacks are not being fetched now: {why}. Out-of-band checks count as not tested unless they are fetched when the scan ends"
                    ),
                );
            }
            if spec.use_oast
                && audit.oast_server.is_none()
                && audit.oast_callback_base.is_none()
                && audit.oast_dns_zone.is_none()
            {
                e.log(
                    "warn",
                    "Out-of-band probes skipped: neither the HTTP nor DNS Collaborator catcher is running, and no callback server is set",
                );
            }
        });
        let ctx = AttackContext {
            policy: &policy,
            pacer: &pacer,
            store: &deps.store,
            blobs: Some(&deps.blobs),
            bus: Some(&deps.bus),
            sessions: Some(&deps.sessions),
        };
        let report = run_active_audit(&requests, &audit, ctx, &control, |event| match event {
            AuditEvent::Item {
                index,
                total,
                url,
                insertion_points,
            } => update_and_emit(&registry, &ui, id, |e| {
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
            AuditEvent::EvidenceNotStored { finding_id, reason } => {
                update_and_emit(&registry, &ui, id, |e| {
                    e.log(
                        "warn",
                        format!("{finding_id}: its requests are not attached: {reason}"),
                    );
                });
            }
            AuditEvent::Progress { requests_sent } => update_and_emit(&registry, &ui, id, |e| {
                e.summary.requests_sent = api_sent + requests_sent;
            }),
            AuditEvent::Issue { issue } => update_and_emit(&registry, &ui, id, |e| {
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
                e.issues.push(*issue);
            }),
        })
        .await;
        let mut report = report;
        report.untested.merge(held_back);
        report.untested.merge_unlisted(api_untested);
        update_and_emit(&registry, &ui, id, |e| {
            if spec.account.is_some() && report.untested.count(UntestedReason::SignInFailed) > 0 {
                e.audit_signed_out.clone_from(&report.warning);
            }
            e.summary.items_done = report.items_done;
            e.summary.requests_sent = api_sent + report.requests_sent;
            if let Some(warning) = &report.warning {
                e.log("warn", warning.clone());
            }
            let folded: usize = report.folded.iter().map(|alert| alert.count).sum();
            if folded > 0 {
                e.log("info", format!("{folded} repeated low alert(s) folded"));
            }
            e.folded = report.folded;
            e.end(report.ending, report.untested);
        });
    }

    update_and_emit(&registry, &ui, id, |e| {
        e.running = false;
        e.summary.current_url = None;
        e.summary.finished_at_ms = Some(now_ms());
        e.summary.state = e.final_state();
        e.summary.stopped_by_scope = e.stopped_by_scope();
        let final_state = e.summary.state;
        e.log(
            "info",
            format!("Task {}", final_state.label().to_ascii_lowercase()),
        );
    });
}

impl Host {
    /// Stops every running task: the workspace is closing.
    pub fn stop_scan_tasks(&self) {
        self.scan_tasks.control(None, ScanControlAction::Stop);
    }

    pub fn has_scan_task(&self, task_id: u64) -> bool {
        self.scan_tasks.contains(task_id)
    }

    pub fn list_scan_tasks(&self) -> Vec<ScanTaskSummary> {
        self.scan_tasks.list()
    }

    pub fn get_scan_task(&self, task_id: u64) -> Option<ScanTaskDetail> {
        self.scan_tasks.get(task_id)
    }

    /// Waits until a scan has ended, or for [`HEADLESS_SCAN_WAIT`].
    pub(super) async fn scan_ended(&self, task_id: u64) {
        let ended = async {
            while (self.get_scan_task(task_id)).is_some_and(|t| t.summary.state.is_running()) {
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        };
        let _ = tokio::time::timeout(HEADLESS_SCAN_WAIT, ended).await;
    }

    pub fn start_scan_task(
        &self,
        spec: ScanTaskSpec,
        ui: Option<Proxy<App>>,
    ) -> Result<u64, String> {
        validate_spec(&spec)?;
        if spec.unconfirmed() {
            return Err(crate::i18n::text("scans.error.confirm"));
        }
        let has_manual =
            !spec.traffic_ids.is_empty() || !spec.requests.is_empty() || !spec.seeds.is_empty();
        let api = if spec.kind == ScanKind::Api {
            api_spec_requests(&spec.api)?
        } else {
            ApiRequests::default()
        };
        let skipped = &api.unsafe_skipped;
        if spec.kind == ScanKind::Api && !has_manual && api.requests.is_empty() {
            return Err(if !api.unresolved.is_empty() {
                crate::i18n::format(
                    "scans.error.all_unresolved",
                    &[("list", &listed(&api.unresolved))],
                )
            } else if skipped.is_empty() {
                crate::i18n::text("scans.error.no_endpoints")
            } else {
                crate::i18n::format("scans.error.all_unsafe", &[("count", &skipped.len())])
            });
        }

        let (id, summary, control) = self.scan_tasks.insert_task(spec.clone())?;
        let mut left_out = Vec::new();
        if !skipped.is_empty() {
            left_out.push(format!(
                "State-changing endpoints skipped (unsafe methods off): {}: {}",
                skipped.len(),
                listed(skipped)
            ));
        }
        if !api.unresolved.is_empty() {
            left_out.push(format!(
                "Endpoints not sent because they need a variable the file gives no value: {}: {}",
                api.unresolved.len(),
                listed(&api.unresolved)
            ));
        }
        if api.cut > 0 {
            left_out.push(format!(
                "Endpoints past the limit of one import, not tested: {}",
                api.cut
            ));
        }
        left_out.extend(api.notes.iter().map(ToString::to_string));
        let spec_requests = api.requests;
        if !left_out.is_empty() {
            update_and_emit(&self.scan_tasks, &ui, id, |e| {
                for line in left_out {
                    e.log("info", line);
                }
            });
        }
        emit_ui(
            &ui,
            ScanUiEvent::Updated {
                task: Box::new(summary),
            },
        );

        let deps = ScanDeps::from_host(self);
        let registry = Arc::clone(&self.scan_tasks);
        self.runtime.spawn(run_task_in_registry(
            registry,
            ui,
            deps,
            id,
            spec,
            spec_requests,
            control,
        ));
        Ok(id)
    }

    /// The task goes on where it ended early, with a request limit of its own.
    pub fn go_on_scan_task(&self, task_id: u64, ui: Option<Proxy<App>>) -> Result<(), String> {
        let (spec, summary, control) = self
            .scan_tasks
            .go_on(task_id)
            .ok_or_else(|| crate::i18n::text("scans.error.cannot_go_on"))?;
        emit_ui(
            &ui,
            ScanUiEvent::Updated {
                task: Box::new(summary),
            },
        );
        self.runtime.spawn(run_task_in_registry(
            Arc::clone(&self.scan_tasks),
            ui,
            ScanDeps::from_host(self),
            task_id,
            spec,
            Vec::new(),
            control,
        ));
        Ok(())
    }

    pub fn control_scan_task(
        &self,
        task_id: Option<u64>,
        action: ScanControlAction,
        ui: Option<Proxy<App>>,
    ) {
        for task in self.scan_tasks.control(task_id, action) {
            emit_ui(
                &ui,
                ScanUiEvent::Updated {
                    task: Box::new(task),
                },
            );
        }
    }

    pub fn rename_scan_task(&self, task_id: u64, name: String, ui: Option<Proxy<App>>) {
        if let Some(task) = self.scan_tasks.rename(task_id, &name) {
            emit_ui(
                &ui,
                ScanUiEvent::Updated {
                    task: Box::new(task),
                },
            );
        }
    }

    pub fn delete_scan_task(&self, task_id: u64, ui: Option<Proxy<App>>) {
        if self.scan_tasks.delete(task_id) {
            emit_ui(&ui, ScanUiEvent::Removed { task_id });
        }
    }

    pub fn rerun_scan_task(&self, task_id: u64, ui: Option<Proxy<App>>) -> Result<u64, String> {
        let spec = self
            .scan_tasks
            .spec_of(task_id)
            .ok_or_else(|| crate::i18n::text("scans.error.not_found"))?;
        self.start_scan_task(spec, ui)
    }

    /// The request History holds under `id`, or why there is none to send.
    pub fn scan_request(
        &self,
        id: i64,
    ) -> impl Future<Output = Result<AuditRequest, UntestedReason>> + Send + 'static {
        let (store, blobs) = (self.store.clone(), self.blobs.clone());
        async move { request_from_traffic(&store, &blobs, id).map_err(|left| left.reason) }
    }

    /// Asks an AI feature the two harmless questions of its test.
    pub fn try_ai_app(
        &self,
        request: AuditRequest,
        target: AiTarget,
        known: KnownText,
    ) -> impl Future<Output = Result<AiSample, NoBaseline>> + Send + 'static {
        let deps = ScanDeps::from_host(self);
        async move {
            let policy = deps.scope.lock().await.for_operator();
            let pacer = deps.pacer.lock().await.clone();
            let ctx = AttackContext {
                policy: &policy,
                pacer: &pacer,
                store: &deps.store,
                blobs: Some(&deps.blobs),
                bus: Some(&deps.bus),
                sessions: Some(&deps.sessions),
            };
            try_ai_target(&request, &target, &known, ctx, &AttackControl::default()).await
        }
    }

    /// Suggested seed URLs derived from the workspace's active `ScopePolicy`.
    pub fn scope_seed_urls(&self) -> impl Future<Output = Vec<String>> + Send + 'static {
        let scope = Arc::clone(&self.scope);
        async move {
            let guard = scope.lock().await;
            scope_to_seed_urls(guard.allow_hosts(), guard.allow_loopback_lab())
        }
    }

    /// Fetch up to `limit` most recent in-scope traffic IDs for quick seeding of request scans.
    pub fn recent_in_scope_traffic_ids(
        &self,
        limit: usize,
    ) -> impl Future<Output = Result<Vec<i64>, String>> + Send + 'static {
        let fut = self.query_traffic(
            TrafficQueryFilter::default(),
            true,
            TrafficSort::default(),
            TrafficPage { offset: 0, limit },
        );
        async move {
            let result = fut.await?;
            Ok(result.rows.into_iter().map(|r| r.record.id).collect())
        }
    }

    /// Snapshot of currently running Collaborator HTTP callback URL and DNS zone.
    pub fn oast_status_summary(
        &self,
    ) -> impl Future<Output = (Option<String>, Option<String>)> + Send + 'static {
        let store = self.store.clone();
        let active_oast = Arc::clone(&self.active_oast);
        let active_oast_dns = Arc::clone(&self.active_oast_dns);
        async move {
            let http = collaborator_callback_base(&store, &active_oast).await;
            let dns = collaborator_dns_zone(&active_oast_dns).await;
            (http, dns)
        }
    }
}
