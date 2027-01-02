//! Pure-Rust data model, spec validation, target extraction, and formatting helpers for Scans.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;
use std::time::Duration;

use domain::HeaderList;
use proxy::active::{
    ActiveAuditConfig, AuditIssue, AuditRequest, CheckId, FoldedAlert, InsertionKind,
};
use proxy::ai_probe::{AiCheckResult, AiProbeConfig, NoBaseline};
use proxy::api_audit::ApiAuditSeverity;
use proxy::api_scan::{EndpointFinding, changes_state, requests_from_spec};
use proxy::audit_config::AuditStrategy;
use proxy::browser::{BrowserCrawlConfig, BrowserCrawlReport};
use proxy::calibrate::{AnswerFilter, Learned};
use proxy::crawler::{CrawlConfig, CrawlReport};
use proxy::desync::DesyncOptions;
use proxy::discovery::{DiscoveredPath, DiscoveryConfig, Tally, is_host_pattern, only_reads};
use proxy::may_sign_out_or_destroy;
use proxy::param_miner::{DiscoveredParam, ParamLocation, ParamMinerConfig};
use proxy::scan_report::{Halt, Untested, UntestedReason};
use proxy::wordlists::WordSource;
use serde::{Deserialize, Serialize};
use weft::kit::Tone;

use crate::shell::job_ended::{Count, End, Ended, Job};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ScanKind {
    Crawl,
    CrawlAndAudit,
    Audit,
    Discovery,
    Api,
    Desync,
    BrowserCrawl,
    BrowserCrawlAndAudit,
    ParamDiscovery,
    VirtualHosts,
    /// A chatbot or another feature that answers with a language model.
    AiApp,
    /// The passive rules over exchanges already made: nothing is sent. Started from the
    /// message menu's Scan ›, not offered by the wizard (not in [`ScanKind::ALL`]).
    Passive,
}

impl ScanKind {
    pub const ALL: [ScanKind; 11] = [
        ScanKind::Crawl,
        ScanKind::CrawlAndAudit,
        ScanKind::Audit,
        ScanKind::Discovery,
        ScanKind::Api,
        ScanKind::Desync,
        ScanKind::BrowserCrawl,
        ScanKind::BrowserCrawlAndAudit,
        ScanKind::ParamDiscovery,
        ScanKind::VirtualHosts,
        ScanKind::AiApp,
    ];

    /// Whether this kind sends a wordlist to each of its seeds.
    pub const fn guesses_names(self) -> bool {
        matches!(self, ScanKind::Discovery | ScanKind::VirtualHosts)
    }

    /// What a task of this kind does first.
    pub const fn first_state(self) -> ScanState {
        match self {
            ScanKind::Audit
            | ScanKind::Api
            | ScanKind::Desync
            | ScanKind::ParamDiscovery
            | ScanKind::AiApp
            | ScanKind::Passive => ScanState::Auditing,
            ScanKind::Discovery | ScanKind::VirtualHosts => ScanState::Discovering,
            ScanKind::Crawl
            | ScanKind::CrawlAndAudit
            | ScanKind::BrowserCrawl
            | ScanKind::BrowserCrawlAndAudit => ScanState::Crawling,
        }
    }

    /// Whether this kind can run as a saved account.
    pub const fn takes_account(self) -> bool {
        matches!(
            self,
            ScanKind::Crawl | ScanKind::CrawlAndAudit | ScanKind::Audit
        )
    }

    pub const fn label(self) -> &'static str {
        match self {
            ScanKind::Crawl => "Crawl",
            ScanKind::CrawlAndAudit => "Crawl and audit",
            ScanKind::Audit => "Active audit",
            ScanKind::Discovery => "Content discovery",
            ScanKind::Api => "API schema scan",
            ScanKind::Desync => "HTTP desync",
            ScanKind::BrowserCrawl => "Browser crawl",
            ScanKind::BrowserCrawlAndAudit => "Browser crawl and audit",
            ScanKind::ParamDiscovery => "Parameter discovery",
            ScanKind::VirtualHosts => "Virtual host discovery",
            ScanKind::AiApp => "AI app",
            ScanKind::Passive => "Passive scan",
        }
    }

    /// The word for this kind, as [`ScanKind::label`] says it in English.
    pub const fn key(self) -> &'static str {
        match self {
            ScanKind::Crawl => "scans.kind.crawl",
            ScanKind::CrawlAndAudit => "scans.kind.crawl_audit",
            ScanKind::Audit => "scans.kind.audit",
            ScanKind::Discovery => "scans.kind.discovery",
            ScanKind::Api => "scans.kind.api",
            ScanKind::Desync => "scans.kind.desync",
            ScanKind::BrowserCrawl => "scans.kind.browser",
            ScanKind::BrowserCrawlAndAudit => "scans.kind.browser_audit",
            ScanKind::ParamDiscovery => "scans.kind.params",
            ScanKind::VirtualHosts => "scans.kind.hosts",
            ScanKind::AiApp => "scans.kind.ai_app",
            ScanKind::Passive => "scans.kind.passive",
        }
    }

    pub const fn short_key(self) -> &'static str {
        match self {
            ScanKind::Crawl => "scans.short.crawl",
            ScanKind::CrawlAndAudit => "scans.short.crawl_audit",
            ScanKind::Audit => "scans.short.audit",
            ScanKind::Discovery => "scans.short.discovery",
            ScanKind::Api => "scans.short.api",
            ScanKind::Desync => "scans.short.desync",
            ScanKind::BrowserCrawl => "scans.short.browser",
            ScanKind::BrowserCrawlAndAudit => "scans.short.browser_audit",
            ScanKind::ParamDiscovery => "scans.short.params",
            ScanKind::VirtualHosts => "scans.short.hosts",
            ScanKind::AiApp => "scans.short.ai_app",
            ScanKind::Passive => "scans.short.passive",
        }
    }

    pub const fn description_key(self) -> &'static str {
        match self {
            ScanKind::Crawl => "scans.about.crawl",
            ScanKind::CrawlAndAudit => "scans.about.crawl_audit",
            ScanKind::Audit => "scans.about.audit",
            ScanKind::Discovery => "scans.about.discovery",
            ScanKind::Api => "scans.about.api",
            ScanKind::Desync => "scans.about.desync",
            ScanKind::BrowserCrawl => "scans.about.browser",
            ScanKind::BrowserCrawlAndAudit => "scans.about.browser_audit",
            ScanKind::ParamDiscovery => "scans.about.params",
            ScanKind::VirtualHosts => "scans.about.hosts",
            ScanKind::AiApp => "scans.about.ai_app",
            ScanKind::Passive => "scans.about.passive",
        }
    }

    pub const fn uses_crawl(self) -> bool {
        matches!(self, ScanKind::Crawl | ScanKind::CrawlAndAudit)
    }

    pub const fn uses_browser(self) -> bool {
        matches!(
            self,
            ScanKind::BrowserCrawl | ScanKind::BrowserCrawlAndAudit
        )
    }

    pub const fn uses_audit(self, api_active_audit: bool) -> bool {
        matches!(
            self,
            ScanKind::CrawlAndAudit | ScanKind::Audit | ScanKind::BrowserCrawlAndAudit
        ) || (matches!(self, ScanKind::Api) && api_active_audit)
    }

    pub const fn is_request_based(self) -> bool {
        matches!(
            self,
            ScanKind::Audit | ScanKind::Desync | ScanKind::ParamDiscovery | ScanKind::Api
        )
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct ApiOptions {
    pub spec: String,
    pub base_url: String,
    pub headers: HeaderList,
    pub include_unsafe_methods: bool,
    pub probe_cors: bool,
    pub probe_graphql: bool,
    pub active_audit: bool,
}

impl Default for ApiOptions {
    fn default() -> Self {
        Self {
            spec: String::new(),
            base_url: String::new(),
            headers: HeaderList::new(),
            include_unsafe_methods: false,
            probe_cors: true,
            probe_graphql: true,
            active_audit: false,
        }
    }
}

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
    #[serde(default)]
    pub seeds: Vec<String>,
    #[serde(default)]
    pub traffic_ids: Vec<i64>,
    #[serde(default)]
    pub requests: Vec<AuditRequest>,
    /// A passive scan of a message with no History record: its raw response (the request is
    /// `requests[0]`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub response: Option<String>,
    #[serde(default)]
    pub crawl: CrawlLimits,
    #[serde(default)]
    pub audit: ActiveAuditConfig,
    #[serde(default)]
    pub use_oast: bool,
    /// Its `base_url` is each of `seeds` in turn.
    #[serde(default)]
    pub discovery: DiscoveryConfig,
    #[serde(default)]
    pub api: ApiOptions,
    #[serde(default)]
    pub desync: DesyncOptions,
    #[serde(default)]
    pub browser: BrowserCrawlConfig,
    #[serde(default)]
    pub params: ParamMinerConfig,
    /// How an AI app test reads and attacks `requests[0]`.
    #[serde(default)]
    pub ai: AiProbeConfig,
    /// Crawl and audit as this saved account, signed in by its login.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub account: Option<String>,
}

impl Default for ScanTaskSpec {
    fn default() -> Self {
        Self::default_for(ScanKind::CrawlAndAudit)
    }
}

impl ScanTaskSpec {
    pub fn default_for(kind: ScanKind) -> Self {
        Self {
            name: String::new(),
            kind,
            seeds: Vec::new(),
            traffic_ids: Vec::new(),
            requests: Vec::new(),
            response: None,
            crawl: CrawlLimits::default(),
            audit: ActiveAuditConfig::default(),
            use_oast: false,
            discovery: DiscoveryConfig::default(),
            api: ApiOptions::default(),
            desync: DesyncOptions::default(),
            browser: BrowserCrawlConfig::default(),
            params: ParamMinerConfig::default(),
            ai: AiProbeConfig::default(),
            account: None,
        }
    }

    /// Whether it sends a method that may change data and nobody agreed to that.
    pub fn unconfirmed(&self) -> bool {
        self.kind.guesses_names()
            && !only_reads(&self.discovery.method)
            && !self.discovery.confirmed
    }

    /// Whether a person agreed to send what may change data; they are asked again each time it
    /// is sent again.
    pub fn is_confirmed(&self) -> bool {
        (self.kind.guesses_names() && self.discovery.confirmed)
            || (self.kind == ScanKind::ParamDiscovery && self.params.confirmed)
    }

    /// The filter over the answers to guessed names.
    pub fn filter(&self) -> &AnswerFilter {
        if self.kind == ScanKind::ParamDiscovery {
            &self.params.filter
        } else {
            &self.discovery.filter
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ScanState {
    Crawling,
    Discovering,
    Auditing,
    Paused,
    Finished,
    /// It ran out of budget, or an input it meant to test was not sent or got no answer.
    Incomplete,
    Stopped,
    Failed,
}

impl ScanState {
    pub const fn label(self) -> &'static str {
        match self {
            ScanState::Crawling => "Crawling",
            ScanState::Discovering => "Discovering",
            ScanState::Auditing => "Auditing",
            ScanState::Paused => "Paused",
            ScanState::Finished => "Finished",
            ScanState::Incomplete => "Incomplete",
            ScanState::Stopped => "Stopped",
            ScanState::Failed => "Failed",
        }
    }

    /// The word for this state, as [`ScanState::label`] says it in English.
    pub const fn key(self) -> &'static str {
        match self {
            ScanState::Crawling => "scans.state.crawling",
            ScanState::Discovering => "scans.state.discovering",
            ScanState::Auditing => "scans.state.auditing",
            ScanState::Paused => "scans.state.paused",
            ScanState::Finished => "scans.state.finished",
            ScanState::Incomplete => "scans.state.incomplete",
            ScanState::Stopped => "scans.state.stopped",
            ScanState::Failed => "scans.state.failed",
        }
    }

    pub const fn is_running(self) -> bool {
        matches!(
            self,
            ScanState::Crawling | ScanState::Discovering | ScanState::Auditing | ScanState::Paused
        )
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ScanControlAction {
    Pause,
    Resume,
    Stop,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ScanTaskSummary {
    pub id: u64,
    pub name: String,
    /// What the scan points at, in a few words: the first seed's host and how many more.
    #[serde(default)]
    pub target: String,
    pub kind: ScanKind,
    pub state: ScanState,
    pub created_at_ms: i64,
    /// When it began or last went on.
    #[serde(default)]
    pub started_at_ms: i64,
    pub finished_at_ms: Option<i64>,
    pub pages_crawled: usize,
    pub paths_found: usize,
    /// Guessed names whose answers look like nothing is there.
    #[serde(default)]
    pub hidden: usize,
    pub items_total: usize,
    pub items_done: usize,
    pub requests_sent: usize,
    pub current_url: Option<String>,
    pub issue_counts: BTreeMap<String, usize>,
    /// Inputs (requests, for parameter mining) that were not tested, whatever the reason.
    #[serde(default)]
    pub untested: usize,
    /// Why the run ended itself.
    #[serde(default)]
    pub halt: Option<Halt>,
    /// It ended early and can go on where it was.
    #[serde(default)]
    pub can_go_on: bool,
    /// It was stopped because its signed scope no longer holds, not by a person.
    #[serde(default)]
    pub stopped_by_scope: bool,
    pub error: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ScanLogLine {
    pub seq: u64,
    pub time_ms: i64,
    pub level: String,
    pub message: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ScanTaskDetail {
    pub summary: ScanTaskSummary,
    pub spec: ScanTaskSpec,
    pub log: Vec<ScanLogLine>,
    pub issues: Vec<AuditIssue>,
    pub crawl: Option<CrawlReport>,
    /// What answered as if it is there, also where the filter hides it.
    pub discovered: Vec<Arc<DiscoveredPath>>,
    /// What answered as if nothing is there.
    pub nothing: Vec<Arc<DiscoveredPath>>,
    /// What the servers answer for names that do not exist.
    pub learned: Vec<Learned>,
    pub tally: Tally,
    /// How many answers the filter hid during the run that are only in History.
    #[serde(default)]
    pub unlisted: usize,
    pub endpoint_findings: Vec<EndpointFinding>,
    pub browser: Option<BrowserCrawlReport>,
    pub params: Vec<Arc<DiscoveredParam>>,
    /// What came of each check of an AI app test.
    #[serde(default)]
    pub ai: Vec<AiCheckResult>,
    /// Why an AI app test had no harmless answer to start from.
    #[serde(default)]
    pub ai_none: Option<NoBaseline>,
    /// Why an audit as an account could not stay signed in.
    #[serde(default)]
    pub audit_signed_out: Option<String>,
    pub untested: Untested,
    /// Low alerts counted and not listed one by one.
    pub folded: Vec<FoldedAlert>,
}

/// Live events pushed from the scan orchestrator to the UI via `Proxy<App>`.
#[derive(Debug, Clone)]
pub enum ScanUiEvent {
    Updated { task: Box<ScanTaskSummary> },
    Removed { task_id: u64 },
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum TaskFilter {
    #[default]
    All,
    Running,
    Done,
}

impl TaskFilter {
    pub const ALL: [TaskFilter; 3] = [TaskFilter::All, TaskFilter::Running, TaskFilter::Done];

    pub const fn key(self) -> &'static str {
        match self {
            TaskFilter::All => "scans.filter.all",
            TaskFilter::Running => "scans.filter.running",
            TaskFilter::Done => "scans.filter.done",
        }
    }
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum DetailTab {
    #[default]
    Overview,
    Discovered,
    Log,
}

impl DetailTab {
    pub const ALL: [DetailTab; 3] = [DetailTab::Overview, DetailTab::Discovered, DetailTab::Log];
}

/// Which item is selected inside the Overview & Issues tab for proof inspection.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SelectedFinding {
    AuditIssue(usize),
    EndpointFinding(usize),
    AiCheck(usize),
}

pub fn now_ms() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| i64::try_from(d.as_millis()).unwrap_or(i64::MAX))
}

pub fn state_tone(state: ScanState) -> Tone {
    match state {
        ScanState::Crawling | ScanState::Discovering | ScanState::Auditing => Tone::Neutral,
        ScanState::Paused | ScanState::Incomplete => Tone::Warning,
        ScanState::Finished => Tone::Success,
        ScanState::Stopped => Tone::Neutral,
        ScanState::Failed => Tone::Danger,
    }
}

pub fn severity_name_from_api(severity: ApiAuditSeverity) -> String {
    serde_json::to_value(severity)
        .ok()
        .and_then(|v| v.as_str().map(str::to_string))
        .unwrap_or_else(|| "info".to_string())
}

pub fn check_key(id: CheckId) -> &'static str {
    match id {
        CheckId::SqlError => "scans.check.sql_error",
        CheckId::SqlBoolean => "scans.check.sql_boolean",
        CheckId::SqlTime => "scans.check.sql_time",
        CheckId::XssReflected => "scans.check.xss",
        CheckId::PathTraversal => "scans.check.path_traversal",
        CheckId::CommandInjection => "scans.check.command",
        CheckId::TemplateInjection => "scans.check.template",
        CheckId::OpenRedirect => "scans.check.open_redirect",
        CheckId::HeaderInjection => "scans.check.header",
        CheckId::XxeFile => "scans.check.xxe",
        CheckId::OutOfBand => "scans.check.oast",
        CheckId::CachePoisoning => "scans.check.cache",
        CheckId::Custom => "scans.check.custom",
    }
}

/// What a check looks for, in one line under its name.
pub fn check_about_key(id: CheckId) -> &'static str {
    match id {
        CheckId::SqlError => "scans.check_about.sql_error",
        CheckId::SqlBoolean => "scans.check_about.sql_boolean",
        CheckId::SqlTime => "scans.check_about.sql_time",
        CheckId::XssReflected => "scans.check_about.xss",
        CheckId::PathTraversal => "scans.check_about.path_traversal",
        CheckId::CommandInjection => "scans.check_about.command",
        CheckId::TemplateInjection => "scans.check_about.template",
        CheckId::OpenRedirect => "scans.check_about.open_redirect",
        CheckId::HeaderInjection => "scans.check_about.header",
        CheckId::XxeFile => "scans.check_about.xxe",
        CheckId::OutOfBand => "scans.check_about.oast",
        CheckId::CachePoisoning => "scans.check_about.cache",
        CheckId::Custom => "scans.check_about.custom",
    }
}

/// The groups the check list shows, each with its checks in order.
pub const CHECK_GROUPS: [(&str, &str, &[CheckId]); 4] = [
    (
        "injection",
        "scans.group.injection",
        &[
            CheckId::SqlError,
            CheckId::SqlBoolean,
            CheckId::SqlTime,
            CheckId::CommandInjection,
            CheckId::TemplateInjection,
            CheckId::XxeFile,
        ],
    ),
    (
        "client-side",
        "scans.group.client",
        &[
            CheckId::XssReflected,
            CheckId::OpenRedirect,
            CheckId::HeaderInjection,
        ],
    ),
    (
        "files-and-caching",
        "scans.group.files",
        &[CheckId::PathTraversal, CheckId::CachePoisoning],
    ),
    ("out-of-band", "scans.group.oob", &[CheckId::OutOfBand]),
];

/// The checks the Light preset runs: quick ones that neither wait on time delays nor call out.
pub const LIGHT_CHECKS: [CheckId; 6] = [
    CheckId::SqlError,
    CheckId::SqlBoolean,
    CheckId::XssReflected,
    CheckId::PathTraversal,
    CheckId::OpenRedirect,
    CheckId::HeaderInjection,
];

/// A scan's target in a few words: the first seed's host, then how many more, or what else
/// it reads (History exchanges, an API definition).
pub fn target_label(spec: &ScanTaskSpec) -> String {
    let host = |url: &str| {
        let rest = url.split_once("://").map_or(url, |(_, r)| r);
        rest.split(['/', '?', '#'])
            .next()
            .unwrap_or(rest)
            .to_string()
    };
    if let Some(first) = spec.seeds.first() {
        return match spec.seeds.len() {
            1 => host(first),
            n => format!("{} and {} more", host(first), n - 1),
        };
    }
    match spec.traffic_ids.as_slice() {
        [] => {}
        [id] => return format!("History exchange #{id}"),
        ids => return format!("{} History exchanges", ids.len()),
    }
    if let Some(first) = spec.requests.first() {
        return host(&first.url);
    }
    if !spec.api.base_url.is_empty() {
        return host(&spec.api.base_url);
    }
    if spec.kind == ScanKind::Api {
        return "API definition".to_string();
    }
    String::new()
}

pub const STRATEGIES: [(AuditStrategy, &str); 3] = [
    (AuditStrategy::Fast, "scans.strategy.fast"),
    (AuditStrategy::Balanced, "scans.strategy.balanced"),
    (AuditStrategy::Thorough, "scans.strategy.thorough"),
];

pub fn strategy_help_key(strategy: AuditStrategy) -> &'static str {
    match strategy {
        AuditStrategy::Fast => "scans.strategy_help.fast",
        AuditStrategy::Balanced => "scans.strategy_help.balanced",
        AuditStrategy::Thorough => "scans.strategy_help.thorough",
    }
}

pub fn format_param_location(loc: ParamLocation) -> &'static str {
    match loc {
        ParamLocation::Query => "query",
        ParamLocation::Header => "header",
        ParamLocation::Form => "form",
        ParamLocation::Json => "json",
    }
}

pub const fn untested_key(reason: UntestedReason) -> &'static str {
    match reason {
        UntestedReason::NoAnswer => "scans.untested.no_answer",
        UntestedReason::BudgetSpent => "scans.untested.budget",
        UntestedReason::Stopped => "scans.untested.stopped",
        UntestedReason::NotSent => "scans.untested.not_sent",
        UntestedReason::OverRequestLimit => "scans.untested.over_limit",
        UntestedReason::Repeated => "scans.untested.repeated",
        UntestedReason::RarelyUseful => "scans.untested.rarely",
        UntestedReason::SignInFailed => "scans.untested.sign_in",
        UntestedReason::UnsafeAsAccount => "scans.untested.unsafe",
        UntestedReason::FormAsAccount => "scans.untested.form_as_account",
        UntestedReason::Refused => "scans.untested.refused",
        UntestedReason::FormDestroys => "scans.untested.form_destroys",
        UntestedReason::RequestDestroys => "scans.untested.request_destroys",
        UntestedReason::Unreadable => "scans.untested.unreadable",
        UntestedReason::CallbacksUnknown => "scans.untested.callbacks",
        UntestedReason::Unstable => "scans.untested.unstable",
        UntestedReason::Untimed => "scans.untested.untimed",
        UntestedReason::Gone => "scans.untested.gone",
        UntestedReason::NotRead => "scans.untested.not_read",
        UntestedReason::AnswerNotFound => "scans.untested.answer_not_found",
    }
}

pub const fn insertion_kind_label(kind: InsertionKind) -> &'static str {
    match kind {
        InsertionKind::Query => "Query",
        InsertionKind::Form => "Form",
        InsertionKind::Json => "JSON",
        InsertionKind::Xml => "XML",
        InsertionKind::Multipart => "Multipart",
        InsertionKind::Cookie => "Cookie",
        InsertionKind::Header => "Header",
        InsertionKind::PathSegment => "Path",
    }
}

/// Why a run ended itself, in the window's words.
pub fn halt_words(halt: Halt) -> String {
    match halt {
        Halt::RateLimited => crate::i18n::text("scans.halt.limited"),
        Halt::Blocked { status } => {
            crate::i18n::format("scans.halt.blocked", &[("status", &status)])
        }
        Halt::Changing => crate::i18n::text("scans.halt.changing"),
        Halt::NoAnswer => crate::i18n::text("scans.halt.silent"),
    }
}

/// What a scan that just ended tells in a toast: what a run that guesses names found and hid,
/// or why it ended itself, and how much another one did not test.
pub fn ending_toast(task: &ScanTaskSummary) -> Option<(Tone, String)> {
    let counted = |key: &str| {
        let counts: [(&str, &dyn std::fmt::Display); 2] =
            [("found", &task.paths_found), ("hidden", &task.hidden)];
        let mut words = crate::i18n::format(key, &counts);
        if task.untested > 0 {
            words.push(' ');
            words.push_str(&crate::i18n::plural(
                "scans.guessed.not_tested",
                task.untested as f64,
                &[("count", &task.untested)],
            ));
        }
        words
    };
    if let Some(halt) = task.halt {
        let found = counted("scans.ending.guessed");
        return Some((Tone::Warning, format!("{} {found}", halt_words(halt))));
    }
    let n = task.untested;
    if task.kind.guesses_names() {
        return match task.state {
            ScanState::Finished => Some((Tone::Success, counted("scans.ending.guessed"))),
            ScanState::Incomplete => Some((Tone::Warning, counted("scans.ending.limit"))),
            _ => None,
        };
    }
    if n == 0 {
        return None;
    }
    let params = task.kind == ScanKind::ParamDiscovery;
    let (tone, key) = match task.state {
        ScanState::Incomplete if task.kind == ScanKind::AiApp => {
            return Some((
                Tone::Warning,
                crate::i18n::text("scans.ending.incomplete_ai"),
            ));
        }
        ScanState::Incomplete if params => (Tone::Warning, "scans.ending.incomplete_requests"),
        ScanState::Incomplete => (Tone::Warning, "scans.ending.incomplete_inputs"),
        ScanState::Finished if params => (Tone::Success, "scans.ending.finished_requests"),
        ScanState::Finished => (Tone::Success, "scans.ending.finished_inputs"),
        ScanState::Crawling
        | ScanState::Discovering
        | ScanState::Auditing
        | ScanState::Paused
        | ScanState::Stopped
        | ScanState::Failed => return None,
    };
    Some((tone, crate::i18n::plural(key, n as f64, &[("count", &n)])))
}

/// What a scan that just ended is told as by the system, and how long it took since it began or
/// went on; `None` while it runs, and when the person stopped it.
pub fn ended(task: &ScanTaskSummary) -> Option<(Ended, Duration)> {
    let end = match task.state {
        ScanState::Finished => End::Finished,
        ScanState::Incomplete => End::Incomplete,
        ScanState::Failed => End::Failed,
        ScanState::Stopped if task.stopped_by_scope => End::Stopped,
        ScanState::Stopped
        | ScanState::Crawling
        | ScanState::Discovering
        | ScanState::Auditing
        | ScanState::Paused => {
            return None;
        }
    };
    let (job, count) = match task.kind {
        ScanKind::Crawl | ScanKind::BrowserCrawl => {
            (Job::Crawl, Count::Requests(task.requests_sent))
        }
        ScanKind::Discovery => (Job::Scan, Count::Paths(task.paths_found)),
        ScanKind::ParamDiscovery => (Job::Scan, Count::Parameters(task.paths_found)),
        ScanKind::VirtualHosts => (Job::Scan, Count::Hosts(task.paths_found)),
        _ => (Job::Scan, Count::Issues(issue_total(task))),
    };
    let took = task.finished_at_ms? - task.started_at_ms;
    let ended = Ended {
        job,
        end,
        count: Some(count),
    };
    Some((ended, Duration::from_millis(u64::try_from(took).ok()?)))
}

/// How far the work got: full only once it finished; a stopped or failed task keeps the share
/// it reached.
pub fn progress_fraction(task: &ScanTaskSummary) -> f64 {
    if task.state == ScanState::Finished {
        return 1.0;
    }
    if task.items_total == 0 {
        return 0.0;
    }
    (task.items_done as f64 / task.items_total as f64).clamp(0.0, 1.0)
}

pub fn issue_total(task: &ScanTaskSummary) -> usize {
    task.issue_counts.values().sum()
}

pub fn filter_tasks(
    tasks: &[ScanTaskSummary],
    query: &str,
    filter: TaskFilter,
) -> Vec<ScanTaskSummary> {
    let needle = query.trim().to_ascii_lowercase();
    tasks
        .iter()
        .filter(|task| {
            match filter {
                TaskFilter::All => {}
                TaskFilter::Running => {
                    if !task.state.is_running() {
                        return false;
                    }
                }
                TaskFilter::Done => {
                    if task.state.is_running() {
                        return false;
                    }
                }
            }
            if needle.is_empty() {
                return true;
            }
            task.name.to_ascii_lowercase().contains(&needle)
                || task.target.to_ascii_lowercase().contains(&needle)
                || task.kind.label().to_ascii_lowercase().contains(&needle)
                || task.state.label().to_ascii_lowercase().contains(&needle)
        })
        .cloned()
        .collect()
}

/// Insert or replace `next` in `tasks`, keeping newest task first (descending `id`).
pub fn upsert_task(tasks: &mut Vec<ScanTaskSummary>, next: ScanTaskSummary) {
    if let Some(slot) = tasks.iter_mut().find(|t| t.id == next.id) {
        *slot = next;
    } else {
        tasks.push(next);
        tasks.sort_by_key(|t| std::cmp::Reverse(t.id));
    }
}

/// Parse seed URLs, one a line: a comma can be part of a URL, but two URLs on a line are refused.
/// Prepends `https://` if no scheme is given; accepts only `http://` and `https://` with a host.
pub fn parse_seeds(text: &str) -> (Vec<String>, Vec<String>) {
    let mut seeds = Vec::new();
    let mut rejected = Vec::new();
    let mut seen = BTreeSet::new();

    for raw in text.lines() {
        let entry = raw.trim();
        if entry.is_empty() {
            continue;
        }
        if entry.contains(",http://") || entry.contains(",https://") {
            rejected.push(entry.to_string());
            continue;
        }
        let candidate = if has_scheme(entry) {
            entry.to_string()
        } else {
            format!("https://{entry}")
        };
        let Some(normalized) = normalize_http_url(&candidate) else {
            rejected.push(entry.to_string());
            continue;
        };
        if seen.insert(normalized.clone()) {
            seeds.push(normalized);
        }
    }
    (seeds, rejected)
}

fn has_scheme(s: &str) -> bool {
    let Some((scheme, _)) = s.split_once("://") else {
        return false;
    };
    let mut chars = scheme.chars();
    let Some(first) = chars.next() else {
        return false;
    };
    first.is_ascii_alphabetic()
        && chars.all(|c| c.is_ascii_alphanumeric() || matches!(c, '+' | '-' | '.'))
}

fn normalize_http_url(input: &str) -> Option<String> {
    let trimmed = input.trim();
    let (raw_scheme, rest) = trimmed.split_once("://")?;
    let scheme = if raw_scheme.eq_ignore_ascii_case("http") {
        "http"
    } else if raw_scheme.eq_ignore_ascii_case("https") {
        "https"
    } else {
        return None;
    };
    if rest.is_empty() || rest.chars().any(char::is_whitespace) {
        return None;
    }
    let (authority, path_and_more) = match rest.find(['/', '?', '#']) {
        Some(idx) => (&rest[..idx], &rest[idx..]),
        None => (rest, ""),
    };
    if authority.is_empty() || authority.contains(['@', ',']) {
        return None;
    }
    let host_part = if authority.starts_with('[') {
        let end = authority.find(']')?;
        &authority[..=end]
    } else {
        authority.split(':').next().unwrap_or("")
    };
    if host_part.is_empty() {
        return None;
    }
    let suffix = if path_and_more.is_empty() {
        "/"
    } else {
        path_and_more
    };
    Some(format!("{scheme}://{authority}{suffix}"))
}

pub fn parse_header_lines(text: &str) -> Result<HeaderList, String> {
    let mut list = HeaderList::new();
    for (idx, raw) in text.lines().enumerate() {
        let line = raw.trim();
        if line.is_empty() {
            continue;
        }
        let Some((name, value)) = line.split_once(':') else {
            return Err(crate::i18n::format(
                "scans.error.header_line",
                &[("line", &(idx + 1))],
            ));
        };
        let name = name.trim();
        if name.is_empty() || name.chars().any(char::is_whitespace) {
            return Err(crate::i18n::format(
                "scans.error.header_name",
                &[("line", &(idx + 1)), ("name", &name)],
            ));
        }
        list.push(name, value.trim());
    }
    Ok(list)
}

/// The History numbers in `text`, each once, and what in it is none.
pub fn parse_traffic_ids(text: &str) -> (Vec<i64>, Vec<String>) {
    let mut ids = Vec::new();
    let mut rejected = Vec::new();
    let mut seen = BTreeSet::new();
    for entry in text.split(|c: char| c == ',' || c.is_whitespace()) {
        if entry.is_empty() {
            continue;
        }
        match entry.trim_start_matches('#').parse::<i64>() {
            Ok(id) if id > 0 => {
                if seen.insert(id) {
                    ids.push(id);
                }
            }
            _ => rejected.push(entry.to_string()),
        }
    }
    (ids, rejected)
}

pub fn parse_csv_list(text: &str) -> Vec<String> {
    text.split(',')
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string)
        .collect()
}

pub fn parse_extensions(text: &str) -> Vec<String> {
    text.split(',')
        .map(|s| s.trim().trim_start_matches('.'))
        .filter(|s| !s.is_empty())
        .map(str::to_string)
        .collect()
}

pub fn parse_lines(text: &str) -> Vec<String> {
    text.lines()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string)
        .collect()
}

/// Convert seed URLs into GET `AuditRequest`s (for request-based scans launched from URLs).
pub fn seed_requests(seeds: &[String]) -> Vec<AuditRequest> {
    let mut seen = BTreeSet::new();
    let mut out = Vec::new();
    for url in seeds {
        if seen.insert(url.clone()) {
            out.push(AuditRequest {
                method: "GET".to_string(),
                url: url.clone(),
                headers: HeaderList::new(),
                body: Vec::new(),
            });
        }
    }
    out
}

/// What an API task sends of its definition, and what of the definition it does not.
#[derive(Debug, Default)]
pub struct ApiRequests {
    pub requests: Vec<AuditRequest>,
    /// State-changing endpoints left out while unsafe methods are off.
    pub unsafe_skipped: Vec<String>,
    /// Endpoints that need a variable the file gives no value.
    pub unresolved: Vec<String>,
    /// Endpoints past the limit of one import.
    pub cut: usize,
    pub notes: Vec<proxy::ImportNote>,
}

pub fn api_spec_requests(api: &ApiOptions) -> Result<ApiRequests, String> {
    if api.spec.trim().is_empty() {
        return Ok(ApiRequests::default());
    }
    let found = requests_from_spec(&api.spec, &api.base_url, &api.headers)?;
    let (requests, unsafe_): (Vec<_>, Vec<_>) = found
        .requests
        .into_iter()
        .partition(|r| api.include_unsafe_methods || !changes_state(r));
    Ok(ApiRequests {
        requests,
        unsafe_skipped: unsafe_
            .iter()
            .map(|r| format!("{} {}", r.method, proxy::shown_url(&r.url)))
            .collect(),
        unresolved: found.unresolved,
        cut: found.cut,
        notes: found.notes,
    })
}

/// What is wrong with the names a run is to guess, or with its filter.
fn validate_guessing(words: Option<&WordSource>, filter: &AnswerFilter) -> Result<(), String> {
    match words {
        Some(WordSource::File(path)) if path.as_os_str().is_empty() => {
            return Err(crate::i18n::text("scans.error.no_file"));
        }
        Some(WordSource::Words(words)) if words.is_empty() => {
            return Err(crate::i18n::text("scans.error.no_words"));
        }
        _ => {}
    }
    filter
        .compile()
        .map(|_| ())
        .map_err(|why| crate::i18n::format("scans.error.filter_regex", &[("error", &why)]))
}

/// Validate a `ScanTaskSpec` before spawning; returns `Err(reason)` if something is missing/invalid.
pub fn validate_spec(spec: &ScanTaskSpec) -> Result<(), String> {
    // Another kind would send as nobody while saying it ran as the account.
    if spec.account.is_some() && !spec.kind.takes_account() {
        return Err(crate::i18n::text("scans.error.account_kind"));
    }
    let has_requests =
        !spec.traffic_ids.is_empty() || !spec.requests.is_empty() || !spec.seeds.is_empty();
    match spec.kind {
        ScanKind::Crawl
        | ScanKind::CrawlAndAudit
        | ScanKind::BrowserCrawl
        | ScanKind::BrowserCrawlAndAudit => {
            if spec.seeds.is_empty() {
                return Err(crate::i18n::text("scans.error.seed"));
            }
        }
        ScanKind::Discovery | ScanKind::VirtualHosts => {
            if spec.seeds.is_empty() {
                return Err(crate::i18n::text("scans.error.seed"));
            }
            let pattern = spec.discovery.hosts.as_deref();
            if spec.kind == ScanKind::VirtualHosts && !pattern.is_some_and(is_host_pattern) {
                return Err(crate::i18n::text("scans.error.host_pattern"));
            }
            validate_guessing(Some(&spec.discovery.wordlist), &spec.discovery.filter)?;
        }
        ScanKind::Audit => {
            if !has_requests {
                return Err(crate::i18n::text("scans.error.audit_target"));
            }
        }
        ScanKind::Passive => {
            let unrecorded = spec.response.is_some() && !spec.requests.is_empty();
            if spec.traffic_ids.is_empty() && !unrecorded {
                return Err(crate::i18n::text("scans.error.passive_source"));
            }
        }
        ScanKind::Api => {
            let base = spec.api.base_url.trim();
            if !base.is_empty() && normalize_http_url(base).is_none() {
                return Err(crate::i18n::text("scans.error.base_url"));
            }
            if !has_requests && spec.api.spec.trim().is_empty() {
                return Err(crate::i18n::text("scans.error.definition"));
            }
        }
        ScanKind::Desync => {
            if !has_requests {
                return Err(crate::i18n::text("scans.error.probe_target"));
            }
            if spec.desync.timeout_ms < 1_000 {
                return Err(crate::i18n::text("scans.error.desync_timeout"));
            }
            if !(spec.desync.probe_cl_te || spec.desync.probe_te_cl || spec.desync.probe_cl_0) {
                return Err(crate::i18n::text("scans.error.probe_kind"));
            }
        }
        ScanKind::ParamDiscovery => {
            if !has_requests {
                return Err(crate::i18n::text("scans.error.param_target"));
            }
            if !(spec.params.query || spec.params.headers || spec.params.body) {
                return Err(crate::i18n::text("scans.error.param_location"));
            }
            if !(1..=128).contains(&spec.params.batch_size) {
                return Err(crate::i18n::text("scans.error.batch"));
            }
            if !(1..=20_000).contains(&spec.params.max_requests) {
                return Err(crate::i18n::text("scans.error.max_requests"));
            }
            validate_guessing(spec.params.wordlist.as_ref(), &spec.params.filter)?;
        }
        ScanKind::AiApp => {
            if spec.requests.is_empty() {
                return Err(crate::i18n::text("scans.ai.error.request"));
            }
            if spec.ai.checks.is_empty() {
                return Err(crate::i18n::text("scans.error.check"));
            }
        }
    }
    Ok(())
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

/// A form's fields as it is submitted: the value each came with, else `1`.
fn form_query(names: &[String], values: &[(String, String)]) -> String {
    let fields: Vec<String> = names
        .iter()
        .map(|name| {
            let value = values
                .iter()
                .find(|(held, _)| held == name)
                .map_or("1", |(_, value)| value);
            format!("{}={}", encode_component(name), encode_component(value))
        })
        .collect();
    fields.join("&")
}

/// What a crawl gives the audit.
#[derive(Debug, Default)]
pub struct CrawlTargets {
    pub requests: Vec<AuditRequest>,
    /// Those of `requests` that a form on a page makes.
    pub forms: Vec<AuditRequest>,
    /// What not to send, each by its method and address, and why.
    pub held: Vec<(AuditRequest, UntestedReason)>,
}

impl CrawlTargets {
    /// A form as the audit sends it, or held back: one that says it signs out or deletes,
    /// and `as_account` one that is not a GET, is not submitted.
    fn add_form(
        &mut self,
        method: &str,
        action: &str,
        fields: &[String],
        values: &[(String, String)],
        destroys: bool,
        as_account: bool,
    ) {
        let get = method.eq_ignore_ascii_case("get");
        let reason = if destroys {
            Some(UntestedReason::FormDestroys)
        } else {
            (as_account && !get).then_some(UntestedReason::FormAsAccount)
        };
        if let Some(reason) = reason {
            let form = AuditRequest {
                method: method.to_ascii_uppercase(),
                url: action.to_string(),
                headers: HeaderList::new(),
                body: Vec::new(),
            };
            self.hold(form, reason);
            return;
        }
        let query = form_query(fields, values);
        let request = if method.eq_ignore_ascii_case("post") {
            AuditRequest {
                method: "POST".into(),
                url: action.to_string(),
                headers: HeaderList::from_iter([(
                    "Content-Type",
                    "application/x-www-form-urlencoded",
                )]),
                body: query.into_bytes(),
            }
        } else {
            let sep = if action.contains('?') { '&' } else { '?' };
            get_request(&format!("{action}{sep}{query}"))
        };
        self.forms.push(request.clone());
        self.requests.push(request);
    }

    /// A crawled address or a script's request as the audit sends it, or held back when it
    /// may sign out or delete.
    fn add_request(&mut self, request: AuditRequest) {
        if may_sign_out_or_destroy(&request) {
            self.hold(request, UntestedReason::RequestDestroys);
        } else {
            self.requests.push(request);
        }
    }

    fn hold(&mut self, request: AuditRequest, reason: UntestedReason) {
        let held = (request, reason);
        if !self.held.contains(&held) {
            self.held.push(held);
        }
    }

    /// Each request once, in the order given.
    fn once(mut self) -> Self {
        let mut seen = BTreeSet::new();
        self.requests
            .retain(|r| seen.insert((r.method.clone(), r.url.clone(), r.body.clone())));
        self
    }
}

fn get_request(url: &str) -> AuditRequest {
    AuditRequest {
        method: "GET".into(),
        url: url.to_string(),
        headers: HeaderList::new(),
        body: Vec::new(),
    }
}

/// Audit targets derived from a crawl: parameterised URLs, every form, and the seeds.
pub fn requests_from_crawl(
    report: &CrawlReport,
    seeds: &[String],
    thorough: bool,
    signed_in: bool,
) -> CrawlTargets {
    let mut out = CrawlTargets::default();
    for url in seeds.iter().chain(&report.discovered_urls) {
        if thorough || url.contains('?') || seeds.contains(url) {
            out.add_request(get_request(url));
        }
    }
    for form in &report.forms_discovered {
        // Signed in, submitting a form nobody chose can change the account.
        out.add_form(
            &form.method,
            &form.action_url,
            &form.field_names,
            &form.values,
            form.destroys,
            signed_in,
        );
    }
    out.once()
}

/// Audit targets from a browser crawl: seeds, pages with parameters, forms and XHR/fetch calls.
pub fn requests_from_browser_crawl(report: &BrowserCrawlReport, seeds: &[String]) -> CrawlTargets {
    let mut out = CrawlTargets::default();
    for page in &report.pages {
        if page.url.contains('?') || seeds.contains(&page.url) {
            out.add_request(get_request(&page.url));
        }
    }
    for form in &report.forms {
        out.add_form(
            &form.method,
            &form.action,
            &form.fields,
            &form.values,
            form.destroys,
            false,
        );
    }
    for r in &report.script_requests {
        out.add_request(AuditRequest {
            method: r.method.clone(),
            url: r.url.clone(),
            headers: r
                .headers
                .iter()
                .filter(|(k, _)| !k.starts_with(':') && !k.eq_ignore_ascii_case("content-length"))
                .map(|(k, v)| (k.clone(), v.clone()))
                .collect(),
            body: r.body.clone().into_bytes(),
        });
    }
    out.once()
}

/// Extract context snippets around each evidence needle found in `text`.
pub fn evidence_snippets(
    text: &str,
    evidence: &[String],
    radius: usize,
) -> Vec<(String, String, String)> {
    let mut out = Vec::new();
    for needle in evidence {
        if needle.is_empty() {
            continue;
        }
        let Some(at) = text.find(needle.as_str()) else {
            continue;
        };
        let mut start = at.saturating_sub(radius);
        while start > 0 && !text.is_char_boundary(start) {
            start -= 1;
        }
        let mut end = (at + needle.len() + radius).min(text.len());
        while end < text.len() && !text.is_char_boundary(end) {
            end += 1;
        }
        let before = format!("{}{}", if start > 0 { "…" } else { "" }, &text[start..at]);
        let after = format!(
            "{}{}",
            &text[at + needle.len()..end],
            if end < text.len() { "…" } else { "" }
        );
        out.push((before, needle.clone(), after));
    }
    out
}

/// Build suggested seed URLs from a workspace `ScopePolicy`.
pub fn scope_to_seed_urls(allow_hosts: &[String], allow_loopback_lab: bool) -> Vec<String> {
    let mut seeds = Vec::new();
    let mut seen = BTreeSet::new();
    for raw in allow_hosts {
        let host = raw.trim().trim_start_matches("*.").trim_end_matches('/');
        if host.is_empty() {
            continue;
        }
        let scheme = if host.starts_with("127.")
            || host.starts_with("localhost")
            || host.starts_with("[::1]")
        {
            "http"
        } else {
            "https"
        };
        let candidate = if has_scheme(host) {
            host.to_string()
        } else {
            format!("{scheme}://{host}/")
        };
        if let Some(norm) = normalize_http_url(&candidate)
            && seen.insert(norm.clone())
        {
            seeds.push(norm);
        }
    }
    if seeds.is_empty() && allow_loopback_lab {
        seeds.push("http://127.0.0.1/".to_string());
    }
    seeds
}
