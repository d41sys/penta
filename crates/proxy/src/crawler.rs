//! Open-Suite-inspired scope-gated Attack Surface Discovery & Crawl Engine
//! (`OT-SCAN-CRAWL-*` & `OT-SCAN-DISCOVERY-*`).
//!
//! Performs strictly read-only HTTP `GET` discovery (safe under `ScopePolicy::passive_only_lock`),
//! enforcing `ScopePolicy::evaluate_url(..., ActionRisk::Passive)` and dial-time
//! `PinnedResolver::resolve_and_pin` on every seed URL, discovered link, `robots.txt` /
//! `sitemap.xml` fetch, and manual redirect hop (`reqwest::redirect::Policy::none()`, max 3 hops).
//!
//! Supports:
//! - Configurable `BreadthFirst` / `DepthFirst` frontier traversal with strict depth/page/body/
//!   hidden-link bounds (`CWE-400` resistant).
//! - Per-host consecutive timeout backoff (`OT-SCAN-CRAWL-TIMEOUTS`).
//! - Optional `EgressPacer`, per-origin `AssessmentIdentity` User-Agent, `SiteMapTree`, and
//!   `SuiteLogger` (`ToolSource::Crawler`) integration without holding `MutexGuard` across `.await`.
//! - Pure linear-time bounded extractors for HTML links/forms/hidden links, `robots.txt`,
//!   `sitemap.xml`, SPA `#/...` fragment routes, and JavaScript API endpoints.

use std::collections::{BTreeSet, HashMap, HashSet, VecDeque};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use domain::HeaderList;
use policy::{
    ActionRisk, AssessmentIdentity, DnsPinError, EgressPacer, PinnedResolver, PolicyDecision,
    ScopePolicy,
};
use serde::{Deserialize, Serialize};
use thiserror::Error;
use url::Url;

use domain::{BlobStore, EventBus, WorkspaceStore};
use protect::AgentVaultBroker;

use crate::dial::{self, RouteError};
use crate::egress::{ProxyPipelineControls, apply_assessment_identity_ua};
use crate::intruder::AttackControl;
use crate::login::{
    AccountLogin, AccountSend, Caller, LoginBudget, LoginContext, NotUsable, SessionRegistry,
    SignInMode, Standing, account_login, form_signs_out_or_destroys, found_address_unsafe, send_as,
    unsafe_to_follow,
};
use crate::replay::{ReplayError, ReplayOptions, ReplayRequest};
use crate::suite::{HttpExchange, SiteMapTree, SuiteLogger, ToolSource};
use crate::upstream::Upstream;

/// Default maximum link traversal depth from seed URLs.
pub const DEFAULT_CRAWL_MAX_DEPTH: usize = 3;
/// Hard upper bound for crawl traversal depth.
pub const MAX_CRAWL_DEPTH: usize = 8;

/// Default maximum number of pages/resources fetched in one crawl run.
pub const DEFAULT_CRAWL_MAX_PAGES: usize = 100;
/// Hard upper bound for pages fetched in one crawl run.
pub const MAX_CRAWL_PAGES: usize = 1_000;

/// Default maximum hidden links extracted per page (`<input type="hidden">`, `display:none`, etc.).
pub const DEFAULT_CRAWL_MAX_HIDDEN_LINKS: usize = 64;
/// Hard upper bound for hidden links extracted per page.
pub const MAX_CRAWL_HIDDEN_LINKS: usize = 512;

/// Default maximum response body bytes read per fetched URL (4 MiB). Single-page apps ship their
/// API paths in one script bundle that is often well past 1 MiB; reading less hides them.
pub const DEFAULT_CRAWL_MAX_BODY_BYTES: usize = 4 * 1024 * 1024;
/// Hard upper bound for response body bytes read per fetched URL (16 MiB).
pub const MAX_CRAWL_BODY_BYTES: usize = 16 * 1024 * 1024;

/// Default per-request HTTP timeout in milliseconds.
pub const DEFAULT_CRAWL_REQUEST_TIMEOUT_MS: u64 = 5_000;
/// Minimum allowed per-request HTTP timeout in milliseconds.
pub const MIN_CRAWL_REQUEST_TIMEOUT_MS: u64 = 100;
/// Maximum allowed per-request HTTP timeout in milliseconds.
pub const MAX_CRAWL_REQUEST_TIMEOUT_MS: u64 = 30_000;

/// Default consecutive timeout threshold before skipping remaining queued URLs for a host.
pub const DEFAULT_MAX_CONSECUTIVE_TIMEOUTS_PER_HOST: usize = 3;
/// Minimum allowed consecutive timeout threshold per host.
pub const MIN_MAX_CONSECUTIVE_TIMEOUTS_PER_HOST: usize = 1;
/// Maximum allowed consecutive timeout threshold per host.
pub const MAX_MAX_CONSECUTIVE_TIMEOUTS_PER_HOST: usize = 10;

/// Maximum manual HTTP redirect hops followed per request.
pub const MAX_CRAWL_REDIRECT_HOPS: usize = 3;

const MAX_CRAWL_QUEUE_SIZE: usize = 8_192;
const MAX_ROBOTS_RULES_PER_HOST: usize = 512;
const MAX_SITEMAPS_PER_ORIGIN: usize = 8;
const MAX_SITEMAP_URLS_PER_FILE: usize = 2_048;
const MAX_EXTRACTED_ITEMS_PER_PAGE: usize = 1_024;
const MAX_HTML_TAG_BYTES: usize = 16 * 1024;
const DEFAULT_CRAWLER_USER_AGENT: &str = "Penta-Crawler/1.0";

/// Frontier traversal order for the crawler queue.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CrawlStrategy {
    #[default]
    BreadthFirst,
    DepthFirst,
}

/// Bounded configuration for [`Crawler`] discovery runs.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CrawlConfig {
    pub strategy: CrawlStrategy,
    pub max_depth: usize,
    pub max_pages: usize,
    pub max_hidden_links: usize,
    pub max_body_bytes: usize,
    pub request_timeout_ms: u64,
    pub max_consecutive_timeouts_per_host: usize,
    pub respect_robots_txt: bool,
    pub parse_sitemap_xml: bool,
    pub extract_fragment_routes: bool,
    pub extract_js_endpoints: bool,
}

impl Default for CrawlConfig {
    fn default() -> Self {
        Self {
            strategy: CrawlStrategy::BreadthFirst,
            max_depth: DEFAULT_CRAWL_MAX_DEPTH,
            max_pages: DEFAULT_CRAWL_MAX_PAGES,
            max_hidden_links: DEFAULT_CRAWL_MAX_HIDDEN_LINKS,
            max_body_bytes: DEFAULT_CRAWL_MAX_BODY_BYTES,
            request_timeout_ms: DEFAULT_CRAWL_REQUEST_TIMEOUT_MS,
            max_consecutive_timeouts_per_host: DEFAULT_MAX_CONSECUTIVE_TIMEOUTS_PER_HOST,
            respect_robots_txt: true,
            parse_sitemap_xml: true,
            extract_fragment_routes: true,
            extract_js_endpoints: true,
        }
    }
}

impl CrawlConfig {
    /// Return a copy with every numeric bound clamped to its hard safety limit.
    #[must_use]
    pub fn clamped(&self) -> Self {
        Self {
            strategy: self.strategy,
            max_depth: self.max_depth.min(MAX_CRAWL_DEPTH),
            max_pages: self.max_pages.min(MAX_CRAWL_PAGES),
            max_hidden_links: self.max_hidden_links.min(MAX_CRAWL_HIDDEN_LINKS),
            max_body_bytes: self.max_body_bytes.min(MAX_CRAWL_BODY_BYTES),
            request_timeout_ms: self
                .request_timeout_ms
                .clamp(MIN_CRAWL_REQUEST_TIMEOUT_MS, MAX_CRAWL_REQUEST_TIMEOUT_MS),
            max_consecutive_timeouts_per_host: self.max_consecutive_timeouts_per_host.clamp(
                MIN_MAX_CONSECUTIVE_TIMEOUTS_PER_HOST,
                MAX_MAX_CONSECUTIVE_TIMEOUTS_PER_HOST,
            ),
            respect_robots_txt: self.respect_robots_txt,
            parse_sitemap_xml: self.parse_sitemap_xml,
            extract_fragment_routes: self.extract_fragment_routes,
            extract_js_endpoints: self.extract_js_endpoints,
        }
    }
}

/// HTML `<form>` metadata discovered during crawling.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub struct DiscoveredForm {
    pub action_url: String,
    pub method: String,
    pub field_names: Vec<String>,
    /// The fields that came with a value, hidden ones and anti-CSRF tokens among them.
    #[serde(default)]
    pub values: Vec<(String, String)>,
    /// The form says it signs out or deletes: no scan submits it.
    #[serde(default)]
    pub destroys: bool,
}

/// Deterministic summary of a completed crawl run.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct CrawlReport {
    pub pages_crawled: usize,
    pub discovered_urls: Vec<String>,
    pub forms_discovered: Vec<DiscoveredForm>,
    pub fragment_routes: Vec<String>,
    pub js_endpoints: Vec<String>,
    pub skipped_out_of_scope: usize,
    pub skipped_by_robots: usize,
    pub timed_out_hosts: Vec<String>,
    pub truncated: bool,
    /// A crawl as an account that could not stay signed in: it ended there.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub signed_out: Option<SignedOut>,
    /// Addresses the crawl meant to read and did not, the first [`MAX_LISTED_ADDRESSES`].
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub not_visited: Vec<NotVisited>,
    #[serde(default)]
    pub not_visited_count: usize,
    /// Addresses a crawl as an account never asks for, the first [`MAX_LISTED_ADDRESSES`].
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub left_out: Vec<LeftOut>,
    #[serde(default)]
    pub left_out_count: usize,
    /// Why History could not record a send; nothing was sent after it.
    #[serde(default)]
    pub history_failed: Option<String>,
}

/// Entries [`CrawlReport::not_visited`] and [`CrawlReport::left_out`] list.
pub const MAX_LISTED_ADDRESSES: usize = 100;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SignedOut {
    pub account: String,
    pub why: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NotVisited {
    pub url: String,
    pub why: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LeftOut {
    pub url: String,
    pub why: LeftOutWhy,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum LeftOutWhy {
    /// The account's login, or its role, does not reach the host.
    AnotherHost,
    MaySignOutOrDelete,
}

/// The account a crawl acts as ([`send_as`]), and what signing it in takes.
#[derive(Clone)]
pub struct CrawlAccount {
    pub name: String,
    pub store: WorkspaceStore,
    pub sessions: Arc<SessionRegistry>,
    pub blobs: Option<BlobStore>,
    pub bus: Option<EventBus>,
    /// The sign-ins of this run; an audit that follows shares it.
    pub budget: Arc<LoginBudget>,
    /// Fills `{{vault:}}` handles in the login's steps.
    pub vault_broker: Option<AgentVaultBroker>,
}

impl std::fmt::Debug for CrawlAccount {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("CrawlAccount")
            .field("name", &self.name)
            .finish_non_exhaustive()
    }
}

/// Fatal crawler initialization error.
#[derive(Debug, Error)]
pub enum CrawlError {
    #[error("DNS resolver initialization failed: {0}")]
    ResolverInit(String),
}

/// Optional shared runtime integrations attached to a [`Crawler`].
#[derive(Debug, Clone, Default)]
pub struct CrawlOptions {
    pub pacer: Option<Arc<EgressPacer>>,
    pub identity_rules: Vec<AssessmentIdentity>,
    pub site_map: Option<Arc<Mutex<SiteMapTree>>>,
    pub suite_logger: Option<Arc<Mutex<SuiteLogger>>>,
    /// Pause/stop control shared with the owning scan task; checked before each page.
    pub control: Option<Arc<AttackControl>>,
    /// Fetch as this account; without one, as a visitor.
    pub account: Option<CrawlAccount>,
}

impl CrawlOptions {
    /// Extract compatible crawler controls from [`ProxyPipelineControls`].
    #[must_use]
    pub fn from_pipeline(pipeline: &ProxyPipelineControls) -> Self {
        Self {
            pacer: pipeline.pacer.clone(),
            identity_rules: pipeline.identity_rules.clone(),
            site_map: pipeline.site_map.clone(),
            suite_logger: pipeline.suite_logger.clone(),
            control: None,
            account: None,
        }
    }

    #[must_use]
    pub fn with_control(mut self, control: Arc<AttackControl>) -> Self {
        self.control = Some(control);
        self
    }

    #[must_use]
    pub fn with_pacer(mut self, pacer: Arc<EgressPacer>) -> Self {
        self.pacer = Some(pacer);
        self
    }

    #[must_use]
    pub fn with_identity_rules(mut self, rules: Vec<AssessmentIdentity>) -> Self {
        self.identity_rules = rules;
        self
    }

    #[must_use]
    pub fn with_site_map(mut self, site_map: Arc<Mutex<SiteMapTree>>) -> Self {
        self.site_map = Some(site_map);
        self
    }

    #[must_use]
    pub fn with_suite_logger(mut self, suite_logger: Arc<Mutex<SuiteLogger>>) -> Self {
        self.suite_logger = Some(suite_logger);
        self
    }
}

/// Scope-gated, DNS-pinned, read-only HTTP attack-surface crawler.
#[derive(Debug, Clone)]
pub struct Crawler {
    policy: ScopePolicy,
    config: CrawlConfig,
    options: CrawlOptions,
}

impl Crawler {
    #[must_use]
    pub fn new(policy: ScopePolicy, config: CrawlConfig) -> Self {
        Self {
            policy,
            config,
            options: CrawlOptions::default(),
        }
    }

    #[must_use]
    pub fn with_options(policy: ScopePolicy, config: CrawlConfig, options: CrawlOptions) -> Self {
        Self {
            policy,
            config,
            options,
        }
    }

    #[must_use]
    pub fn with_pacer(mut self, pacer: Arc<EgressPacer>) -> Self {
        self.options.pacer = Some(pacer);
        self
    }

    #[must_use]
    pub fn with_identity_rules(mut self, rules: Vec<AssessmentIdentity>) -> Self {
        self.options.identity_rules = rules;
        self
    }

    #[must_use]
    pub fn with_site_map(mut self, site_map: Arc<Mutex<SiteMapTree>>) -> Self {
        self.options.site_map = Some(site_map);
        self
    }

    #[must_use]
    pub fn with_suite_logger(mut self, suite_logger: Arc<Mutex<SuiteLogger>>) -> Self {
        self.options.suite_logger = Some(suite_logger);
        self
    }

    /// Execute a bounded read-only crawl starting from `seeds`, reaching them the way `upstream`
    /// says.
    pub async fn crawl<I, S>(
        &self,
        seeds: I,
        upstream: &Upstream,
    ) -> Result<CrawlReport, CrawlError>
    where
        I: IntoIterator<Item = S>,
        S: AsRef<str>,
    {
        let seed_list: Vec<String> = seeds
            .into_iter()
            .map(|s| s.as_ref().trim().to_string())
            .filter(|s| !s.is_empty())
            .collect();
        crawl_targets(
            &seed_list,
            &self.policy,
            upstream,
            &self.config,
            &self.options,
        )
        .await
    }
}

/// Execute a bounded read-only crawl from `seeds` under `policy`, `config`, and `options`.
pub async fn crawl_targets(
    seeds: &[String],
    policy: &ScopePolicy,
    upstream: &Upstream,
    config: &CrawlConfig,
    options: &CrawlOptions,
) -> Result<CrawlReport, CrawlError> {
    let _work = policy::stop::begin(policy::stop::WorkKind::Crawl);
    let cfg = config.clamped();
    let resolver =
        PinnedResolver::from_system().map_err(|e| CrawlError::ResolverInit(e.to_string()))?;

    let mut state = CrawlState::new(policy, upstream, &cfg, options, &resolver);

    for raw_seed in seeds {
        let trimmed = raw_seed.trim();
        if trimmed.is_empty() {
            continue;
        }
        if !is_raw_url_in_scope(policy, trimmed) {
            state.record_out_of_scope(trimmed);
            continue;
        }
        let Ok(mut parsed) = Url::parse(trimmed) else {
            state.record_out_of_scope(trimmed);
            continue;
        };
        if !is_http_scheme(parsed.scheme()) {
            state.record_out_of_scope(trimmed);
            continue;
        }
        if cfg.extract_fragment_routes
            && let Some(frag) = parsed.fragment()
            && frag.starts_with('/')
        {
            state.fragment_routes.insert(format!("#{frag}"));
        }
        parsed.set_fragment(None);
        if !is_url_in_scope(policy, &parsed) {
            state.record_out_of_scope(parsed.as_str());
            continue;
        }
        state.enqueue(parsed, 0);
    }

    while !state.ended()
        && let Some((url, depth)) = state.pop_next()
    {
        if let Some(control) = &options.control
            && !control.proceed().await
        {
            state.truncated = true;
            break;
        }
        if state.pages_crawled >= cfg.max_pages {
            state.truncated = true;
            break;
        }
        if state.discovered_urls.contains(url.as_str()) {
            continue;
        }

        let Some(host_key) = canonical_host_port(&url) else {
            continue;
        };
        if state.timed_out_hosts.contains(&host_key) {
            state.miss(&url, TOO_SLOW);
            continue;
        }

        if !is_url_in_scope(policy, &url) {
            state.record_out_of_scope(url.as_str());
            continue;
        }

        // Before robots and the sitemap: a host the account may not go to is not asked at all.
        if !state.admits(&url) {
            state.miss_if_ended(&url);
            continue;
        }

        state.bootstrap_origin(&url, depth).await;
        if state.ended() {
            state.miss_if_ended(&url);
            continue;
        }

        if state.timed_out_hosts.contains(&host_key) {
            state.miss(&url, TOO_SLOW);
            continue;
        }

        if cfg.respect_robots_txt && !state.is_allowed_by_robots(&url) {
            state.skipped_by_robots = state.skipped_by_robots.saturating_add(1);
            continue;
        }

        // What the robots and sitemap of the site left.
        state.unread = None;
        match state.fetch_with_redirects(&url, None).await {
            FetchOutcome::Response(resp) => {
                state.pages_crawled = state.pages_crawled.saturating_add(1);
                state.discovered_urls.insert(resp.final_url.to_string());
                state.seen_urls.insert(resp.final_url.to_string());
                if resp.body_truncated {
                    state.truncated = true;
                }
                state.process_response(&resp, depth);
            }
            FetchOutcome::RedirectBlocked | FetchOutcome::Failed | FetchOutcome::TimedOut => {
                state.miss_if_ended(&url);
                if let Some(why) = state.unread.take() {
                    state.miss(&url, &why);
                }
            }
        }
    }
    // What was still queued when the account was signed out.
    if state.ended() {
        state.truncated = true;
        while let Some((url, _)) = state.pop_next() {
            if !state.discovered_urls.contains(url.as_str()) {
                state.miss_if_ended(&url);
            }
        }
    }

    Ok(state.into_report())
}

/// Why an address of a host in [`CrawlReport::timed_out_hosts`] was not asked for.
const TOO_SLOW: &str = "not asked for: its host did not answer in time too often";

struct CrawlState<'a> {
    policy: &'a ScopePolicy,
    upstream: &'a Upstream,
    cfg: &'a CrawlConfig,
    options: &'a CrawlOptions,
    resolver: &'a PinnedResolver,
    queue: VecDeque<(Url, usize)>,
    seen_urls: HashSet<String>,
    seen_out_of_scope: HashSet<String>,
    discovered_urls: BTreeSet<String>,
    forms_discovered: BTreeSet<DiscoveredForm>,
    fragment_routes: BTreeSet<String>,
    js_endpoints: BTreeSet<String>,
    robots_by_origin: HashMap<String, RobotsRules>,
    sitemaps_checked_origins: HashSet<String>,
    fetched_sitemaps: HashSet<String>,
    consecutive_timeouts: HashMap<String, usize>,
    timed_out_hosts: BTreeSet<String>,
    pages_crawled: usize,
    skipped_out_of_scope: usize,
    skipped_by_robots: usize,
    truncated: bool,
    /// The account's login for each origin asked about; `None`: it does not reach it.
    logins: HashMap<String, Option<Arc<AccountLogin>>>,
    signed_out: Option<SignedOut>,
    /// Why History could not record a send as the account: nothing more is sent.
    history_failed: Option<String>,
    not_visited: Vec<NotVisited>,
    not_visited_urls: HashSet<String>,
    /// Why the last address asked for gave nothing to read.
    unread: Option<String>,
    left_out: Vec<LeftOut>,
    left_out_urls: HashSet<String>,
}

impl<'a> CrawlState<'a> {
    fn new(
        policy: &'a ScopePolicy,
        upstream: &'a Upstream,
        cfg: &'a CrawlConfig,
        options: &'a CrawlOptions,
        resolver: &'a PinnedResolver,
    ) -> Self {
        Self {
            policy,
            upstream,
            cfg,
            options,
            resolver,
            queue: VecDeque::new(),
            seen_urls: HashSet::new(),
            seen_out_of_scope: HashSet::new(),
            discovered_urls: BTreeSet::new(),
            forms_discovered: BTreeSet::new(),
            fragment_routes: BTreeSet::new(),
            js_endpoints: BTreeSet::new(),
            robots_by_origin: HashMap::new(),
            sitemaps_checked_origins: HashSet::new(),
            fetched_sitemaps: HashSet::new(),
            consecutive_timeouts: HashMap::new(),
            timed_out_hosts: BTreeSet::new(),
            pages_crawled: 0,
            skipped_out_of_scope: 0,
            skipped_by_robots: 0,
            truncated: false,
            logins: HashMap::new(),
            signed_out: None,
            history_failed: None,
            not_visited: Vec::new(),
            not_visited_urls: HashSet::new(),
            unread: None,
            left_out: Vec::new(),
            left_out_urls: HashSet::new(),
        }
    }

    /// Nothing more is sent: not as the account, and not without it.
    const fn ended(&self) -> bool {
        self.signed_out.is_some() || self.history_failed.is_some()
    }

    fn sign_out(&mut self, why: String) {
        if let Some(account) = &self.options.account {
            self.signed_out.get_or_insert_with(|| SignedOut {
                account: account.name.clone(),
                why,
            });
        }
    }

    fn miss(&mut self, url: &Url, why: &str) {
        if self.not_visited_urls.insert(url.to_string())
            && self.not_visited.len() < MAX_LISTED_ADDRESSES
        {
            self.not_visited.push(NotVisited {
                url: url.to_string(),
                why: why.to_string(),
            });
        }
    }

    fn miss_if_ended(&mut self, url: &Url) {
        if self.signed_out.is_some() {
            self.miss(url, "the crawl ended signed out");
        } else if self.history_failed.is_some() {
            self.miss(url, "History could not record a request");
        }
    }

    fn leave_out(&mut self, url: &Url, why: LeftOutWhy) {
        if self.left_out_urls.insert(url.to_string()) && self.left_out.len() < MAX_LISTED_ADDRESSES
        {
            self.left_out.push(LeftOut {
                url: url.to_string(),
                why,
            });
        }
    }

    /// Whether `url` may be asked for. As an account: only where its login goes, and only
    /// what does not look like signing out or deleting; what is left out is listed. An
    /// account that cannot be used ends the crawl here, before anything goes out.
    fn admits(&mut self, url: &Url) -> bool {
        let Some(account) = &self.options.account else {
            return true;
        };
        if self.ended() {
            return false;
        }
        if found_address_unsafe(url) {
            self.leave_out(url, LeftOutWhy::MaySignOutOrDelete);
            return false;
        }
        let origin = url.origin().ascii_serialization();
        if !self.logins.contains_key(&origin) {
            let login = match account_login(&account.store, &account.name, url) {
                Ok(Some(login)) => Some(Arc::new(login)),
                Err(NotUsable::Host) => None,
                Ok(None) => {
                    self.sign_out("no enabled login names it".to_string());
                    return false;
                }
                Err(why) => {
                    self.sign_out(why.to_string());
                    return false;
                }
            };
            self.logins.insert(origin.clone(), login);
        }
        let reached = self.logins.get(&origin).is_some_and(Option::is_some);
        if !reached {
            self.leave_out(url, LeftOutWhy::AnotherHost);
        }
        reached
    }

    fn record_out_of_scope(&mut self, key: &str) {
        if self.seen_out_of_scope.insert(key.to_string()) {
            self.skipped_out_of_scope = self.skipped_out_of_scope.saturating_add(1);
        }
    }

    fn enqueue(&mut self, url: Url, depth: usize) {
        let canonical = url.as_str().to_string();
        if !self.seen_urls.insert(canonical) {
            return;
        }
        if self.queue.len() >= MAX_CRAWL_QUEUE_SIZE {
            self.truncated = true;
            return;
        }
        self.queue.push_back((url, depth));
    }

    fn enqueue_batch(&mut self, urls: Vec<Url>, depth: usize) {
        match self.cfg.strategy {
            CrawlStrategy::BreadthFirst => {
                for url in urls {
                    self.enqueue(url, depth);
                }
            }
            CrawlStrategy::DepthFirst => {
                for url in urls.into_iter().rev() {
                    self.enqueue(url, depth);
                }
            }
        }
    }

    fn pop_next(&mut self) -> Option<(Url, usize)> {
        match self.cfg.strategy {
            CrawlStrategy::BreadthFirst => self.queue.pop_front(),
            CrawlStrategy::DepthFirst => self.queue.pop_back(),
        }
    }

    fn is_allowed_by_robots(&self, url: &Url) -> bool {
        let Some(origin) = canonical_origin(url) else {
            return true;
        };
        let Some(rules) = self.robots_by_origin.get(&origin) else {
            return true;
        };
        let path_and_query = url_path_and_query(url);
        rules.is_allowed(&path_and_query)
    }

    async fn ensure_robots_loaded(&mut self, url: &Url) {
        if !self.cfg.respect_robots_txt {
            return;
        }
        let Some(origin) = canonical_origin(url) else {
            return;
        };
        if self.robots_by_origin.contains_key(&origin) {
            return;
        }
        let Some(host_key) = canonical_host_port(url) else {
            self.robots_by_origin.insert(origin, RobotsRules::default());
            return;
        };
        if self.timed_out_hosts.contains(&host_key) {
            self.robots_by_origin.insert(origin, RobotsRules::default());
            return;
        }
        let Ok(robots_url) = Url::parse(&format!("{origin}/robots.txt")) else {
            self.robots_by_origin.insert(origin, RobotsRules::default());
            return;
        };
        if !is_url_in_scope(self.policy, &robots_url) {
            self.robots_by_origin.insert(origin, RobotsRules::default());
            return;
        }

        // Insert default placeholder before awaiting so recursive redirect checks never loop.
        self.robots_by_origin
            .insert(origin.clone(), RobotsRules::default());

        if let FetchOutcome::Response(resp) = self.fetch_robots_with_redirects(&robots_url).await
            && (200..300).contains(&resp.status_code)
        {
            let text = String::from_utf8_lossy(&resp.body);
            let parsed = parse_robots_txt(&text, &resp.final_url);
            self.robots_by_origin.insert(origin, parsed);
        }
    }

    async fn fetch_robots_with_redirects(&mut self, initial_url: &Url) -> FetchOutcome {
        let mut current_url = initial_url.clone();
        for hop in 0..=MAX_CRAWL_REDIRECT_HOPS {
            match self
                .fetch_single_hop(&current_url, Some("robots.txt"))
                .await
            {
                FetchOutcome::Response(resp) => {
                    if is_redirect_status(resp.status_code)
                        && let Some(location) = resp.headers.get("location")
                    {
                        if hop >= MAX_CRAWL_REDIRECT_HOPS {
                            return FetchOutcome::RedirectBlocked;
                        }
                        let Some(next_url) = self.validate_redirect_target(&current_url, location)
                        else {
                            return FetchOutcome::RedirectBlocked;
                        };
                        current_url = next_url;
                        continue;
                    }
                    return FetchOutcome::Response(resp);
                }
                other => return other,
            }
        }
        FetchOutcome::RedirectBlocked
    }

    async fn bootstrap_origin(&mut self, url: &Url, current_depth: usize) {
        self.ensure_robots_loaded(url).await;

        if !self.cfg.parse_sitemap_xml {
            return;
        }
        let Some(origin) = canonical_origin(url) else {
            return;
        };
        if !self.sitemaps_checked_origins.insert(origin.clone()) {
            return;
        }
        let Some(host_key) = canonical_host_port(url) else {
            return;
        };
        if self.timed_out_hosts.contains(&host_key) {
            return;
        }

        let mut sitemap_queue: VecDeque<(Url, usize)> = VecDeque::new();
        if let Some(rules) = self.robots_by_origin.get(&origin) {
            for sm in rules.sitemaps() {
                if let Ok(parsed) = Url::parse(sm) {
                    sitemap_queue.push_back((parsed, 0));
                }
            }
        }
        if sitemap_queue.is_empty()
            && let Ok(default_sm) = Url::parse(&format!("{origin}/sitemap.xml"))
        {
            sitemap_queue.push_back((default_sm, 0));
        }

        let mut fetched_for_origin = 0usize;
        while let Some((sm_url, sm_depth)) = sitemap_queue.pop_front() {
            if fetched_for_origin >= MAX_SITEMAPS_PER_ORIGIN {
                self.truncated = true;
                break;
            }
            if !is_http_scheme(sm_url.scheme()) || !is_url_in_scope(self.policy, &sm_url) {
                self.record_out_of_scope(sm_url.as_str());
                continue;
            }
            let Some(sm_host) = canonical_host_port(&sm_url) else {
                continue;
            };
            if self.timed_out_hosts.contains(&sm_host) {
                continue;
            }
            if !self.fetched_sitemaps.insert(sm_url.as_str().to_string()) {
                continue;
            }
            fetched_for_origin += 1;

            if let FetchOutcome::Response(resp) = self
                .fetch_with_redirects(&sm_url, Some("sitemap.xml"))
                .await
                && (200..300).contains(&resp.status_code)
            {
                if resp.body_truncated {
                    self.truncated = true;
                }
                let text = String::from_utf8_lossy(&resp.body);
                let is_index = text.to_ascii_lowercase().contains("<sitemapindex");
                let (locs, sm_truncated) = parse_sitemap_xml(&text, MAX_SITEMAP_URLS_PER_FILE);
                if sm_truncated {
                    self.truncated = true;
                }
                let next_depth = current_depth.saturating_add(1);
                let mut candidates = Vec::new();
                for raw_loc in locs {
                    if !is_raw_redirect_target_in_scope(self.policy, &resp.final_url, &raw_loc) {
                        self.record_out_of_scope(&raw_loc);
                        continue;
                    }
                    let Ok(mut loc_url) = resp.final_url.join(&raw_loc) else {
                        continue;
                    };
                    if !is_http_scheme(loc_url.scheme()) {
                        continue;
                    }
                    loc_url.set_fragment(None);
                    if !is_url_in_scope(self.policy, &loc_url) {
                        self.record_out_of_scope(loc_url.as_str());
                        continue;
                    }
                    if is_index && sm_depth == 0 {
                        sitemap_queue.push_back((loc_url, sm_depth + 1));
                    } else if next_depth <= self.cfg.max_depth {
                        candidates.push(loc_url);
                    }
                }
                self.enqueue_batch(candidates, next_depth);
            }
        }
    }

    fn validate_redirect_target(&mut self, current_url: &Url, location: &str) -> Option<Url> {
        let trimmed_loc = location.lines().next().unwrap_or("").trim();
        if trimmed_loc.is_empty()
            || !is_raw_redirect_target_in_scope(self.policy, current_url, trimmed_loc)
        {
            self.record_out_of_scope(trimmed_loc);
            return None;
        }
        let Ok(mut next_url) = current_url.join(trimmed_loc) else {
            self.record_out_of_scope(trimmed_loc);
            return None;
        };
        if !is_http_scheme(next_url.scheme()) {
            self.record_out_of_scope(next_url.as_str());
            return None;
        }
        if self.cfg.extract_fragment_routes
            && let Some(frag) = next_url.fragment()
            && frag.starts_with('/')
        {
            self.fragment_routes.insert(format!("#{frag}"));
        }
        next_url.set_fragment(None);
        if !is_url_in_scope(self.policy, &next_url) {
            self.record_out_of_scope(next_url.as_str());
            return None;
        }
        Some(next_url)
    }

    async fn fetch_with_redirects(
        &mut self,
        initial_url: &Url,
        note: Option<&str>,
    ) -> FetchOutcome {
        let mut current_url = initial_url.clone();

        for hop in 0..=MAX_CRAWL_REDIRECT_HOPS {
            match self.fetch_single_hop(&current_url, note).await {
                FetchOutcome::Response(resp) => {
                    if is_redirect_status(resp.status_code)
                        && let Some(location) = resp.headers.get("location")
                    {
                        // The hop that redirects is an address of the site like any other.
                        self.discovered_urls.insert(current_url.to_string());
                        self.seen_urls.insert(current_url.to_string());
                        if hop >= MAX_CRAWL_REDIRECT_HOPS {
                            return FetchOutcome::RedirectBlocked;
                        }
                        let Some(next_url) = self.validate_redirect_target(&current_url, location)
                        else {
                            return FetchOutcome::RedirectBlocked;
                        };
                        if !self.admits(&next_url) {
                            return FetchOutcome::RedirectBlocked;
                        }
                        if self.cfg.respect_robots_txt {
                            self.ensure_robots_loaded(&next_url).await;
                            if !self.is_allowed_by_robots(&next_url) {
                                self.skipped_by_robots = self.skipped_by_robots.saturating_add(1);
                                return FetchOutcome::RedirectBlocked;
                            }
                        }
                        current_url = next_url;
                        continue;
                    }
                    return FetchOutcome::Response(resp);
                }
                other => return other,
            }
        }

        FetchOutcome::RedirectBlocked
    }

    async fn fetch_single_hop(&mut self, current_url: &Url, note: Option<&str>) -> FetchOutcome {
        let timeout = Duration::from_millis(self.cfg.request_timeout_ms);

        if !is_http_scheme(current_url.scheme()) || !is_url_in_scope(self.policy, current_url) {
            self.record_out_of_scope(current_url.as_str());
            return FetchOutcome::RedirectBlocked;
        }

        let Some(host) = current_url.host_str().map(str::to_string) else {
            self.record_out_of_scope(current_url.as_str());
            return FetchOutcome::RedirectBlocked;
        };
        let Some(port) = current_url.port_or_known_default() else {
            self.record_out_of_scope(current_url.as_str());
            return FetchOutcome::RedirectBlocked;
        };
        let host_key = format!("{}:{port}", host.to_ascii_lowercase());
        if self.timed_out_hosts.contains(&host_key) {
            self.unread = Some(TOO_SLOW.to_string());
            return FetchOutcome::TimedOut;
        }

        if !self.admits(current_url) {
            return FetchOutcome::RedirectBlocked;
        }

        let routed = dial::route(
            self.policy,
            self.resolver,
            None,
            self.upstream,
            &host,
            port,
            ActionRisk::Passive,
        )
        .await;
        let route = match routed {
            Ok(route) => route,
            Err(
                err @ RouteError::Target(
                    DnsPinError::ScopeDenied { .. } | DnsPinError::ForbiddenIp { .. },
                ),
            ) => {
                self.unread = Some(err.to_string());
                self.record_out_of_scope(current_url.as_str());
                return FetchOutcome::RedirectBlocked;
            }
            Err(err) => {
                self.unread = Some(err.to_string());
                return FetchOutcome::Failed;
            }
        };

        let _slot = match (&self.options.pacer, &self.options.control) {
            (Some(pacer), Some(control)) => {
                let Some(slot) = control.paced(pacer, &host_key).await else {
                    return FetchOutcome::Failed;
                };
                Some(slot)
            }
            (Some(pacer), None) => Some(pacer.acquire(&host_key).await),
            (None, _) => None,
        };

        let mut req_headers: HeaderList = [("User-Agent", DEFAULT_CRAWLER_USER_AGENT)]
            .into_iter()
            .collect();
        apply_assessment_identity_ua(
            &mut req_headers,
            current_url.as_str(),
            &self.options.identity_rules,
        );

        // The one place that says how a hop is sent.
        let started = Instant::now();
        let account = self.options.account.as_ref();
        let sent = match account {
            None => {
                self.send_as_visitor(&route, current_url, &req_headers, timeout)
                    .await
            }
            Some(account) => {
                self.send_as_account(account, current_url, &req_headers, timeout)
                    .await
            }
        };
        let Fetched {
            status_code,
            headers: resp_headers,
            body,
            body_truncated,
        } = match sent {
            Ok(fetched) => fetched,
            Err(Missed::TimedOut) => {
                self.unread = Some("it took longer than the time limit".to_string());
                self.record_host_timeout(&host_key);
                return FetchOutcome::TimedOut;
            }
            Err(Missed::Refused(why)) => {
                self.unread = Some(why);
                return FetchOutcome::Failed;
            }
            Err(Missed::Failed) => return FetchOutcome::Failed,
        };

        let duration_ms = u64::try_from(started.elapsed().as_millis()).unwrap_or(0);
        self.consecutive_timeouts.insert(host_key.clone(), 0);
        if let Some(ref pacer) = self.options.pacer {
            pacer.record_status(&host_key, status_code, resp_headers.get("retry-after"));
        }

        let exchange = HttpExchange {
            id: None,
            timestamp_ms: now_ms(),
            scheme: current_url.scheme().to_string(),
            host,
            port,
            method: "GET".to_string(),
            path: url_path_and_query(current_url),
            request_headers: req_headers,
            request_body: Vec::new(),
            status_code: Some(status_code),
            response_headers: resp_headers.clone(),
            response_body: body.clone(),
            duration_ms,
        };
        record_suite_exchange(
            self.options,
            self.policy,
            &exchange,
            note.map(str::to_string),
        );

        FetchOutcome::Response(FetchedResponse {
            final_url: current_url.clone(),
            status_code,
            headers: resp_headers,
            body,
            body_truncated,
        })
    }

    async fn send_as_visitor(
        &self,
        route: &dial::Route,
        url: &Url,
        req_headers: &HeaderList,
        timeout: Duration,
    ) -> Result<Fetched, Missed> {
        let client = route
            .http_client()
            .map_err(Missed::Refused)?
            .timeout(timeout)
            .build()
            .map_err(|err| Missed::Refused(err.to_string()))?;

        let mut req_builder = client.get(url.as_str());
        for (k, v) in req_headers {
            req_builder = req_builder.header(k, v.as_bytes());
        }

        let limits = route.timeouts();
        let deadline = tokio::time::Instant::now() + timeout;
        let control = self.options.control.clone();
        let stopped = async {
            match &control {
                Some(control) => control.stopped().await,
                None => std::future::pending().await,
            }
        };
        let send_result = tokio::select! {
            biased;
            () = stopped => return Err(Missed::Failed),
            sent = tokio::time::timeout_at(deadline, limits.answer(req_builder.send())) => sent,
        };

        let mut resp = match send_result {
            Ok(Ok(Ok(r))) => r,
            Ok(Ok(Err(err))) if err.is_timeout() => {
                return Err(Missed::TimedOut);
            }
            Err(_) | Ok(Err(_)) => {
                return Err(Missed::TimedOut);
            }
            Ok(Ok(Err(err))) => return Err(Missed::Refused(err.to_string())),
        };

        let status_code = resp.status().as_u16();
        let resp_headers = crate::capture_headers(resp.headers());

        let mut body = Vec::new();
        let mut body_truncated = false;
        loop {
            match tokio::time::timeout_at(deadline, limits.more(resp.chunk())).await {
                Ok(Ok(Ok(Some(chunk)))) => {
                    let remaining = self.cfg.max_body_bytes.saturating_sub(body.len());
                    if remaining == 0 {
                        body_truncated = true;
                        break;
                    }
                    if chunk.len() > remaining {
                        body.extend_from_slice(&chunk[..remaining]);
                        body_truncated = true;
                        break;
                    }
                    body.extend_from_slice(&chunk);
                }
                Ok(Ok(Ok(None))) => break,
                Ok(Ok(Err(err))) if err.is_timeout() => {
                    return Err(Missed::TimedOut);
                }
                Err(_) | Ok(Err(_)) => {
                    return Err(Missed::TimedOut);
                }
                Ok(Ok(Err(err))) => {
                    if body.is_empty() {
                        return Err(Missed::Refused(err.to_string()));
                    }
                    // What came of it is still read for links.
                    body_truncated = true;
                    break;
                }
            }
        }

        Ok(Fetched {
            status_code,
            headers: resp_headers,
            body,
            body_truncated,
        })
    }

    /// One hop as the account, by [`send_as`]: it puts the session on, signs in again where
    /// that is called for, writes the History row and masks the answer.
    async fn send_as_account(
        &mut self,
        account: &CrawlAccount,
        url: &Url,
        req_headers: &HeaderList,
        timeout: Duration,
    ) -> Result<Fetched, Missed> {
        let origin = url.origin().ascii_serialization();
        let Some(login) = self.logins.get(&origin).cloned().flatten() else {
            return Err(Missed::Failed);
        };
        let request = ReplayRequest {
            method: "GET".to_string(),
            url: url.to_string(),
            headers: req_headers.clone(),
            body: Vec::new(),
        };
        let send = AccountSend {
            ctx: LoginContext {
                policy: self.policy,
                store: &account.store,
                blobs: account.blobs.as_ref(),
                bus: account.bus.as_ref(),
                vault_broker: account.vault_broker.as_ref(),
            },
            sessions: &account.sessions,
            caller: Caller::Run(Arc::clone(&account.budget)),
            sign_in: SignInMode::May,
            refused: &|_| false,
            tested: &[],
        };
        let options = ReplayOptions {
            blobs: account.blobs.as_ref(),
            bus: account.bus.as_ref(),
            tool_source: ToolSource::Crawler,
            upstream: Some(self.upstream),
            timeout: Some(timeout),
            ..ReplayOptions::default()
        };
        let control = self.options.control.clone();
        let stopped = async {
            match &control {
                Some(control) => control.stopped().await,
                None => std::future::pending().await,
            }
        };
        let answer = tokio::select! {
            biased;
            () = stopped => return Err(Missed::Failed),
            answer = send_as(&login, &request, send, options) => answer,
        };
        let answer = match answer {
            Ok(answer) => answer,
            Err(ReplayError::SignIn { why, .. }) => {
                self.sign_out(why.to_string());
                return Err(Missed::Failed);
            }
            Err(ReplayError::Unrecorded { reason, .. }) => {
                self.history_failed = Some(reason);
                return Err(Missed::Failed);
            }
            Err(ReplayError::PolicyDenied(why)) => {
                self.miss(url, &why);
                return Err(Missed::Failed);
            }
            Err(ReplayError::TimedOut(_)) => return Err(Missed::TimedOut),
            Err(err) => return Err(Missed::Refused(err.to_string())),
        };
        // An answer from a session that is gone, or may be, is not a page of the account's.
        match answer.standing {
            Some(Standing::Dead) => {
                self.miss(url, "the account's session ends on this address");
                return Err(Missed::Failed);
            }
            Some(Standing::Unknown) => {
                self.miss(
                    url,
                    answer
                        .doubt
                        .unwrap_or("refused, and not known to be signed in"),
                );
                return Err(Missed::Failed);
            }
            Some(Standing::Alive) | None => {}
        }
        let response = answer.response;
        let mut body = response.body_utf8.into_bytes();
        let body_truncated = response.withheld.is_some()
            || response.cut.is_some()
            || body.len() > self.cfg.max_body_bytes;
        body.truncate(self.cfg.max_body_bytes);
        Ok(Fetched {
            status_code: response.status_code,
            headers: response.headers,
            body,
            body_truncated,
        })
    }

    fn record_host_timeout(&mut self, host_key: &str) {
        let count = self
            .consecutive_timeouts
            .entry(host_key.to_string())
            .or_insert(0);
        *count = count.saturating_add(1);
        if *count >= self.cfg.max_consecutive_timeouts_per_host {
            self.timed_out_hosts.insert(host_key.to_string());
        }
    }

    fn process_response(&mut self, resp: &FetchedResponse, depth: usize) {
        let content_type = resp
            .headers
            .get("content-type")
            .unwrap_or("")
            .to_ascii_lowercase();
        let path_lower = resp.final_url.path().to_ascii_lowercase();

        let is_js = content_type.contains("javascript")
            || content_type.contains("ecmascript")
            || path_lower.ends_with(".js")
            || path_lower.ends_with(".mjs")
            || path_lower.ends_with(".cjs");

        let is_html = content_type.contains("text/html")
            || content_type.contains("application/xhtml+xml")
            || (content_type.is_empty() && !is_js && looks_like_html(&resp.body));

        if is_html {
            let text = String::from_utf8_lossy(&resp.body);
            let extracted = extract_html_surface(&text, &resp.final_url, self.cfg);
            if extracted.truncated {
                self.truncated = true;
            }
            for form in extracted.forms {
                // The same form on another page differs only in its token: one is enough.
                if !self.forms_discovered.iter().any(|held| {
                    held.action_url == form.action_url
                        && held.method == form.method
                        && held.field_names == form.field_names
                        && held.destroys == form.destroys
                }) {
                    self.forms_discovered.insert(form);
                }
            }
            for route in extracted.fragment_routes {
                self.fragment_routes.insert(route);
            }
            for ep in extracted.js_endpoints {
                self.js_endpoints.insert(ep);
            }

            let next_depth = depth.saturating_add(1);
            let mut next_urls = Vec::new();
            for link in extracted.links {
                if !is_url_in_scope(self.policy, &link) {
                    self.record_out_of_scope(link.as_str());
                    continue;
                }
                if next_depth <= self.cfg.max_depth {
                    next_urls.push(link);
                }
            }
            self.enqueue_batch(next_urls, next_depth);
        } else if is_js {
            let text = String::from_utf8_lossy(&resp.body);
            if self.cfg.extract_js_endpoints {
                for ep in extract_js_endpoints(&text, MAX_EXTRACTED_ITEMS_PER_PAGE) {
                    self.js_endpoints.insert(ep);
                }
            }
            if self.cfg.extract_fragment_routes {
                for route in extract_fragment_routes(&text, MAX_EXTRACTED_ITEMS_PER_PAGE) {
                    self.fragment_routes.insert(route);
                }
            }
        }
    }

    fn into_report(self) -> CrawlReport {
        CrawlReport {
            pages_crawled: self.pages_crawled,
            discovered_urls: self.discovered_urls.into_iter().collect(),
            forms_discovered: self.forms_discovered.into_iter().collect(),
            fragment_routes: self.fragment_routes.into_iter().collect(),
            js_endpoints: self.js_endpoints.into_iter().collect(),
            skipped_out_of_scope: self.skipped_out_of_scope,
            skipped_by_robots: self.skipped_by_robots,
            timed_out_hosts: self.timed_out_hosts.into_iter().collect(),
            truncated: self.truncated,
            signed_out: self.signed_out,
            not_visited_count: self.not_visited_urls.len(),
            not_visited: self.not_visited,
            left_out_count: self.left_out_urls.len(),
            left_out: self.left_out,
            history_failed: self.history_failed,
        }
    }
}

/// The answer of one hop.
struct Fetched {
    status_code: u16,
    headers: HeaderList,
    body: Vec<u8>,
    body_truncated: bool,
}

/// Why a hop has no answer to read.
enum Missed {
    TimedOut,
    /// It was not sent, or the connection failed.
    Refused(String),
    /// The crawl was stopped, or the reason is in the report already.
    Failed,
}

struct FetchedResponse {
    final_url: Url,
    status_code: u16,
    headers: HeaderList,
    body: Vec<u8>,
    body_truncated: bool,
}

enum FetchOutcome {
    Response(FetchedResponse),
    RedirectBlocked,
    TimedOut,
    Failed,
}

fn record_suite_exchange(
    options: &CrawlOptions,
    policy: &ScopePolicy,
    exchange: &HttpExchange,
    note: Option<String>,
) {
    if let Some(ref logger) = options.suite_logger {
        let mut guard = logger
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        guard.record_exchange(ToolSource::Crawler, exchange, policy, note);
    }
    if let Some(ref site_map) = options.site_map {
        let mut guard = site_map
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        guard.ingest_exchange(exchange, policy);
    }
}

fn is_http_scheme(scheme: &str) -> bool {
    scheme.eq_ignore_ascii_case("http") || scheme.eq_ignore_ascii_case("https")
}

fn is_redirect_status(status: u16) -> bool {
    matches!(status, 301 | 302 | 303 | 307 | 308)
}

fn is_url_in_scope(policy: &ScopePolicy, url: &Url) -> bool {
    is_http_scheme(url.scheme())
        && matches!(
            policy.evaluate_url(url.as_str(), ActionRisk::Passive),
            PolicyDecision::Allow
        )
}

/// Evaluate a raw URL string against `ScopePolicy` BEFORE `Url::parse` normalizes dot segments,
/// backslashes, or strips control characters.
fn is_raw_url_in_scope(policy: &ScopePolicy, raw_url: &str) -> bool {
    let Ok(parsed) = Url::parse(raw_url) else {
        return false;
    };
    is_http_scheme(parsed.scheme())
        && matches!(
            policy.evaluate_url(raw_url, ActionRisk::Passive),
            PolicyDecision::Allow
        )
}

/// Evaluate a raw relative or absolute redirect/sitemap reference against `ScopePolicy` BEFORE
/// `Url::join` normalizes traversal sequences or strips control characters.
fn is_raw_redirect_target_in_scope(policy: &ScopePolicy, base_url: &Url, raw_ref: &str) -> bool {
    let candidate = if has_explicit_url_scheme(raw_ref) {
        raw_ref.to_string()
    } else if raw_ref.starts_with("//") {
        format!("{}:{raw_ref}", base_url.scheme())
    } else {
        let Some(origin) = canonical_origin(base_url) else {
            return false;
        };
        if raw_ref.starts_with('/') || raw_ref.starts_with('\\') {
            format!("{origin}{raw_ref}")
        } else if raw_ref.starts_with('?') || raw_ref.starts_with('#') {
            format!("{origin}{}{raw_ref}", base_url.path())
        } else {
            let base_path = base_url.path();
            let base_dir = match base_path.rfind('/') {
                Some(pos) => &base_path[..=pos],
                None => "/",
            };
            format!("{origin}{base_dir}{raw_ref}")
        }
    };
    is_raw_url_in_scope(policy, &candidate)
}

fn has_explicit_url_scheme(raw_ref: &str) -> bool {
    let bytes = raw_ref.as_bytes();
    let Some(&first) = bytes.first() else {
        return false;
    };
    if !first.is_ascii_alphabetic() {
        return false;
    }
    for &b in &bytes[1..] {
        if b == b':' {
            return true;
        }
        if !(b.is_ascii_alphanumeric() || matches!(b, b'+' | b'-' | b'.')) {
            return false;
        }
    }
    false
}

fn canonical_origin(url: &Url) -> Option<String> {
    let host = url.host_str()?;
    let port = url.port_or_known_default()?;
    Some(format!(
        "{}://{}:{port}",
        url.scheme().to_ascii_lowercase(),
        host.to_ascii_lowercase()
    ))
}

fn canonical_host_port(url: &Url) -> Option<String> {
    let host = url.host_str()?;
    let port = url.port_or_known_default()?;
    Some(format!("{}:{port}", host.to_ascii_lowercase()))
}

fn url_path_and_query(url: &Url) -> String {
    match url.query() {
        Some(q) => format!("{}?{q}", url.path()),
        None => url.path().to_string(),
    }
}

fn looks_like_html(body: &[u8]) -> bool {
    let trimmed = body
        .iter()
        .skip_while(|b| b.is_ascii_whitespace())
        .take(32)
        .copied()
        .collect::<Vec<u8>>();
    let lower = String::from_utf8_lossy(&trimmed).to_ascii_lowercase();
    lower.starts_with("<!doctype html") || lower.starts_with("<html") || lower.starts_with("<head")
}

fn now_ms() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| i64::try_from(d.as_millis()).unwrap_or(0))
        .unwrap_or(0)
}

// ============================================================================
// Pure Bounded `robots.txt` Parser
// ============================================================================

/// Parsed `robots.txt` rules (`User-agent: *` / `Penta-Crawler`) and `Sitemap:` URLs.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct RobotsRules {
    allow_prefixes: Vec<String>,
    disallow_prefixes: Vec<String>,
    sitemaps: Vec<String>,
}

impl RobotsRules {
    /// Return `true` if `path` is permitted under longest-match RFC 9309 precedence.
    #[must_use]
    pub fn is_allowed(&self, path: &str) -> bool {
        let normalized = if path.starts_with('/') {
            path.to_string()
        } else {
            format!("/{path}")
        };

        let mut best_allow: Option<usize> = None;
        for rule in &self.allow_prefixes {
            if robots_pattern_matches(rule, &normalized) {
                let score = rule.len();
                best_allow = Some(best_allow.map_or(score, |prev| prev.max(score)));
            }
        }

        let mut best_disallow: Option<usize> = None;
        for rule in &self.disallow_prefixes {
            if robots_pattern_matches(rule, &normalized) {
                let score = rule.len();
                best_disallow = Some(best_disallow.map_or(score, |prev| prev.max(score)));
            }
        }

        match (best_allow, best_disallow) {
            (_, None) => true,
            (None, Some(_)) => false,
            (Some(allow_len), Some(disallow_len)) => allow_len >= disallow_len,
        }
    }

    /// Return `Sitemap:` URLs declared in the parsed `robots.txt`.
    #[must_use]
    pub fn sitemaps(&self) -> &[String] {
        &self.sitemaps
    }

    /// Return parsed `Allow:` rule prefixes.
    #[must_use]
    pub fn allow_prefixes(&self) -> &[String] {
        &self.allow_prefixes
    }

    /// Return parsed `Disallow:` rule prefixes.
    #[must_use]
    pub fn disallow_prefixes(&self) -> &[String] {
        &self.disallow_prefixes
    }
}

/// Parse a `robots.txt` body into bounded [`RobotsRules`], resolving relative `Sitemap:` entries
/// against `base_url`.
#[must_use]
pub fn parse_robots_txt(body: &str, base_url: &Url) -> RobotsRules {
    let mut rules = RobotsRules::default();
    let mut seen_sitemaps = HashSet::new();
    let mut active_group_matches = false;
    let mut seen_rule_in_group = false;

    for raw_line in body.lines() {
        let without_comment = raw_line.split('#').next().unwrap_or("");
        let trimmed = without_comment.trim();
        if trimmed.is_empty() {
            continue;
        }
        let Some((directive, raw_val)) = trimmed.split_once(':') else {
            continue;
        };
        let key = directive.trim().to_ascii_lowercase();
        let val = raw_val.trim();

        match key.as_str() {
            "user-agent" => {
                if seen_rule_in_group {
                    active_group_matches = false;
                    seen_rule_in_group = false;
                }
                let ua = val.to_ascii_lowercase();
                if ua == "*" || ua == "penta-crawler" || ua == "penta" {
                    active_group_matches = true;
                }
            }
            "disallow" => {
                seen_rule_in_group = true;
                if active_group_matches
                    && !val.is_empty()
                    && rules.disallow_prefixes.len() < MAX_ROBOTS_RULES_PER_HOST
                {
                    rules.disallow_prefixes.push(val.to_string());
                }
            }
            "allow" => {
                seen_rule_in_group = true;
                if active_group_matches
                    && !val.is_empty()
                    && rules.allow_prefixes.len() < MAX_ROBOTS_RULES_PER_HOST
                {
                    rules.allow_prefixes.push(val.to_string());
                }
            }
            "sitemap" => {
                if !val.is_empty()
                    && rules.sitemaps.len() < MAX_SITEMAPS_PER_ORIGIN
                    && let Ok(mut parsed) = base_url.join(val)
                    && is_http_scheme(parsed.scheme())
                {
                    parsed.set_fragment(None);
                    let canonical = parsed.to_string();
                    if seen_sitemaps.insert(canonical.clone()) {
                        rules.sitemaps.push(canonical);
                    }
                }
            }
            _ => {}
        }
    }

    rules
}

/// Linear-time prefix/wildcard matcher supporting `*` and trailing `$` per RFC 9309.
fn robots_pattern_matches(pattern: &str, path: &str) -> bool {
    let (anchored_end, core) = match pattern.strip_suffix('$') {
        Some(stripped) => (true, stripped),
        None => (false, pattern),
    };

    if !core.contains('*') {
        return if anchored_end {
            path == core
        } else {
            path.starts_with(core)
        };
    }

    let parts: Vec<&str> = core.split('*').collect();
    let mut cursor = 0usize;
    for (idx, part) in parts.iter().enumerate() {
        if part.is_empty() {
            continue;
        }
        if idx == 0 {
            if !path.starts_with(part) {
                return false;
            }
            cursor = part.len();
        } else {
            let Some(pos) = path[cursor..].find(part) else {
                return false;
            };
            cursor += pos + part.len();
        }
    }

    if anchored_end {
        if let Some(last) = parts.last()
            && !last.is_empty()
        {
            return path.ends_with(last) && cursor <= path.len();
        }
        return true;
    }

    true
}

// ============================================================================
// Pure Bounded `sitemap.xml` Parser
// ============================================================================

/// Extract bounded `<loc>...</loc>` URLs from an XML sitemap or sitemap index.
///
/// Returns `(urls, truncated)`.
#[must_use]
pub fn parse_sitemap_xml(body: &str, max_urls: usize) -> (Vec<String>, bool) {
    let cap = max_urls.min(MAX_SITEMAP_URLS_PER_FILE);
    let mut urls = Vec::new();
    let mut seen = HashSet::new();
    let mut truncated = false;

    let bytes = body.as_bytes();
    let mut idx = 0usize;

    while idx < bytes.len() {
        let Some(rel_lt) = body[idx..].find('<') else {
            break;
        };
        let tag_start = idx + rel_lt;
        let Some(rel_gt) = body[tag_start..].find('>') else {
            break;
        };
        let tag_end = tag_start + rel_gt;
        let tag_inner = body[tag_start + 1..tag_end].trim();

        if is_loc_open_tag(tag_inner) {
            let content_start = tag_end + 1;
            let Some((close_rel, close_len)) = find_loc_close_tag(&body[content_start..]) else {
                break;
            };
            let raw_content = body[content_start..content_start + close_rel].trim();
            let unwrapped = unwrap_cdata(raw_content).trim();
            let decoded = decode_basic_entities(unwrapped);
            if !decoded.is_empty() && seen.insert(decoded.clone()) {
                if urls.len() >= cap {
                    truncated = true;
                    break;
                }
                urls.push(decoded);
            }
            idx = content_start + close_rel + close_len;
        } else {
            idx = tag_end + 1;
        }
    }

    (urls, truncated)
}

fn is_loc_open_tag(tag_inner: &str) -> bool {
    if tag_inner.starts_with('/') || tag_inner.starts_with('!') || tag_inner.starts_with('?') {
        return false;
    }
    let name_part = tag_inner
        .split(|c: char| c.is_ascii_whitespace() || c == '/')
        .next()
        .unwrap_or("");
    let local = name_part.rsplit(':').next().unwrap_or(name_part);
    local.eq_ignore_ascii_case("loc") && !tag_inner.ends_with('/')
}

fn find_loc_close_tag(slice: &str) -> Option<(usize, usize)> {
    let mut idx = 0usize;
    while idx < slice.len() {
        let rel = slice[idx..].find("</")?;
        let start = idx + rel;
        let end_rel = slice[start..].find('>')?;
        let inner = slice[start + 2..start + end_rel].trim();
        let local = inner.rsplit(':').next().unwrap_or(inner);
        if local.eq_ignore_ascii_case("loc") {
            return Some((start, end_rel + 1));
        }
        idx = start + end_rel + 1;
    }
    None
}

fn unwrap_cdata(s: &str) -> &str {
    s.strip_prefix("<![CDATA[")
        .and_then(|rest| rest.strip_suffix("]]>"))
        .unwrap_or(s)
}

// ============================================================================
// Pure Bounded HTML Surface Extractor
// ============================================================================

/// Structured attack-surface artifacts extracted from a single HTML document.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct HtmlExtraction {
    pub links: Vec<Url>,
    pub forms: Vec<DiscoveredForm>,
    pub fragment_routes: Vec<String>,
    pub js_endpoints: Vec<String>,
    pub hidden_links_count: usize,
    pub truncated: bool,
}

/// Extract links, forms, hidden links (bounded by `config.max_hidden_links`), SPA fragment routes,
/// and inline `<script>` JS endpoints from an HTML document in linear time.
#[must_use]
pub fn extract_html_surface(html: &str, page_url: &Url, config: &CrawlConfig) -> HtmlExtraction {
    // What relative addresses on the page are relative to.
    let base_url = &base_of(html, page_url);
    let cfg = config.clamped();
    let mut out = HtmlExtraction::default();
    let mut seen_links = HashSet::new();
    let mut seen_routes = BTreeSet::new();
    let mut seen_js_eps = BTreeSet::new();
    let mut hidden_containers: Vec<String> = Vec::new();
    let mut current_form: Option<ActiveForm> = None;
    let mut forms: Vec<ActiveForm> = Vec::new();
    // Buttons and inputs that name their form, and what stands inside each `<button>`.
    let mut outside: Vec<(ParsedTag, &str)> = Vec::new();

    let bytes = html.as_bytes();
    let mut idx = 0usize;

    while idx < bytes.len() {
        let Some(rel_lt) = html[idx..].find('<') else {
            break;
        };
        let tag_start = idx + rel_lt;

        // Skip HTML comments <!-- ... -->
        if html[tag_start..].starts_with("<!--") {
            if let Some(end_rel) = html[tag_start + 4..].find("-->") {
                idx = tag_start + 4 + end_rel + 3;
            } else {
                break;
            }
            continue;
        }

        // Skip doctype / processing instructions <! ... > or <? ... >
        if html[tag_start..].starts_with("<!") || html[tag_start..].starts_with("<?") {
            if let Some(gt_rel) = html[tag_start..].find('>') {
                idx = tag_start + gt_rel + 1;
            } else {
                break;
            }
            continue;
        }

        let tag = match parse_html_tag(html, tag_start) {
            TagParseOutcome::Parsed(tag, next_idx) => {
                idx = next_idx;
                tag
            }
            TagParseOutcome::MalformedAdvance(next_idx) => {
                idx = next_idx.max(tag_start + 1);
                continue;
            }
            TagParseOutcome::Eof => break,
        };

        if tag.is_closing {
            if tag.name == "form"
                && let Some(form) = current_form.take()
            {
                forms.push(form);
            }
            if tag.name == "select"
                && let Some(ref mut form) = current_form
            {
                form.select = None;
            }
            if let Some(pos) = hidden_containers.iter().rposition(|t| t == &tag.name) {
                hidden_containers.truncate(pos);
            }
            continue;
        }

        let self_hidden = is_tag_hidden(&tag);
        let in_hidden_context = self_hidden || !hidden_containers.is_empty();

        if self_hidden && !tag.is_self_closing && !is_void_html_tag(&tag.name) {
            hidden_containers.push(tag.name.clone());
        }

        match tag.name.as_str() {
            "a" | "area" => {
                if let Some(href) = tag.attr("href") {
                    record_candidate_ref(
                        href,
                        base_url,
                        in_hidden_context,
                        &cfg,
                        &mut out,
                        &mut seen_links,
                        &mut seen_routes,
                    );
                }
            }
            "link" => {
                if let Some(href) = tag.attr("href") {
                    record_candidate_ref(
                        href,
                        base_url,
                        in_hidden_context,
                        &cfg,
                        &mut out,
                        &mut seen_links,
                        &mut seen_routes,
                    );
                }
            }
            "iframe" => {
                if let Some(src) = tag.attr("src") {
                    record_candidate_ref(
                        src,
                        base_url,
                        in_hidden_context,
                        &cfg,
                        &mut out,
                        &mut seen_links,
                        &mut seen_routes,
                    );
                }
            }
            "script" => {
                let has_src = if let Some(src) = tag.attr("src") {
                    record_candidate_ref(
                        src,
                        base_url,
                        in_hidden_context,
                        &cfg,
                        &mut out,
                        &mut seen_links,
                        &mut seen_routes,
                    );
                    true
                } else {
                    false
                };

                if !tag.is_self_closing {
                    let (script_body, after_script) = consume_raw_element_body(html, idx, "script");
                    idx = after_script;
                    if !has_src || !script_body.trim().is_empty() {
                        if cfg.extract_js_endpoints {
                            for ep in
                                extract_js_endpoints(script_body, MAX_EXTRACTED_ITEMS_PER_PAGE)
                            {
                                seen_js_eps.insert(ep);
                            }
                        }
                        if cfg.extract_fragment_routes {
                            for route in
                                extract_fragment_routes(script_body, MAX_EXTRACTED_ITEMS_PER_PAGE)
                            {
                                seen_routes.insert(route);
                            }
                        }
                    }
                }
            }
            "style" => {
                if !tag.is_self_closing {
                    let (_, after_style) = consume_raw_element_body(html, idx, "style");
                    idx = after_style;
                }
            }
            "form" => {
                if let Some(prev) = current_form.take() {
                    forms.push(prev);
                }
                let action_raw = tag.attr("action").unwrap_or("").trim();
                // A form with no action goes to the page itself, whatever the base says.
                let mut resolved_action = if action_raw.is_empty() {
                    page_url.clone()
                } else {
                    base_url
                        .join(&decode_basic_entities(action_raw))
                        .unwrap_or_else(|_| base_url.clone())
                };
                resolved_action.set_fragment(None);
                let method = tag
                    .attr("method")
                    .map(str::trim)
                    .filter(|m| !m.is_empty())
                    .unwrap_or("GET")
                    .to_ascii_uppercase();

                if method == "GET" && !action_raw.is_empty() {
                    record_candidate_ref(
                        action_raw,
                        base_url,
                        in_hidden_context,
                        &cfg,
                        &mut out,
                        &mut seen_links,
                        &mut seen_routes,
                    );
                }

                current_form = Some(ActiveForm {
                    id: tag.attr("id").map(|id| id.trim().to_string()),
                    action_url: resolved_action.to_string(),
                    method,
                    field_names: Vec::new(),
                    values: Vec::new(),
                    seen_fields: HashSet::new(),
                    buttons: Vec::new(),
                    button_destroys: false,
                    select: None,
                });
            }
            "option" => {
                if let Some(ref mut form) = current_form
                    && form.select.is_some()
                {
                    let value = match tag.attr("value") {
                        Some(value) => decode_basic_entities(value),
                        None => {
                            let text = &html[idx..];
                            let end = text.find('<').unwrap_or(text.len());
                            decode_basic_entities(text[..end].trim())
                        }
                    };
                    form.option(value, tag.has_attr("selected"));
                }
            }
            "input" | "select" | "textarea" | "button" => {
                let text = if tag.name == "button" {
                    button_words(html, idx)
                } else {
                    ""
                };
                let names_its_form =
                    tag.has_attr("form") && (tag.name == "button" || tag.name == "input");
                if !tag.has_attr("form")
                    && let Some(ref mut form) = current_form
                {
                    form.button(&tag, text, base_url);
                }
                if !names_its_form
                    && let Some(ref mut form) = current_form
                    && let Some(name) = tag.attr("name")
                {
                    let trimmed = name.trim();
                    if !trimmed.is_empty() {
                        form.field(trimmed);
                        match tag.name.as_str() {
                            "select" => form.select = Some(trimmed.to_string()),
                            "textarea" => {
                                let (text, after) = consume_raw_element_body(html, idx, "textarea");
                                idx = after;
                                if !text.is_empty() {
                                    form.value(trimmed, decode_basic_entities(text), false);
                                }
                            }
                            _ => form.input_value(trimmed, &tag),
                        }
                    }
                }
                if tag.name == "input"
                    && tag
                        .attr("type")
                        .is_some_and(|t| t.trim().eq_ignore_ascii_case("hidden"))
                    && let Some(val) = tag.attr("value")
                {
                    let trimmed = val.trim();
                    if looks_like_hidden_link_value(trimmed) {
                        record_candidate_ref(
                            trimmed,
                            base_url,
                            true,
                            &cfg,
                            &mut out,
                            &mut seen_links,
                            &mut seen_routes,
                        );
                    }
                }
                if names_its_form {
                    outside.push((tag, text));
                }
            }
            _ => {}
        }
    }

    if let Some(form) = current_form.take() {
        forms.push(form);
    }

    for (tag, text) in outside {
        let owner = tag.attr("form").map(str::trim);
        if let Some(form) = forms.iter_mut().find(|form| form.id.as_deref() == owner) {
            form.button(&tag, text, base_url);
            if let Some(name) = tag.attr("name").map(str::trim).filter(|n| !n.is_empty()) {
                form.field(name);
                form.input_value(name, &tag);
            }
        }
    }
    out.forms = forms.into_iter().map(ActiveForm::into_discovered).collect();

    // Fetching where such a GET form goes would submit it with nothing in it.
    for form in out.forms.iter().filter(|form| form.method == "GET") {
        if Url::parse(&form.action_url).is_ok_and(|action| unsafe_to_follow("GET", &action)) {
            out.links.retain(|link| link.as_str() != form.action_url);
        }
    }
    out.fragment_routes = seen_routes.into_iter().collect();
    out.js_endpoints = seen_js_eps.into_iter().collect();
    out
}

struct ActiveForm {
    /// Its `id`, which controls elsewhere on the page name it by.
    id: Option<String>,
    action_url: String,
    method: String,
    field_names: Vec<String>,
    values: Vec<(String, String)>,
    seen_fields: HashSet<String>,
    /// The words on the buttons that submit it.
    buttons: Vec<String>,
    /// A button submits it to an address that signs out or deletes.
    button_destroys: bool,
    /// The name of the `<select>` whose options are being read.
    select: Option<String>,
}

impl ActiveForm {
    fn field(&mut self, name: &str) {
        if self.seen_fields.insert(name.to_string()) {
            self.field_names.push(name.to_string());
        }
    }

    /// The value the `<input>` or `<button>` called `name` came with.
    fn input_value(&mut self, name: &str, tag: &ParsedTag) {
        let kind = tag.attr("type").map_or("", str::trim);
        let checkable = kind.eq_ignore_ascii_case("radio") || kind.eq_ignore_ascii_case("checkbox");
        if let Some(value) = tag.attr("value")
            && (!value.is_empty() || kind.eq_ignore_ascii_case("hidden"))
        {
            self.value(
                name,
                decode_basic_entities(value),
                checkable && tag.has_attr("checked"),
            );
        }
    }

    /// The first value a name came with stands, unless a later one is the chosen one.
    fn value(&mut self, name: &str, value: String, chosen: bool) {
        match self.values.iter_mut().find(|(held, _)| held == name) {
            Some(held) if chosen => held.1 = value,
            Some(_) => {}
            None => self.values.push((name.to_string(), value)),
        }
    }

    /// A button or input of the form that submits it; `text` is what stands inside a
    /// `<button>`.
    fn button(&mut self, tag: &ParsedTag, text: &str, base_url: &Url) {
        let kind = tag.attr("type").map_or("", str::trim);
        let submits = if tag.name == "button" {
            !kind.eq_ignore_ascii_case("button") && !kind.eq_ignore_ascii_case("reset")
        } else {
            kind.eq_ignore_ascii_case("submit") || kind.eq_ignore_ascii_case("image")
        };
        if tag.name == "select" || tag.name == "textarea" || !submits {
            return;
        }
        let labels = ["value", "alt", "title", "aria-label"];
        self.buttons.extend(
            labels
                .iter()
                .chain(&["name"])
                .filter_map(|key| tag.attr(key))
                .map(decode_basic_entities),
        );
        // An icon says what it does in its own words.
        for (at, _) in text.match_indices('<') {
            if let TagParseOutcome::Parsed(inner, _) = parse_html_tag(text, at) {
                self.buttons.extend(
                    labels
                        .iter()
                        .filter_map(|key| inner.attr(key))
                        .map(decode_basic_entities),
                );
            }
        }
        // The text without the tags inside it, such as an icon.
        let words: String = text
            .split('<')
            .enumerate()
            .filter_map(|(i, part)| match i {
                0 => Some(part),
                _ => part.split_once('>').map(|(_, rest)| rest),
            })
            .collect::<Vec<_>>()
            .join(" ");
        self.buttons.push(decode_basic_entities(words.trim()));
        if let Some(to) = tag.attr("formaction")
            && let Ok(to) = base_url.join(&decode_basic_entities(to.trim()))
        {
            self.button_destroys |= unsafe_to_follow(&self.method, &to);
        }
    }

    /// An option of the open `<select>`: the selected one, else the first.
    fn option(&mut self, value: String, selected: bool) {
        if let Some(name) = self.select.take() {
            self.value(&name, value, selected);
            self.select = Some(name);
        }
    }

    fn into_discovered(self) -> DiscoveredForm {
        let destroys = self.button_destroys
            || Url::parse(&self.action_url).is_ok_and(|action| {
                form_signs_out_or_destroys(
                    &self.method,
                    &action,
                    &self.field_names,
                    &self.values,
                    &self.buttons,
                )
            });
        DiscoveredForm {
            destroys,
            action_url: self.action_url,
            method: self.method,
            field_names: self.field_names,
            values: self.values,
        }
    }
}

pub(crate) struct ParsedTag {
    pub(crate) name: String,
    is_closing: bool,
    is_self_closing: bool,
    pub(crate) attrs: Vec<(String, String)>,
}

impl ParsedTag {
    fn attr(&self, key: &str) -> Option<&str> {
        self.attrs
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case(key))
            .map(|(_, v)| v.as_str())
    }

    fn has_attr(&self, key: &str) -> bool {
        self.attrs.iter().any(|(k, _)| k.eq_ignore_ascii_case(key))
    }
}

pub(crate) enum TagParseOutcome {
    Parsed(ParsedTag, usize),
    MalformedAdvance(usize),
    Eof,
}

pub(crate) fn parse_html_tag(html: &str, tag_start: usize) -> TagParseOutcome {
    let bytes = html.as_bytes();
    let len = bytes.len();
    let mut i = tag_start + 1;
    if i >= len {
        return TagParseOutcome::Eof;
    }

    let scan_limit = adjust_char_boundary(html, (tag_start + MAX_HTML_TAG_BYTES).min(len));

    let is_closing = bytes[i] == b'/';
    if is_closing {
        i += 1;
    }

    while i < scan_limit && bytes[i].is_ascii_whitespace() {
        i += 1;
    }
    if i >= len {
        return TagParseOutcome::Eof;
    }
    if i >= scan_limit {
        return TagParseOutcome::MalformedAdvance(i);
    }

    let name_start = i;
    while i < scan_limit
        && !bytes[i].is_ascii_whitespace()
        && bytes[i] != b'>'
        && bytes[i] != b'/'
        && bytes[i] != b'<'
    {
        i += 1;
    }
    if i == name_start {
        return if i < len && bytes[i] == b'<' {
            TagParseOutcome::MalformedAdvance(i)
        } else {
            TagParseOutcome::MalformedAdvance(tag_start + 1)
        };
    }
    let Some(name_slice) = html.get(name_start..i) else {
        return TagParseOutcome::MalformedAdvance(i.max(tag_start + 1));
    };
    let name = name_slice.to_ascii_lowercase();

    let mut attrs = Vec::new();
    let mut is_self_closing = false;

    while i < scan_limit {
        while i < scan_limit && bytes[i].is_ascii_whitespace() {
            i += 1;
        }
        if i >= len {
            return TagParseOutcome::Eof;
        }
        if i >= scan_limit {
            return TagParseOutcome::MalformedAdvance(i);
        }
        if bytes[i] == b'>' {
            return TagParseOutcome::Parsed(
                ParsedTag {
                    name,
                    is_closing,
                    is_self_closing,
                    attrs,
                },
                i + 1,
            );
        }
        if bytes[i] == b'<' {
            return TagParseOutcome::MalformedAdvance(i);
        }
        if bytes[i] == b'/' {
            is_self_closing = true;
            i += 1;
            continue;
        }

        let attr_start = i;
        while i < scan_limit
            && !bytes[i].is_ascii_whitespace()
            && bytes[i] != b'='
            && bytes[i] != b'>'
            && bytes[i] != b'/'
            && bytes[i] != b'<'
        {
            i += 1;
        }
        if i == attr_start {
            if i < len && bytes[i] == b'<' {
                return TagParseOutcome::MalformedAdvance(i);
            }
            i += 1;
            continue;
        }
        let attr_end = i;

        while i < scan_limit && bytes[i].is_ascii_whitespace() {
            i += 1;
        }

        let val_range = if i < scan_limit && bytes[i] == b'=' {
            i += 1;
            while i < scan_limit && bytes[i].is_ascii_whitespace() {
                i += 1;
            }
            if i >= len {
                return TagParseOutcome::Eof;
            }
            if i >= scan_limit {
                return TagParseOutcome::MalformedAdvance(i);
            }
            if bytes[i] == b'"' || bytes[i] == b'\'' {
                let quote = bytes[i];
                i += 1;
                let val_start = i;
                while i < scan_limit && bytes[i] != quote {
                    i += 1;
                }
                if i >= len {
                    return TagParseOutcome::Eof;
                }
                if i >= scan_limit {
                    return TagParseOutcome::MalformedAdvance(i);
                }
                let val_end = i;
                i += 1;
                Some((val_start, val_end))
            } else {
                let val_start = i;
                while i < scan_limit
                    && !bytes[i].is_ascii_whitespace()
                    && bytes[i] != b'>'
                    && bytes[i] != b'<'
                {
                    i += 1;
                }
                Some((val_start, i))
            }
        } else {
            None
        };

        if attrs.len() < 64
            && let Some(attr_name_slice) = html.get(attr_start..attr_end)
        {
            let attr_val = val_range
                .and_then(|(vs, ve)| html.get(vs..ve))
                .map(str::to_string)
                .unwrap_or_default();
            attrs.push((attr_name_slice.to_ascii_lowercase(), attr_val));
        }
    }

    if i >= len {
        TagParseOutcome::Eof
    } else {
        TagParseOutcome::MalformedAdvance(i)
    }
}

/// The address of the page's first `<base href>`, else of the page.
fn base_of(html: &str, page_url: &Url) -> Url {
    let mut from = 0;
    while let Some(at) = html[from..].find('<').map(|at| from + at) {
        // What a comment or a script writes is no element of the page.
        if html[at..].starts_with("<!--") {
            let Some(end) = html[at + 4..].find("-->") else {
                break;
            };
            from = at + 4 + end + 3;
            continue;
        }
        match parse_html_tag(html, at) {
            TagParseOutcome::Parsed(tag, next) => {
                from = next;
                if tag.is_closing {
                    continue;
                }
                match tag.name.as_str() {
                    "base" => {
                        if let Some(href) = tag.attr("href")
                            && let Ok(base) = page_url.join(decode_basic_entities(href).trim())
                        {
                            return base;
                        }
                    }
                    "script" | "style" | "textarea" | "title" if !tag.is_self_closing => {
                        from = consume_raw_element_body(html, next, &tag.name).1;
                    }
                    _ => {}
                }
            }
            TagParseOutcome::MalformedAdvance(next) => from = next,
            TagParseOutcome::Eof => break,
        }
    }
    page_url.clone()
}

const MAX_BUTTON_WORDS_BYTES: usize = 8 * 1024;

/// A button's inside: up to its end tag, or to the next button or the end of the form when it has
/// none, so that a page of unclosed buttons is read once and not once for each of them.
fn button_words(html: &str, start: usize) -> &str {
    let rest = &html[start..];
    let bytes = rest.as_bytes();
    let mut cap = bytes.len().min(MAX_BUTTON_WORDS_BYTES);
    while !rest.is_char_boundary(cap) {
        cap -= 1;
    }
    let ends = [b"</button".as_slice(), b"<button", b"</form"];
    let end = (0..cap).find(|&at| {
        bytes[at] == b'<'
            && ends.iter().any(|tag| {
                bytes[at..]
                    .get(..tag.len())
                    .is_some_and(|here| here.eq_ignore_ascii_case(tag))
            })
    });
    &rest[..end.unwrap_or(cap)]
}

fn consume_raw_element_body<'a>(html: &'a str, start: usize, tag_name: &str) -> (&'a str, usize) {
    let close_needle = format!("</{tag_name}");
    let bytes = html.as_bytes();
    let needle_bytes = close_needle.as_bytes();
    let mut i = start;

    while i + needle_bytes.len() <= bytes.len() {
        if bytes[i] == b'<'
            && bytes[i + 1] == b'/'
            && bytes[i..i + needle_bytes.len()].eq_ignore_ascii_case(needle_bytes)
        {
            let after_name = i + needle_bytes.len();
            if after_name < bytes.len()
                && (bytes[after_name] == b'>' || bytes[after_name].is_ascii_whitespace())
                && let Some(gt_rel) = html[after_name..].find('>')
            {
                return (&html[start..i], after_name + gt_rel + 1);
            }
        }
        i += 1;
    }

    (&html[start..], html.len())
}

fn is_tag_hidden(tag: &ParsedTag) -> bool {
    if tag.has_attr("hidden") {
        return true;
    }
    if tag
        .attr("aria-hidden")
        .is_some_and(|v| v.trim().eq_ignore_ascii_case("true"))
    {
        return true;
    }
    if tag.name == "input"
        && tag
            .attr("type")
            .is_some_and(|v| v.trim().eq_ignore_ascii_case("hidden"))
    {
        return true;
    }
    if let Some(style) = tag.attr("style") {
        let compact: String = style
            .chars()
            .filter(|c| !c.is_ascii_whitespace())
            .collect::<String>()
            .to_ascii_lowercase();
        if compact.contains("display:none") || compact.contains("visibility:hidden") {
            return true;
        }
    }
    false
}

fn is_void_html_tag(name: &str) -> bool {
    matches!(
        name,
        "area"
            | "base"
            | "br"
            | "col"
            | "embed"
            | "hr"
            | "img"
            | "input"
            | "link"
            | "meta"
            | "param"
            | "source"
            | "track"
            | "wbr"
    )
}

fn looks_like_hidden_link_value(val: &str) -> bool {
    if val.len() < 2 || val.len() > 256 || val.bytes().any(|b| b <= 0x20 || b == 0x7f) {
        return false;
    }
    val.starts_with("http://")
        || val.starts_with("https://")
        || (val.starts_with('/') && !val.starts_with("//"))
        || val.starts_with("./")
        || val.starts_with("../")
}

fn record_candidate_ref(
    raw_ref: &str,
    base_url: &Url,
    is_hidden: bool,
    cfg: &CrawlConfig,
    out: &mut HtmlExtraction,
    seen_links: &mut HashSet<String>,
    seen_routes: &mut BTreeSet<String>,
) {
    let decoded = decode_basic_entities(raw_ref.trim());
    if decoded.is_empty() {
        return;
    }

    if let Some(frag) = decoded.strip_prefix('#') {
        if cfg.extract_fragment_routes
            && frag.starts_with('/')
            && seen_routes.len() < MAX_EXTRACTED_ITEMS_PER_PAGE
        {
            seen_routes.insert(format!("#{frag}"));
        }
        return;
    }

    let lower = decoded.to_ascii_lowercase();
    if lower.starts_with("javascript:")
        || lower.starts_with("mailto:")
        || lower.starts_with("tel:")
        || lower.starts_with("data:")
        || lower.starts_with("blob:")
        || lower.starts_with("about:")
    {
        return;
    }

    let Ok(mut resolved) = base_url.join(&decoded) else {
        return;
    };
    if !is_http_scheme(resolved.scheme()) {
        return;
    }

    if cfg.extract_fragment_routes
        && let Some(frag) = resolved.fragment()
        && frag.starts_with('/')
        && seen_routes.len() < MAX_EXTRACTED_ITEMS_PER_PAGE
    {
        seen_routes.insert(format!("#{frag}"));
    }

    resolved.set_fragment(None);
    let canonical = resolved.to_string();
    if seen_links.contains(&canonical) {
        return;
    }

    if is_hidden {
        if out.hidden_links_count >= cfg.max_hidden_links {
            out.truncated = true;
            return;
        }
        out.hidden_links_count += 1;
    }

    if out.links.len() >= MAX_EXTRACTED_ITEMS_PER_PAGE {
        out.truncated = true;
        return;
    }
    seen_links.insert(canonical);
    out.links.push(resolved);
}

fn decode_basic_entities(input: &str) -> String {
    input
        .replace("&amp;", "&")
        .replace("&lt;", "<")
        .replace("&gt;", ">")
        .replace("&quot;", "\"")
        .replace("&#39;", "'")
        .replace("&apos;", "'")
        .replace("&#x2F;", "/")
        .replace("&#x2f;", "/")
        .replace("&#47;", "/")
}

// ============================================================================
// Pure Bounded SPA Fragment Route & JS Endpoint Harvesters
// ============================================================================

/// Extract deduplicated SPA `#/...` fragment routes from HTML or JavaScript text.
#[must_use]
pub fn extract_fragment_routes(text: &str, max_routes: usize) -> Vec<String> {
    let cap = max_routes.min(MAX_EXTRACTED_ITEMS_PER_PAGE);
    let mut routes = BTreeSet::new();
    let bytes = text.as_bytes();
    let mut i = 0usize;

    let mut next_closing_brace: Option<usize> = Some(0);
    let mut brace_scan_initialized = false;

    while i + 2 <= bytes.len() {
        if bytes[i] == b'#' && bytes[i + 1] == b'/' {
            let start = i;
            i += 2;
            while i < bytes.len() && is_route_char(bytes[i]) {
                // Normalize JS template interpolation `${...}` inside template literals
                if bytes[i] == b'$' && i + 1 < bytes.len() && bytes[i + 1] == b'{' {
                    let search_start = i + 2;
                    if let Some(pos) = next_closing_brace
                        && (!brace_scan_initialized || pos < search_start)
                    {
                        brace_scan_initialized = true;
                        next_closing_brace = text
                            .get(search_start..)
                            .and_then(|s| s.find('}'))
                            .map(|rel| search_start + rel);
                    }
                    if let Some(end_pos) = next_closing_brace
                        && end_pos >= search_start
                        && end_pos - search_start <= 256
                    {
                        i = end_pos + 1;
                        continue;
                    }
                    break;
                }
                i += 1;
            }
            let raw_route = &text[start..i];
            let normalized = normalize_template_exprs(raw_route);
            if normalized.len() >= 2 && normalized.len() <= 256 {
                routes.insert(normalized);
                if routes.len() >= cap {
                    break;
                }
            }
        } else {
            i += 1;
        }
    }

    routes.into_iter().collect()
}

fn is_route_char(b: u8) -> bool {
    b.is_ascii_alphanumeric()
        || matches!(
            b,
            b'/' | b'-' | b'_' | b'.' | b':' | b'?' | b'=' | b'&' | b'%' | b'~' | b'$'
        )
}

/// Extract deduplicated API/fetch endpoint paths from JavaScript source text.
///
/// Captures:
/// - Arguments to `fetch(...)`, `axios.*(...)`, `XMLHttpRequest.open(..., url)`,
///   `new WebSocket(...)`, and `new EventSource(...)`
/// - String literals matching common API path prefixes (`/api/...`, `/v1/...`, `/v2/...`,
///   `/v3/...`, `/graphql`, `/rest/...`, `/rpc/...`, `/auth/...`, `/oauth/...`, `/admin/...`,
///   `/internal/...`, `/webhook...`)
#[must_use]
pub fn extract_js_endpoints(js: &str, max_endpoints: usize) -> Vec<String> {
    let cap = max_endpoints.min(MAX_EXTRACTED_ITEMS_PER_PAGE);
    let mut endpoints = BTreeSet::new();

    for token in scan_js_strings(js) {
        let normalized = normalize_template_exprs(&token.value);
        let trimmed = normalized.trim();
        // `${this.hostServer}/rest/...`: a leading expression is the API base URL.
        let trimmed = trimmed
            .strip_prefix("{param}")
            .filter(|rest| rest.starts_with('/') && !rest.starts_with("//"))
            .unwrap_or(trimmed);
        if !is_plausible_endpoint_path(trimmed) {
            continue;
        }
        let is_call_arg = is_endpoint_call_prefix(&token.prefix_context);
        if is_call_arg || is_known_api_path(trimmed) {
            endpoints.insert(trimmed.to_string());
            if endpoints.len() >= cap {
                break;
            }
        }
    }

    endpoints.into_iter().collect()
}

struct JsStringToken {
    value: String,
    prefix_context: String,
}

/// String literals of `js` with the code just before each. Template literals may span lines and
/// nest `${...}` expressions, and regex literals are skipped, so a quote inside either does not
/// flip the scanner into reading code as strings for the rest of a minified bundle.
fn scan_js_strings(js: &str) -> Vec<JsStringToken> {
    let mut out = Vec::new();
    let bytes = js.as_bytes();
    let len = bytes.len();
    let mut i = 0usize;
    // Last significant byte outside strings and comments; tells a regex from a division.
    let mut prev = 0u8;

    while i < len {
        // Skip single-line comments `// ...`
        if bytes[i] == b'/' && i + 1 < len && bytes[i + 1] == b'/' {
            i += 2;
            while i < len && bytes[i] != b'\n' {
                i += 1;
            }
            continue;
        }
        // Skip block comments `/* ... */`
        if bytes[i] == b'/' && i + 1 < len && bytes[i + 1] == b'*' {
            i += 2;
            while i + 1 < len && !(bytes[i] == b'*' && bytes[i + 1] == b'/') {
                i += 1;
            }
            i = (i + 2).min(len);
            continue;
        }
        if bytes[i] == b'/' && regex_may_start_after(prev) {
            i = skip_regex_literal(bytes, i);
            prev = b'/';
            continue;
        }

        if matches!(bytes[i], b'"' | b'\'' | b'`') {
            let quote = bytes[i];
            let ctx_start = i.saturating_sub(48);
            let ctx_start = adjust_char_boundary(js, ctx_start);
            let prefix_context = js[ctx_start..i].to_string();

            i += 1;
            let mut val = String::new();
            while i < len {
                let b = bytes[i];
                if b == b'\\' {
                    let Some(escaped_ch) = js.get(i + 1..).and_then(|s| s.chars().next()) else {
                        i = len;
                        break;
                    };
                    match escaped_ch {
                        '/' | '"' | '\'' | '`' | '\\' if val.len() < 512 => val.push(escaped_ch),
                        _ => {}
                    }
                    i += 1 + escaped_ch.len_utf8();
                    continue;
                }
                if b == quote {
                    i += 1;
                    break;
                }
                if quote == b'`' && b == b'$' && bytes.get(i + 1) == Some(&b'{') {
                    let end = skip_template_expr(bytes, i + 2, 0);
                    if val.len() + (end - i) <= 512 {
                        val.push_str(&js[i..end]);
                    }
                    i = end;
                    continue;
                }
                if quote != b'`' && (b == b'\n' || b == b'\r') {
                    break;
                }
                let Some(ch) = js.get(i..).and_then(|s| s.chars().next()) else {
                    break;
                };
                if val.len() < 512 {
                    val.push(ch);
                }
                i += ch.len_utf8();
            }

            if !val.is_empty() {
                out.push(JsStringToken {
                    value: val,
                    prefix_context,
                });
            }
            prev = quote;
            continue;
        }

        if !bytes[i].is_ascii_whitespace() {
            prev = bytes[i];
        }
        i += 1;
    }

    out
}

/// Nesting depth past which template expressions are no longer followed (hostile input).
const MAX_TEMPLATE_NESTING: usize = 32;

/// Whether a `/` after the significant byte `prev` opens a regex literal rather than dividing.
fn regex_may_start_after(prev: u8) -> bool {
    prev == 0 || b"(,=:[!&|?{};+-*%<>~^".contains(&prev)
}

/// Index just past the regex literal whose opening `/` is at `start` (or the end of its line).
fn skip_regex_literal(bytes: &[u8], start: usize) -> usize {
    let mut i = start + 1;
    let mut in_class = false;
    while i < bytes.len() {
        match bytes[i] {
            b'\\' => i += 1,
            b'[' => in_class = true,
            b']' => in_class = false,
            b'/' if !in_class => return i + 1,
            b'\n' | b'\r' => return i,
            _ => {}
        }
        i += 1;
    }
    bytes.len()
}

/// Index just past the `}` closing the template expression whose body starts at `start`.
fn skip_template_expr(bytes: &[u8], start: usize, nesting: usize) -> usize {
    let mut depth = 1usize;
    let mut i = start;
    while i < bytes.len() {
        match bytes[i] {
            b'{' => depth += 1,
            b'}' => {
                depth -= 1;
                if depth == 0 {
                    return i + 1;
                }
            }
            quote @ (b'"' | b'\'' | b'`') => {
                i = skip_js_quoted(bytes, i, quote, nesting + 1);
                continue;
            }
            _ => {}
        }
        i += 1;
    }
    bytes.len()
}

/// Index just past the string literal opened by `quote` at `start`.
fn skip_js_quoted(bytes: &[u8], start: usize, quote: u8, nesting: usize) -> usize {
    let mut i = start + 1;
    while i < bytes.len() {
        match bytes[i] {
            b'\\' => i += 1,
            b if b == quote => return i + 1,
            b'$' if quote == b'`'
                && nesting < MAX_TEMPLATE_NESTING
                && bytes.get(i + 1) == Some(&b'{') =>
            {
                i = skip_template_expr(bytes, i + 2, nesting);
                continue;
            }
            b'\n' | b'\r' if quote != b'`' => return i,
            _ => {}
        }
        i += 1;
    }
    bytes.len()
}

fn adjust_char_boundary(s: &str, mut idx: usize) -> usize {
    while idx < s.len() && !s.is_char_boundary(idx) {
        idx += 1;
    }
    idx
}

fn is_endpoint_call_prefix(prefix: &str) -> bool {
    let compact: String = prefix
        .chars()
        .filter(|c| !c.is_ascii_whitespace())
        .collect::<String>()
        .to_ascii_lowercase();

    compact.ends_with("fetch(")
        || compact.ends_with("axios(")
        || compact.ends_with("axios.get(")
        || compact.ends_with("axios.post(")
        || compact.ends_with("axios.put(")
        || compact.ends_with("axios.delete(")
        || compact.ends_with("axios.patch(")
        || compact.ends_with("axios.head(")
        || compact.ends_with("axios.options(")
        || compact.ends_with("websocket(")
        || compact.ends_with("eventsource(")
        || (compact.contains(".open(") && compact.ends_with(','))
}

fn is_known_api_path(s: &str) -> bool {
    let lower = s.to_ascii_lowercase();
    let prefixes = [
        "/api/",
        "/api?",
        "/v1/",
        "/v2/",
        "/v3/",
        "/v4/",
        "/graphql",
        "/rest/",
        "/rpc/",
        "/auth/",
        "/oauth/",
        "/admin/",
        "/internal/",
        "/webhook",
        "/ws/",
    ];
    lower == "/api" || prefixes.iter().any(|p| lower.starts_with(p))
}

fn is_plausible_endpoint_path(s: &str) -> bool {
    if s.len() < 2 || s.len() > 256 {
        return false;
    }
    if s.bytes()
        .any(|b| b <= 0x20 || b == 0x7f || matches!(b, b'<' | b'>' | b'"' | b'\''))
    {
        return false;
    }
    if s.starts_with("//") {
        return false;
    }
    s.starts_with('/') || s.starts_with("http://") || s.starts_with("https://")
}

fn normalize_template_exprs(raw: &str) -> String {
    if !raw.contains("${") {
        return raw.to_string();
    }
    let mut out = String::with_capacity(raw.len());
    let mut rest = raw;
    while let Some(pos) = rest.find("${") {
        out.push_str(&rest[..pos]);
        let after = &rest[pos + 2..];
        if let Some(end) = after.find('}') {
            out.push_str("{param}");
            rest = &after[end + 1..];
        } else {
            out.push_str(&rest[pos..]);
            rest = "";
            break;
        }
    }
    out.push_str(rest);
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn robots_parser_enforces_longest_match_and_extracts_sitemaps() -> Result<(), url::ParseError> {
        let base = Url::parse("http://127.0.0.1:8080/robots.txt")?;
        let body = "\
            # Comment line\n\
            User-agent: *\n\
            Disallow: /private-admin\n\
            Allow: /private-admin/public-health\n\
            Disallow: /secret/*.json$\n\
            Sitemap: /sitemap.xml\n\
            Sitemap: http://127.0.0.1:8080/sitemap-extra.xml\n\
        ";
        let rules = parse_robots_txt(body, &base);
        assert!(!rules.is_allowed("/private-admin"));
        assert!(!rules.is_allowed("/private-admin/users"));
        assert!(rules.is_allowed("/private-admin/public-health"));
        assert!(!rules.is_allowed("/secret/config.json"));
        assert!(rules.is_allowed("/secret/config.json/more"));
        assert!(rules.is_allowed("/about"));
        assert_eq!(
            rules.sitemaps(),
            &[
                "http://127.0.0.1:8080/sitemap.xml".to_string(),
                "http://127.0.0.1:8080/sitemap-extra.xml".to_string(),
            ]
        );
        Ok(())
    }

    #[test]
    fn html_extractor_caps_hidden_links_and_extracts_forms_routes_and_inline_js()
    -> Result<(), url::ParseError> {
        let base = Url::parse("http://127.0.0.1:8080/")?;
        let html = r##"
            <!doctype html>
            <html>
              <head>
                <link rel="stylesheet" href="/app.css">
                <script src="/app.js"></script>
              </head>
              <body>
                <!-- <a href="/commented-out">skip</a> -->
                <a href="/about">About</a>
                <a href="#/settings/keys">Keys</a>
                <iframe src="/embed/status"></iframe>
                <form action="/login" method="post">
                  <input type="email" name="email">
                  <input type="hidden" name="csrf" value="/hidden-from-input">
                  <select name="role"><option>user</option></select>
                  <textarea name="bio"></textarea>
                </form>
                <div style="display: none">
                  <a href="/hidden-1">h1</a>
                  <a href="/hidden-2">h2</a>
                  <a href="/hidden-3">h3</a>
                </div>
                <script>
                  // don't break on apostrophe in comment
                  router.push("#/admin/audit");
                  fetch("/api/v1/inline-check");
                  const gql = "/graphql";
                </script>
              </body>
            </html>
        "##;
        let cfg = CrawlConfig {
            max_hidden_links: 2,
            ..CrawlConfig::default()
        };
        let extracted = extract_html_surface(html, &base, &cfg);
        assert!(extracted.truncated);
        assert_eq!(extracted.hidden_links_count, 2);
        let link_strs: Vec<String> = extracted.links.iter().map(Url::to_string).collect();
        assert!(link_strs.contains(&"http://127.0.0.1:8080/about".to_string()));
        assert!(link_strs.contains(&"http://127.0.0.1:8080/app.css".to_string()));
        assert!(link_strs.contains(&"http://127.0.0.1:8080/app.js".to_string()));
        assert!(link_strs.contains(&"http://127.0.0.1:8080/embed/status".to_string()));
        assert!(!link_strs.iter().any(|u| u.contains("commented-out")));
        // Hidden cap of 2 allows /hidden-from-input and /hidden-1, dropping /hidden-2 & /hidden-3
        assert!(link_strs.contains(&"http://127.0.0.1:8080/hidden-from-input".to_string()));
        assert!(link_strs.contains(&"http://127.0.0.1:8080/hidden-1".to_string()));
        assert!(!link_strs.contains(&"http://127.0.0.1:8080/hidden-2".to_string()));

        assert_eq!(extracted.forms.len(), 1);
        assert_eq!(
            extracted.forms[0],
            DiscoveredForm {
                action_url: "http://127.0.0.1:8080/login".to_string(),
                method: "POST".to_string(),
                values: vec![
                    ("csrf".to_string(), "/hidden-from-input".to_string()),
                    ("role".to_string(), "user".to_string()),
                ],
                destroys: false,
                field_names: vec![
                    "email".to_string(),
                    "csrf".to_string(),
                    "role".to_string(),
                    "bio".to_string(),
                ],
            }
        );
        assert!(
            extracted
                .fragment_routes
                .contains(&"#/settings/keys".to_string())
        );
        assert!(
            extracted
                .fragment_routes
                .contains(&"#/admin/audit".to_string())
        );
        assert!(
            extracted
                .js_endpoints
                .contains(&"/api/v1/inline-check".to_string())
        );
        assert!(extracted.js_endpoints.contains(&"/graphql".to_string()));
        Ok(())
    }

    #[test]
    fn js_endpoint_harvester_handles_fetch_axios_templates_and_comments() {
        let js = r#"
            /* comment with fetch("/api/should-not-match") */
            // another comment with 'unclosed quote and "/api/nope"
            fetch("/api/v1/orders");
            axios.post(`/v2/items/${itemId}/approve`);
            const url = "/graphql";
            xhr.open("GET", "/custom/healthz");
        "#;
        let eps = extract_js_endpoints(js, 64);
        assert!(eps.contains(&"/api/v1/orders".to_string()));
        assert!(eps.contains(&"/v2/items/{param}/approve".to_string()));
        assert!(eps.contains(&"/graphql".to_string()));
        assert!(eps.contains(&"/custom/healthz".to_string()));
        assert!(!eps.contains(&"/api/should-not-match".to_string()));
        assert!(!eps.contains(&"/api/nope".to_string()));
    }

    #[test]
    fn js_endpoint_harvester_survives_multiline_templates_and_regex_quotes() {
        // Shapes from a minified Angular bundle: component CSS in a multi-line template, a regex
        // literal holding quotes and backticks, nested template expressions, then API paths.
        let js = "styles:[`.a {\n  color: red;\n}`],v=/^[a-z'`{]+$/.test(x),\
            t=`${a?`x${\"}\"}`:'y'}`;host=this.hostServer+`/api/Products`;\
            search(e){return this.http.get(`${this.hostServer}/rest/products/search?q=${e}`)}\
            n=a/2,m='/api/Quantitys';";
        let eps = extract_js_endpoints(js, 64);
        assert!(eps.contains(&"/api/Products".to_string()), "{eps:?}");
        assert!(eps.contains(&"/api/Quantitys".to_string()), "{eps:?}");
        assert!(
            eps.iter().any(|e| e.contains("/rest/products/search")),
            "{eps:?}"
        );
    }

    #[tokio::test]
    async fn live_loopback_crawler_enforces_path_scope_on_seeds_links_and_redirects()
    -> Result<(), Box<dyn std::error::Error>> {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        use tokio::net::TcpListener;

        let hit_paths: Arc<Mutex<Vec<String>>> = Arc::new(Mutex::new(Vec::new()));
        let hits_clone = Arc::clone(&hit_paths);
        let listener = TcpListener::bind("127.0.0.1:0").await?;
        let addr = listener.local_addr()?;

        let server = tokio::spawn(async move {
            while let Ok((mut sock, _)) = listener.accept().await {
                let hits = Arc::clone(&hits_clone);
                tokio::spawn(async move {
                    let mut buf = [0_u8; 4096];
                    if let Ok(n) = sock.read(&mut buf).await
                        && n > 0
                    {
                        let req_str = String::from_utf8_lossy(&buf[..n]);
                        let req_path = req_str
                            .lines()
                            .next()
                            .and_then(|l| l.split_whitespace().nth(1))
                            .unwrap_or("")
                            .to_string();
                        hits.lock()
                            .unwrap_or_else(std::sync::PoisonError::into_inner)
                            .push(req_path.clone());

                        let resp = match req_path.as_str() {
                            "/api/v1/users" => {
                                let body = concat!(
                                    "<html><body>",
                                    "<a href=\"/api/v1/items\">items</a>",
                                    "<a href=\"/api/v1/%2e%2e/admin\">trav1</a>",
                                    "<a href=\"/api/v1/%252e%252e/admin\">trav2</a>",
                                    "<a href=\"/api/v1/..%2fadmin\">trav3</a>",
                                    "<a href=\"/api/v10/users\">seg</a>",
                                    "<a href=\"/api/v1/SECRET/keys\">case-deny</a>",
                                    "<a href=\"/api/v1/redir\">redir</a>",
                                    "</body></html>"
                                );
                                format!(
                                    "HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                                    body.len()
                                )
                            }
                            "/api/v1/items" => {
                                "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok"
                                    .to_string()
                            }
                            "/api/v1/redir" => {
                                "HTTP/1.1 302 Found\r\nLocation: /api/v1/%2e%2e/admin\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                                    .to_string()
                            }
                            _ => {
                                "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: 7\r\nConnection: close\r\n\r\nreached"
                                    .to_string()
                            }
                        };
                        let _ = sock.write_all(resp.as_bytes()).await;
                    }
                });
            }
        });

        let policy = ScopePolicy::new(vec![addr.to_string()], vec![], true).with_path_rules(
            vec!["/api/v1".to_string()],
            vec!["/api/v1/secret".to_string()],
        );
        let crawler = Crawler::new(policy, CrawlConfig::default());
        let report = crawler
            .crawl(
                [
                    format!("http://{addr}/api/v1/users"),
                    format!("http://{addr}/api/v1/%2e%2e/admin"),
                    format!("http://{addr}/api/v1/%252e%252e/admin"),
                ],
                &Upstream::direct(),
            )
            .await?;

        server.abort();

        assert!(
            report
                .discovered_urls
                .contains(&format!("http://{addr}/api/v1/users"))
        );
        assert!(
            report
                .discovered_urls
                .contains(&format!("http://{addr}/api/v1/items"))
        );
        assert!(report.skipped_out_of_scope >= 4);

        let recorded = hit_paths
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone();
        assert!(recorded.contains(&"/api/v1/users".to_string()));
        assert!(recorded.contains(&"/api/v1/items".to_string()));
        assert!(recorded.contains(&"/api/v1/redir".to_string()));
        for path in &recorded {
            assert!(
                !path.to_ascii_lowercase().contains("admin")
                    && !path.to_ascii_lowercase().contains("secret")
                    && !path.starts_with("/api/v10")
                    && path != "/robots.txt"
                    && path != "/sitemap.xml",
                "out-of-scope path unexpectedly hit loopback server: `{path}` (all hits: {recorded:?})"
            );
        }
        Ok(())
    }
}

#[cfg(test)]
mod button_tests {
    use super::button_words;

    #[test]
    fn an_unclosed_button_ends_where_the_next_one_or_the_form_does() {
        assert_eq!(button_words("one<button>two", 0), "one");
        assert_eq!(button_words("one</FORM>two", 0), "one");
        assert_eq!(
            button_words("<img alt=x>go</button>rest", 0),
            "<img alt=x>go"
        );
        assert!(button_words(&"é".repeat(10_000), 0).len() <= super::MAX_BUTTON_WORDS_BYTES);
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod base_tests {
    use super::base_of;
    use url::Url;

    #[test]
    fn a_base_element_moves_what_relative_addresses_are_relative_to() {
        let page = Url::parse("http://t.test/a/page").unwrap();
        let base = base_of(r#"<head><base href="/">"#, &page);
        assert_eq!(base.as_str(), "http://t.test/");
        assert_eq!(base_of("<p>no base</p>", &page), page);
        let hidden = r#"<!-- <base href="/c/"> --><script>"<base href='/s/'>"</script>"#;
        assert_eq!(base_of(hidden, &page), page);
    }
}
