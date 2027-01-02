//! The new-scan page: one scrolling form in four sections (Target, What to check, Limits,
//! Review) for every scan type, with presets, Fill from scope, the latest History
//! exchanges, the Collaborator probe switch and live validation.

use proxy::active::{ActiveAuditConfig, CheckId};
use proxy::audit_config::{AuditStrategy, RelocationPlace, validate_custom_header_name};
use proxy::browser::BrowserCrawlConfig;
use proxy::calibrate::AnswerFilter;
use proxy::desync::DesyncOptions;
use proxy::discovery::{DiscoveryConfig, MAX_DISCOVERY_REQUESTS, only_reads};
use proxy::param_miner::ParamMinerConfig;
use weft::kit::Tone;
use weft::{Align, Cx, El, col, row};

use super::ai_app::{self, AiForm};
use super::guess_form::{FilterText, METHODS, Words, filter_fields, method_row, words_rows};
use super::guess_results;
use super::model::{
    ApiOptions, CHECK_GROUPS, CrawlLimits, LIGHT_CHECKS, STRATEGIES, ScanKind, ScanTaskSpec,
    check_about_key, check_key, parse_csv_list, parse_extensions, parse_header_lines, parse_lines,
    parse_seeds, parse_traffic_ids, strategy_help_key, validate_spec,
};
use crate::App;
use crate::panes::api_file;
use crate::panes::authz::{SignsIn, login_of};
use crate::panes::sessions::login_words;
use proxy::LoginState;
use ui::{self, FadeScroll, Kind, Size, Tokens, form, space, text as role};

/// Editable state backing the New Scan Wizard form.
#[derive(Clone, Debug)]
pub struct WizardState {
    pub name: String,
    pub kind: ScanKind,
    pub kind_open: bool,
    /// The account to send as; kept while a kind that has none is chosen.
    pub account: Option<String>,
    pub account_open: bool,
    /// The accounts a login signs in, as Authorization reads them.
    pub(crate) accounts: Vec<SignsIn>,
    pub seeds_text: String,
    pub traffic_ids_text: String,
    // Crawl options
    pub crawl_max_depth: String,
    pub crawl_max_pages: String,
    pub crawl_timeout_ms: String,
    pub crawl_respect_robots: bool,
    // Browser crawl options
    pub browser_max_pages: String,
    pub browser_max_depth: String,
    pub browser_page_timeout_ms: String,
    pub browser_click_elements: bool,
    pub browser_dom_hooks: bool,
    // Discovery options
    /// The method names are guessed with, a place in [`METHODS`].
    pub method: usize,
    pub method_open: bool,
    /// The virtual hosts to guess, `FUZZ` where a name goes.
    pub host_pattern: String,
    pub path_words: Words,
    pub host_words: Words,
    pub param_words: Words,
    /// The filter over the answers to guessed names.
    pub filter: FilterText,
    pub discovery_extensions_text: String,
    pub discovery_max_depth: String,
    pub discovery_max_requests: String,
    pub discovery_concurrency: String,
    // API scan options
    pub api_spec_text: String,
    pub api_base_url: String,
    pub api_headers_text: String,
    pub api_include_unsafe: bool,
    pub api_probe_cors: bool,
    pub api_probe_graphql: bool,
    pub api_active_audit: bool,
    // Desync options
    pub desync_timeout_ms: String,
    pub desync_cl_te: bool,
    pub desync_te_cl: bool,
    pub desync_cl_0: bool,
    // Param discovery options
    pub param_query: bool,
    pub param_headers: bool,
    pub param_body: bool,
    pub param_extra_words_text: String,
    pub param_batch_size: String,
    pub param_max_requests: String,
    /// AI app options
    pub ai: AiForm,
    // Active audit options
    pub audit_strategy: AuditStrategy,
    pub strategy_open: bool,
    pub audit_checks: Vec<CheckId>,
    pub audit_max_requests: String,
    pub audit_time_delay_secs: String,
    pub audit_headers_text: String,
    pub audit_max_repeats: String,
    pub relocate_query: bool,
    pub relocate_form: bool,
    pub relocate_json: bool,
    pub relocate_headers_text: String,
    pub use_oast: bool,
    // Live OAST status hint (fetched when wizard opens)
    pub oast_http_base: Option<String>,
    /// The callback server new payloads name.
    pub oast_server: Option<String>,
    pub oast_dns_zone: Option<String>,
}

impl Default for WizardState {
    fn default() -> Self {
        let base = ScanTaskSpec::default_for(ScanKind::CrawlAndAudit);
        Self {
            name: String::new(),
            kind: base.kind,
            kind_open: false,
            account: None,
            account_open: false,
            accounts: Vec::new(),
            seeds_text: String::new(),
            traffic_ids_text: String::new(),
            crawl_max_depth: base.crawl.max_depth.to_string(),
            crawl_max_pages: base.crawl.max_pages.to_string(),
            crawl_timeout_ms: base.crawl.request_timeout_ms.to_string(),
            crawl_respect_robots: base.crawl.respect_robots_txt,
            browser_max_pages: base.browser.max_pages.to_string(),
            browser_max_depth: base.browser.max_depth.to_string(),
            browser_page_timeout_ms: base.browser.page_timeout_ms.to_string(),
            browser_click_elements: base.browser.click_elements,
            browser_dom_hooks: base.browser.dom_hooks,
            method: 0,
            method_open: false,
            host_pattern: String::new(),
            path_words: Words::default(),
            host_words: Words::default(),
            param_words: Words::default(),
            filter: FilterText::default(),
            discovery_extensions_text: String::new(),
            discovery_max_depth: base.discovery.max_depth.to_string(),
            discovery_max_requests: base.discovery.max_requests.to_string(),
            discovery_concurrency: base.discovery.concurrency.to_string(),
            api_spec_text: String::new(),
            api_base_url: String::new(),
            api_headers_text: String::new(),
            api_include_unsafe: base.api.include_unsafe_methods,
            api_probe_cors: base.api.probe_cors,
            api_probe_graphql: base.api.probe_graphql,
            api_active_audit: base.api.active_audit,
            desync_timeout_ms: base.desync.timeout_ms.to_string(),
            desync_cl_te: base.desync.probe_cl_te,
            desync_te_cl: base.desync.probe_te_cl,
            desync_cl_0: base.desync.probe_cl_0,
            param_query: base.params.query,
            param_headers: base.params.headers,
            param_body: base.params.body,
            param_extra_words_text: String::new(),
            param_batch_size: base.params.batch_size.to_string(),
            param_max_requests: base.params.max_requests.to_string(),
            ai: AiForm::default(),
            audit_strategy: base.audit.strategy,
            strategy_open: false,
            audit_checks: CheckId::ALL.to_vec(),
            audit_max_requests: base.audit.max_requests.to_string(),
            audit_time_delay_secs: base.audit.time_delay_secs.to_string(),
            audit_headers_text: base.audit.test_headers.join(", "),
            audit_max_repeats: base.audit.max_repeats.to_string(),
            relocate_query: false,
            relocate_form: false,
            relocate_json: false,
            relocate_headers_text: String::new(),
            use_oast: false,
            oast_http_base: None,
            oast_server: None,
            oast_dns_zone: None,
        }
    }
}

/// The number typed in the field named `label`. One that this kind of scan does not show keeps
/// its `default` when it cannot be read.
fn whole<T: std::str::FromStr>(
    shown: bool,
    label: &str,
    typed: &str,
    default: T,
) -> Result<T, String> {
    match typed.trim().parse() {
        Ok(number) => Ok(number),
        Err(_) if !shown => Ok(default),
        Err(_) => Err(crate::i18n::format(
            "scans.error.number",
            &[("field", &crate::i18n::text(label))],
        )),
    }
}

/// `entries` in quotes, as they were typed.
fn quoted(entries: &[String]) -> String {
    let entries: Vec<String> = entries.iter().map(|e| format!("\"{e}\"")).collect();
    entries.join(", ")
}

impl WizardState {
    /// The wordlist of the chosen scan type.
    pub fn words(&self) -> &Words {
        match self.kind {
            ScanKind::VirtualHosts => &self.host_words,
            ScanKind::ParamDiscovery => &self.param_words,
            _ => &self.path_words,
        }
    }

    pub fn words_mut(&mut self) -> &mut Words {
        match self.kind {
            ScanKind::VirtualHosts => &mut self.host_words,
            ScanKind::ParamDiscovery => &mut self.param_words,
            _ => &mut self.path_words,
        }
    }

    pub fn build_spec(&self) -> Result<ScanTaskSpec, String> {
        // An AI app test is about one request; what the other kinds were given is not its.
        let (seeds, requests, ai) = if self.kind == ScanKind::AiApp {
            let (request, config) = self.ai.build()?;
            (Vec::new(), vec![request], config)
        } else {
            let (seeds, _) = parse_seeds(&self.seeds_text);
            (seeds, Vec::new(), proxy::ai_probe::AiProbeConfig::default())
        };
        let (traffic_ids, _) = parse_traffic_ids(&self.traffic_ids_text);
        let api_headers = if self.kind == ScanKind::Api {
            parse_header_lines(&self.api_headers_text)?
        } else {
            domain::HeaderList::new()
        };

        let crawls = self.kind.uses_crawl();
        let crawl = CrawlLimits {
            max_depth: whole(crawls, "scans.wizard.crawl_depth", &self.crawl_max_depth, 5)?.min(20),
            max_pages: whole(crawls, "scans.wizard.pages", &self.crawl_max_pages, 200)?
                .clamp(1, 5_000),
            request_timeout_ms: whole(
                crawls,
                "scans.wizard.request_timeout",
                &self.crawl_timeout_ms,
                10_000,
            )?
            .clamp(500, 60_000),
            respect_robots_txt: self.crawl_respect_robots,
        };

        let browses = self.kind.uses_browser();
        let browser = BrowserCrawlConfig {
            max_pages: whole(browses, "scans.wizard.pages", &self.browser_max_pages, 50)?
                .clamp(1, 1_000),
            max_depth: whole(
                browses,
                "scans.wizard.crawl_depth",
                &self.browser_max_depth,
                3,
            )?
            .min(10),
            page_timeout_ms: whole(
                browses,
                "scans.wizard.page_timeout",
                &self.browser_page_timeout_ms,
                15_000,
            )?
            .clamp(1_000, 120_000),
            click_elements: self.browser_click_elements,
            dom_hooks: self.browser_dom_hooks,
        };

        let filter = if guess_results::shows(self.kind) {
            self.filter.parse()?
        } else {
            AnswerFilter::default()
        };
        let hosts = self.kind == ScanKind::VirtualHosts;
        let guesses = self.kind.guesses_names();
        let discovery = DiscoveryConfig {
            base_url: String::new(),
            hosts: hosts.then(|| self.host_pattern.trim().to_string()),
            method: METHODS
                .get(self.method)
                .copied()
                .unwrap_or(METHODS[0])
                .to_string(),
            confirmed: false,
            wordlist: self.words().source(self.kind).unwrap_or_default(),
            extensions: if hosts {
                Vec::new()
            } else {
                parse_extensions(&self.discovery_extensions_text)
            },
            filter: filter.clone(),
            max_depth: whole(
                self.asks_depth(),
                "scans.wizard.depth",
                &self.discovery_max_depth,
                1,
            )?
            .min(5),
            max_requests: whole(
                guesses,
                "scans.wizard.requests",
                &self.discovery_max_requests,
                5_000,
            )?
            .clamp(1, MAX_DISCOVERY_REQUESTS),
            concurrency: whole(
                guesses,
                "scans.wizard.concurrency",
                &self.discovery_concurrency,
                8,
            )?
            .clamp(1, 32),
        };

        let api = ApiOptions {
            spec: if self.kind == ScanKind::Api {
                self.api_spec_text.clone()
            } else {
                String::new()
            },
            base_url: self.api_base_url.trim().to_string(),
            headers: api_headers,
            include_unsafe_methods: self.api_include_unsafe,
            probe_cors: self.api_probe_cors,
            probe_graphql: self.api_probe_graphql,
            active_audit: self.api_active_audit,
        };

        let desync = DesyncOptions {
            timeout_ms: whole(
                self.kind == ScanKind::Desync,
                "scans.wizard.probe_timeout",
                &self.desync_timeout_ms,
                8_000,
            )?,
            probe_cl_te: self.desync_cl_te,
            probe_te_cl: self.desync_te_cl,
            probe_cl_0: self.desync_cl_0,
        };

        let mines = self.kind == ScanKind::ParamDiscovery;
        let params = ParamMinerConfig {
            query: self.param_query,
            headers: self.param_headers,
            body: self.param_body,
            wordlist: self.param_words.source(ScanKind::ParamDiscovery),
            extra_words: parse_lines(&self.param_extra_words_text),
            confirmed: false,
            filter,
            batch_size: whole(mines, "scans.wizard.batch", &self.param_batch_size, 48)?,
            max_requests: whole(
                mines,
                "scans.wizard.requests",
                &self.param_max_requests,
                3_000,
            )?,
        };

        if self.kind.uses_audit(self.api_active_audit) && self.audit_checks.is_empty() {
            return Err(crate::i18n::text("scans.error.check"));
        }
        // Empty `checks` in `ActiveAuditConfig` means "run all built-in checks".
        let checks = if self.audit_checks.len() == CheckId::ALL.len() {
            Vec::new()
        } else {
            self.audit_checks.clone()
        };
        let mut relocations: Vec<RelocationPlace> = [
            (self.relocate_query, RelocationPlace::Query),
            (self.relocate_form, RelocationPlace::Form),
            (self.relocate_json, RelocationPlace::Json),
        ]
        .into_iter()
        .filter_map(|(on, place)| on.then_some(place))
        .collect();
        if self.kind.uses_audit(self.api_active_audit) {
            for name in parse_csv_list(&self.relocate_headers_text) {
                validate_custom_header_name(&name).map_err(|_| {
                    crate::i18n::format("scans.error.move_header", &[("name", &name)])
                })?;
                relocations.push(RelocationPlace::Header(name));
            }
        }
        let audits = self.kind.uses_audit(self.api_active_audit);
        let audit = ActiveAuditConfig {
            strategy: self.audit_strategy,
            checks,
            test_headers: parse_csv_list(&self.audit_headers_text),
            oast_callback_base: None,
            oast_dns_zone: None,
            oast_server: None,
            custom_checks: Vec::new(),
            time_delay_secs: whole(
                audits,
                "scans.wizard.time_delay",
                &self.audit_time_delay_secs,
                5,
            )?
            .clamp(2, 20),
            max_requests: whole(
                audits,
                "scans.wizard.audit_requests",
                &self.audit_max_requests,
                5_000,
            )?
            .clamp(1, 50_000),
            relocations,
            max_repeats: whole(audits, "scans.wizard.repeats", &self.audit_max_repeats, 0)?,
            // Filled where the task runs, from what it crawls.
            form_requests: Vec::new(),
            // The task's account is put on the audit where it runs.
            account: None,
        };

        let spec = ScanTaskSpec {
            name: self.name.trim().to_string(),
            kind: self.kind,
            seeds,
            traffic_ids: if self.kind.is_request_based() {
                traffic_ids
            } else {
                Vec::new()
            },
            requests,
            response: None,
            crawl,
            audit,
            use_oast: self.use_oast,
            discovery,
            api,
            desync,
            browser,
            params,
            ai,
            account: self.account_sent(),
        };

        validate_spec(&spec)?;
        Ok(spec)
    }

    /// Whether the folders found are searched too. What a request that may change data finds is
    /// not gone into.
    fn asks_depth(&self) -> bool {
        self.kind == ScanKind::Discovery && METHODS.get(self.method).is_some_and(|m| only_reads(m))
    }

    /// The logins to choose from, each account once.
    fn account_logins(&self) -> Vec<&SignsIn> {
        let mut found: Vec<&SignsIn> = Vec::new();
        for login in &self.accounts {
            if !found
                .iter()
                .any(|held| held.rule.account.eq_ignore_ascii_case(&login.rule.account))
            {
                found.push(login);
            }
        }
        found
    }

    /// The account a scan of this kind is sent as.
    fn account_sent(&self) -> Option<String> {
        if !self.kind.takes_account() {
            return None;
        }
        let chosen = self.account.as_deref()?;
        login_of(&self.accounts, chosen).map(|login| login.rule.account.clone())
    }

    pub fn validation_error(&self) -> Option<String> {
        self.build_spec().err()
    }

    /// The presets this scan type offers: Passive only where a passive variant exists.
    pub fn presets(&self) -> &'static [Preset] {
        if passive_kind(self.kind).is_some() {
            &[Preset::Passive, Preset::Light, Preset::Full]
        } else if self.kind.uses_audit(false) {
            &[Preset::Light, Preset::Full]
        } else {
            &[]
        }
    }

    /// The preset the current choices match, if any.
    pub fn preset(&self) -> Option<Preset> {
        if self.presets().is_empty() {
            return None;
        }
        if !self.kind.uses_audit(self.api_active_audit) {
            return Some(Preset::Passive);
        }
        let only = |set: &[CheckId]| {
            self.audit_checks.len() == set.len()
                && set.iter().all(|c| self.audit_checks.contains(c))
        };
        match self.audit_strategy {
            AuditStrategy::Fast if only(&LIGHT_CHECKS) => Some(Preset::Light),
            AuditStrategy::Thorough if only(&CheckId::ALL) => Some(Preset::Full),
            _ => None,
        }
    }

    /// Set the scan type, intensity and checks `preset` stands for.
    pub fn apply_preset(&mut self, preset: Preset) {
        match preset {
            Preset::Passive => {
                if let Some(kind) = passive_kind(self.kind) {
                    self.kind = kind;
                }
                self.api_active_audit = false;
            }
            Preset::Light | Preset::Full => {
                self.kind = active_kind(self.kind);
                self.api_active_audit = true;
                if preset == Preset::Light {
                    self.audit_strategy = AuditStrategy::Fast;
                    self.audit_checks = LIGHT_CHECKS.to_vec();
                } else {
                    self.audit_strategy = AuditStrategy::Thorough;
                    self.audit_checks = CheckId::ALL.to_vec();
                }
            }
        }
    }
}

/// A scan profile: how much the scan sends.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Preset {
    /// Reads only: crawls and records, sends no attack payloads.
    Passive,
    /// Quick checks at the Fast intensity.
    Light,
    /// Every check at the Thorough intensity.
    Full,
}

impl Preset {
    pub const fn key(self) -> &'static str {
        match self {
            Preset::Passive => "scans.preset.passive",
            Preset::Light => "scans.preset.light",
            Preset::Full => "scans.preset.full",
        }
    }

    const fn help_key(self) -> &'static str {
        match self {
            Preset::Passive => "scans.preset.passive_help",
            Preset::Light => "scans.preset.light_help",
            Preset::Full => "scans.preset.full_help",
        }
    }
}

/// The passive variant of `kind`, when it has one.
const fn passive_kind(kind: ScanKind) -> Option<ScanKind> {
    match kind {
        ScanKind::Crawl | ScanKind::CrawlAndAudit => Some(ScanKind::Crawl),
        ScanKind::BrowserCrawl | ScanKind::BrowserCrawlAndAudit => Some(ScanKind::BrowserCrawl),
        ScanKind::Api => Some(ScanKind::Api),
        _ => None,
    }
}

/// The auditing variant of `kind`.
const fn active_kind(kind: ScanKind) -> ScanKind {
    match kind {
        ScanKind::Crawl => ScanKind::CrawlAndAudit,
        ScanKind::BrowserCrawl => ScanKind::BrowserCrawlAndAudit,
        other => other,
    }
}

/// What to know before a choice that can do harm.
fn caution(cx: &Cx, key: &str, words: &str) -> El<App> {
    let t = cx.theme();
    role::label(t, words)
        .key(key)
        .color(t.colors.warning)
        .w_full()
        .max_lines(3)
}

/// A number field of the Limits section.
fn num_field(
    cx: &Cx,
    key: &str,
    label: &str,
    value: &str,
    on_change: impl Fn(&mut App, String) + 'static,
) -> El<App> {
    ui::field(cx, key, label, value)
        .on_change(move |app: &mut App, _, v| on_change(app, v))
        .build(cx)
        .w(NUM_W)
}

/// A single on/off choice standing beside its row's words.
fn check(
    cx: &Cx,
    key: &str,
    label: &str,
    on: bool,
    on_change: impl Fn(&mut App, bool) + 'static,
) -> El<App> {
    ui::switch(key, label)
        .on(on)
        .hide_label()
        .on_change(move |app: &mut App, _, v| on_change(app, v))
        .build(cx)
}

/// The width of a number field.
pub(super) const NUM_W: f32 = 112.0;

pub fn fill_from_scope(app: &mut App) {
    let Some(host) = app.host.clone() else { return };
    app.spawn(host.scope_seed_urls(), |app, _, urls| {
        if urls.is_empty() {
            app.toast(Tone::Warning, app.text("scans.wizard.no_scope_hosts"));
            return;
        }
        app.scans.wizard.seeds_text = urls.join("\n");
        if app.scans.wizard.kind == ScanKind::Api
            && app.scans.wizard.api_base_url.is_empty()
            && let Some(first) = urls.first()
        {
            app.scans.wizard.api_base_url = first.trim_end_matches('/').to_string();
        }
        app.toast(
            Tone::Success,
            app.plural(
                "scans.wizard.loaded_seeds",
                urls.len() as f64,
                &[("count", &urls.len())],
            ),
        );
    });
}

fn load_recent_history(app: &mut App) {
    let Some(host) = app.host.clone() else { return };
    app.spawn(
        host.recent_in_scope_traffic_ids(10),
        |app, _, result| match result {
            Ok(ids) if ids.is_empty() => {
                app.toast(Tone::Warning, app.text("scans.wizard.no_history"));
            }
            Ok(ids) => {
                let count = ids.len();
                app.scans.wizard.traffic_ids_text = ids
                    .into_iter()
                    .map(|id| id.to_string())
                    .collect::<Vec<_>>()
                    .join(", ");
                app.toast(
                    Tone::Success,
                    app.format("scans.wizard.selected_history", &[("count", &count)]),
                );
            }
            Err(err) => app.toast(
                Tone::Danger,
                app.format("scans.wizard.history_failed", &[("error", &err)]),
            ),
        },
    );
}

/// Reads who can be sent as, and where each login stands.
pub fn refresh_accounts(app: &mut App) {
    let Some(host) = app.host.clone() else { return };
    app.spawn(host.load_signs_in(), |app, _, accounts| {
        let w = &mut app.scans.wizard;
        w.accounts = accounts;
        // A login that is gone takes the choice with it.
        if let Some(chosen) = &w.account
            && login_of(&w.accounts, chosen).is_none()
        {
            w.account = None;
        }
    });
}

/// Why `login`'s account cannot be used now, in the words Authorization uses.
fn unusable(cx: &Cx, login: &SignsIn) -> Option<String> {
    if login.rule.needs_check_page {
        return Some(cx.text("authz.identity.login_needs_page").to_string());
    }
    matches!(
        login.state,
        Some(LoginState::Stopped | LoginState::Waiting { .. } | LoginState::NeedsSecret)
    )
    .then(|| login_words(cx, login.state).0)
}

/// "Send as": shown for a kind that takes an account, once a login names one.
fn account_row(cx: &Cx, w: &WizardState) -> Option<El<App>> {
    if !w.kind.takes_account() {
        return None;
    }
    let logins = w.account_logins();
    if logins.is_empty() {
        return None;
    }
    let mut select = ui::select("scans-wizard-account", cx.text("scans.wizard.send_as"))
        .option(cx.text("scans.wizard.no_account"));
    for login in &logins {
        let name = login.rule.account.as_str();
        select = match unusable(cx, login) {
            Some(why) => select.unavailable(name, why),
            None => select.option(name),
        };
    }
    let names: Vec<String> = logins.iter().map(|l| l.rule.account.clone()).collect();
    let chosen = w.account.as_deref().and_then(|chosen| {
        names
            .iter()
            .position(|name| name.eq_ignore_ascii_case(chosen))
    });
    let select = select
        .selected(Some(chosen.map_or(0, |at| at + 1)))
        .open(w.account_open)
        .on_open(|app: &mut App, open| {
            app.scans.wizard.account_open = open;
            if open {
                refresh_accounts(app);
            }
        })
        .on_choose(move |app: &mut App, i| {
            app.scans.wizard.account = i.checked_sub(1).and_then(|at| names.get(at).cloned());
        })
        .build(cx);
    Some(form::inline(
        cx,
        "scans-wizard-account-row",
        cx.text("scans.wizard.send_as"),
        cx.text("scans.wizard.send_as_help"),
        select,
    ))
}

pub fn refresh_oast_status(app: &mut App) {
    let Some(host) = app.host.clone() else { return };
    app.scans.wizard.oast_server = host.callback_server.zone_for_new().map(|zone| zone.host);
    app.spawn(host.oast_status_summary(), |app, _, (http, dns)| {
        app.scans.wizard.oast_http_base = http;
        app.scans.wizard.oast_dns_zone = dns;
    });
}

/// The new-scan page: its sections in one centred column, the run bar at the foot of that
/// column, and the scans so far below the form.
pub fn view(app: &App, cx: &Cx, width: f32) -> El<App> {
    let tk = Tokens::of(cx.theme());
    let w = &app.scans.wizard;
    let problem = w.validation_error();
    // A row is as wide as the column, which is what the pane leaves up to its largest.
    let size = Size::of((width - 2.0 * tk.inset).min(form::COLUMN_W));

    let page = form::sections(
        "scans-wizard-sections",
        [
            target_section(cx, w, size),
            checks_section(cx, w, size, form::group_w(cx.theme(), width)),
            limits_section(cx, w, size),
            review_section(cx, w, size, problem.as_deref()),
        ],
    );
    let mut scroll = col()
        .w_full()
        .grow(1.0)
        .h(0.0)
        .fade_scroll_y(cx, "scans-wizard-scroll", ui::Surface::Island)
        .pad_xy(tk.inset, space::LG)
        .gap(space::XL)
        .child(form::column("scans-wizard-column", page));
    if !app.scans.tasks.is_empty() {
        scroll = scroll.child(form::column(
            "scans-wizard-results",
            super::results_part(app, cx, width.min(form::COLUMN_W) - 2.0 * tk.inset, true),
        ));
    }

    // Beside Start scan, which is in sight before the end of the page is.
    let warning = (w.kind == ScanKind::AiApp)
        .then(|| w.ai.warning_words(cx))
        .flatten()
        .map(|words| {
            col()
                .w_full()
                .shrink(0.0)
                .pad_edges(weft::Edges {
                    top: space::SM,
                    left: tk.inset,
                    right: tk.inset,
                    bottom: 0.0,
                })
                .child(form::column(
                    "scans-wizard-warning-column",
                    caution(cx, "scans-ai-warning", &words),
                ))
        });

    col()
        .key("scans-wizard")
        .w_full()
        .grow(1.0)
        .h_full()
        .child(scroll)
        .children(warning)
        .child(
            col()
                .w_full()
                .shrink(0.0)
                .pad_xy(tk.inset, 0.0)
                .child(form::column(
                    "scans-wizard-footer-column",
                    run_bar(cx, problem.as_deref()),
                )),
        )
}

/// The run bar: why the scan cannot start, then Cancel and Start scan at the end of the column.
fn run_bar(cx: &Cx, problem: Option<&str>) -> El<App> {
    let blocked = problem.is_some();
    let tk = Tokens::of(cx.theme());
    row()
        .key("scans-wizard-footer")
        .w_full()
        .h(tk.control_h + 2.0 * space::SM)
        .gap(tk.gap)
        .align(Align::Center)
        .child(match problem {
            Some(why) => role::label(cx.theme(), why)
                .key("scans-wizard-blocked")
                .color(cx.theme().colors.text_muted)
                .max_lines(2)
                .tooltip(why)
                .w(0.0)
                .grow(1.0),
            None => weft::el().grow(1.0),
        })
        .child(
            ui::button_row("scans-wizard-actions")
                .button(
                    "scans-wizard-cancel",
                    cx.text("ui.cancel"),
                    Kind::Ghost,
                    |b| b.on_press(|app: &mut App, _| app.scans.wizard_open = false),
                )
                .button(
                    "scans-wizard-start",
                    cx.text("scans.wizard.start"),
                    Kind::Primary,
                    move |b| {
                        b.disabled(blocked)
                            .on_press(|app: &mut App, _| super::start_from_wizard(app))
                    },
                )
                .build(cx),
        )
}

fn target_section(cx: &Cx, w: &WizardState, size: Size) -> El<App> {
    let t = cx.theme();
    let tk = Tokens::of(t);
    let kind_idx = ScanKind::ALL.iter().position(|&k| k == w.kind).unwrap_or(0);
    let mut rows = vec![
        form::inline(
            cx,
            "scans-wizard-kind-row",
            cx.text("scans.wizard.scan_type"),
            cx.text(w.kind.description_key()),
            ui::select("scans-wizard-kind", cx.text("scans.wizard.scan_type"))
                .options(ScanKind::ALL.iter().map(|k| cx.text(k.key())))
                .selected(Some(kind_idx))
                .open(w.kind_open)
                .on_open(|app: &mut App, open| app.scans.wizard.kind_open = open)
                .on_choose(|app: &mut App, i| {
                    if let Some(&kind) = ScanKind::ALL.get(i) {
                        app.scans.wizard.kind = kind;
                    }
                })
                .build(cx),
        ),
        form::row(
            cx,
            "scans-wizard-name-row",
            size,
            cx.text("ui.name"),
            cx.text("scans.wizard.name_help"),
            ui::field(
                cx,
                "scans-wizard-name",
                cx.text("scans.wizard.name"),
                &w.name,
            )
            .placeholder(cx.text("scans.wizard.name_hint"))
            .on_change(|app: &mut App, _, v| app.scans.wizard.name = v)
            .build(cx)
            .w(WIDE_W),
        ),
    ];
    if let Some(row) = account_row(cx, w) {
        rows.insert(1, row);
    }

    if w.kind == ScanKind::AiApp {
        rows.extend(ai_app::target_rows(cx, &w.ai, size));
        return target_page(cx, rows);
    }

    let (parsed, rejected) = parse_seeds(&w.seeds_text);
    let help = cx.text(match w.kind {
        ScanKind::Discovery => "scans.wizard.seeds.discovery",
        ScanKind::VirtualHosts => "scans.wizard.seeds.hosts",
        ScanKind::Audit | ScanKind::Desync | ScanKind::ParamDiscovery => {
            "scans.wizard.seeds.requests"
        }
        ScanKind::Api => "scans.wizard.seeds.api",
        _ => "scans.wizard.seeds.crawl",
    });
    let parsed_help = cx.format("scans.wizard.seeds.parsed", &[("count", &parsed.len())]);
    let seed_help = format!("{help} {parsed_help}");
    rows.push(form::stacked(
        cx,
        "scans-wizard-seeds-row",
        if w.kind == ScanKind::Api {
            cx.text("scans.wizard.extra_urls")
        } else {
            "URLs"
        },
        seed_help,
        col()
            .w_full()
            .gap(tk.gap)
            .child(
                ui::text_area(
                    "scans-wizard-seeds",
                    cx.text("scans.wizard.target_urls"),
                    &w.seeds_text,
                )
                .placeholder("https://app.example.test/")
                .mono()
                .min_height(SEEDS_H)
                .on_change(|app: &mut App, _, v| app.scans.wizard.seeds_text = v)
                .build(cx),
            )
            .children((!rejected.is_empty()).then(|| {
                let why = cx.format("scans.wizard.skipped", &[("entries", &quoted(&rejected))]);
                form::error(t, "scans-wizard-seeds-skipped", &why).w_full()
            }))
            .child(
                row().child(
                    ui::button(
                        cx,
                        "scans-fill-scope",
                        cx.text("scans.wizard.fill_scope"),
                        Kind::Quiet,
                    )
                    .on_press(|app: &mut App, _| fill_from_scope(app))
                    .build(cx),
                ),
            ),
    ));

    if w.kind.is_request_based() {
        let (ids, rejected) = parse_traffic_ids(&w.traffic_ids_text);
        let n = ids.len();
        let chosen = form::row(
            cx,
            "scans-wizard-traffic-row",
            size,
            cx.text("scans.wizard.history"),
            cx.format("scans.wizard.history_help", &[("count", &n)]),
            ui::controls(
                cx,
                [
                    ui::field(
                        cx,
                        "scans-wizard-traffic-ids",
                        cx.text("scans.wizard.history_numbers"),
                        &w.traffic_ids_text,
                    )
                    .placeholder("12, 15, 24")
                    .on_change(|app: &mut App, _, v| app.scans.wizard.traffic_ids_text = v)
                    .build(cx)
                    .w(NUM_W * 1.5),
                    ui::button(
                        cx,
                        "scans-load-history",
                        cx.text("scans.wizard.latest"),
                        Kind::Quiet,
                    )
                    .on_press(|app: &mut App, _| load_recent_history(app))
                    .build(cx),
                ],
            ),
        );
        rows.push(
            col()
                .w_full()
                .gap(tk.gap)
                .child(chosen)
                .children((!rejected.is_empty()).then(|| {
                    let entries = quoted(&rejected);
                    let why = cx.format("scans.wizard.history_skipped", &[("entries", &entries)]);
                    form::error(t, "scans-wizard-traffic-skipped", &why).w_full()
                })),
        );
    }

    if w.kind == ScanKind::Api {
        rows.push(form::stacked(
            cx,
            "scans-api-spec-row",
            cx.text("scans.wizard.api_definition"),
            cx.text("scans.wizard.api_definition_help"),
            weft::col()
                .gap(space::SM)
                .w_full()
                .child(ui::controls(
                    cx,
                    [api_file::button(cx, api_file::Target::Scan)],
                ))
                .child(
                    ui::text_area(
                        "scans-api-spec",
                        cx.text("scans.wizard.api_definition"),
                        &w.api_spec_text,
                    )
                    .placeholder("openapi: 3.0.0\ninfo:\n  title: API\n  version: '1.0'\npaths: {}")
                    .mono()
                    .min_height(SEEDS_H * 2.0)
                    .on_change(|app: &mut App, _, v| app.scans.wizard.api_spec_text = v)
                    .build(cx),
                ),
        ));
        rows.push(form::row(
            cx,
            "scans-api-base-row",
            size,
            cx.text("scans.wizard.base_url"),
            cx.text("scans.wizard.base_url_help"),
            ui::field(
                cx,
                "scans-api-base",
                cx.text("scans.wizard.api_base_url"),
                &w.api_base_url,
            )
            .placeholder("https://api.example.test")
            .on_change(|app: &mut App, _, v| app.scans.wizard.api_base_url = v)
            .build(cx)
            .w(WIDE_W),
        ));
        let headers = ui::text_area(
            "scans-api-headers",
            cx.text("scans.wizard.api_headers"),
            &w.api_headers_text,
        )
        .placeholder("Authorization: Bearer …")
        .mono()
        .on_change(|app: &mut App, _, v| app.scans.wizard.api_headers_text = v)
        .build(cx);
        let control = match parse_header_lines(&w.api_headers_text) {
            Ok(_) => headers,
            Err(err) => col()
                .w_full()
                .gap(tk.gap)
                .child(headers)
                .child(form::error(cx.theme(), "scans-api-hdr-err", &err).w_full()),
        };
        rows.push(form::stacked(
            cx,
            "scans-api-headers-row",
            cx.text("scans.wizard.extra_headers"),
            cx.text("scans.wizard.extra_headers_help"),
            control,
        ));
    }

    target_page(cx, rows)
}

fn target_page(cx: &Cx, rows: Vec<El<App>>) -> El<App> {
    col()
        .key("scans-wizard-target")
        .w_full()
        .gap(Tokens::of(cx.theme()).gap)
        .child(ui::text::title(cx.theme(), cx.text("scans.wizard.target")))
        .children(rows)
}

/// `inner` is the room inside the section.
fn checks_section(cx: &Cx, w: &WizardState, size: Size, inner: f32) -> El<App> {
    let t = cx.theme();
    let tk = Tokens::of(t);
    let two = size == Size::Wide;
    let mut rows = Vec::new();

    let presets = w.presets();
    if !presets.is_empty() {
        let chosen = w.preset();
        let help = cx.text(chosen.map_or("scans.preset.custom_help", Preset::help_key));
        rows.push(form::row(
            cx,
            "scans-wizard-preset-row",
            size,
            cx.text("scans.wizard.profile"),
            help,
            ui::segmented(
                "scans-wizard-preset",
                cx.text("scans.wizard.scan_profile"),
                presets.iter().map(|p| cx.text(p.key())),
            )
            .selected(chosen.and_then(|c| presets.iter().position(|p| *p == c)))
            .on_select(|app: &mut App, _, i| {
                if let Some(&p) = app.scans.wizard.presets().get(i) {
                    app.scans.wizard.apply_preset(p);
                }
            })
            .build(cx),
        ));
    }

    if w.kind.uses_crawl() {
        rows.push(form::inline(
            cx,
            "scans-crawl-robots-row",
            cx.text("scans.wizard.robots"),
            cx.text("scans.wizard.robots_help"),
            check(
                cx,
                "scans-crawl-robots",
                cx.text("scans.wizard.robots"),
                w.crawl_respect_robots,
                |app, on| app.scans.wizard.crawl_respect_robots = on,
            ),
        ));
    }

    if w.kind.uses_browser() {
        rows.push(form::inline(
            cx,
            "scans-browser-click-row",
            cx.text("scans.wizard.click"),
            cx.text("scans.wizard.click_help"),
            check(
                cx,
                "scans-browser-click",
                cx.text("scans.wizard.click"),
                w.browser_click_elements,
                |app, on| app.scans.wizard.browser_click_elements = on,
            ),
        ));
        rows.push(form::inline(
            cx,
            "scans-browser-dom-row",
            "DOM XSS",
            cx.text("scans.wizard.dom_help"),
            check(
                cx,
                "scans-browser-dom",
                "DOM XSS",
                w.browser_dom_hooks,
                |app, on| app.scans.wizard.browser_dom_hooks = on,
            ),
        ));
    }

    if w.kind == ScanKind::Api {
        let mut probes = ui::option_list("scans-api-probes", cx.text("scans.wizard.api_probes"))
            .two_columns(two)
            .option(
                "scans-api-cors",
                "CORS",
                cx.text("scans.wizard.cors_help"),
                w.api_probe_cors,
            )
            .option(
                "scans-api-gql",
                "GraphQL introspection",
                cx.text("scans.wizard.gql_help"),
                w.api_probe_graphql,
            )
            .option(
                "scans-api-unsafe",
                cx.text("scans.wizard.unsafe"),
                cx.text("scans.wizard.unsafe_help"),
                w.api_include_unsafe,
            );
        if w.kind.uses_audit(true) {
            probes = probes.option(
                "scans-api-audit",
                cx.text("scans.wizard.active_checks"),
                cx.text("scans.wizard.active_checks_help"),
                w.api_active_audit,
            );
        }
        let mut block = col().w_full().gap(tk.gap).child(
            probes
                .on_toggle(|app: &mut App, _, i, on| {
                    let w = &mut app.scans.wizard;
                    match i {
                        0 => w.api_probe_cors = on,
                        1 => w.api_probe_graphql = on,
                        2 => w.api_include_unsafe = on,
                        _ => w.api_active_audit = on,
                    }
                })
                .build(cx),
        );
        if w.api_include_unsafe {
            block = block.child(caution(
                cx,
                "scans-api-unsafe-warn",
                cx.text("scans.wizard.unsafe_warning"),
            ));
        }
        rows.push(block.pad_xy(0.0, tk.block));
    }

    if w.kind == ScanKind::Desync {
        rows.push(
            col()
                .w_full()
                .pad_xy(0.0, tk.block)
                .gap(tk.gap)
                .child(
                    ui::option_list("scans-desync-probes", cx.text("scans.wizard.smuggling"))
                        .option(
                            "scans-desync-clte",
                            "CL.TE",
                            cx.text("scans.wizard.clte"),
                            w.desync_cl_te,
                        )
                        .option(
                            "scans-desync-tecl",
                            "TE.CL",
                            cx.text("scans.wizard.tecl"),
                            w.desync_te_cl,
                        )
                        .option(
                            "scans-desync-cl0",
                            "CL.0",
                            cx.text("scans.wizard.cl0"),
                            w.desync_cl_0,
                        )
                        .on_toggle(|app: &mut App, _, i, on| {
                            let w = &mut app.scans.wizard;
                            match i {
                                0 => w.desync_cl_te = on,
                                1 => w.desync_te_cl = on,
                                _ => w.desync_cl_0 = on,
                            }
                        })
                        .build(cx),
                )
                .child(caution(
                    cx,
                    "scans-desync-warn",
                    cx.text("scans.wizard.desync_warning"),
                )),
        );
    }

    if w.kind == ScanKind::VirtualHosts {
        rows.push(form::row(
            cx,
            "scans-host-pattern-row",
            size,
            cx.text("scans.wizard.hosts"),
            cx.text("scans.wizard.hosts_help"),
            ui::field(
                cx,
                "scans-host-pattern",
                cx.text("scans.wizard.hosts"),
                &w.host_pattern,
            )
            .placeholder("FUZZ.example.test")
            .on_change(|app: &mut App, _, v| app.scans.wizard.host_pattern = v)
            .build(cx)
            .w(WIDE_W),
        ));
    }
    if w.kind.guesses_names() {
        rows.push(method_row(cx, w.method, w.method_open));
        rows.extend(words_rows(cx, w.kind, w.words(), size));
    }

    if w.kind == ScanKind::ParamDiscovery {
        rows.push(
            col().w_full().pad_xy(0.0, tk.block).child(
                ui::option_list("scans-param-where", cx.text("scans.wizard.where"))
                    .option(
                        "scans-param-query",
                        "Query string",
                        cx.text("scans.wizard.query_help"),
                        w.param_query,
                    )
                    .option(
                        "scans-param-headers",
                        "Headers",
                        cx.text("scans.wizard.headers_help"),
                        w.param_headers,
                    )
                    .option(
                        "scans-param-body",
                        "Body",
                        cx.text("scans.wizard.body_help"),
                        w.param_body,
                    )
                    .on_toggle(|app: &mut App, _, i, on| {
                        let w = &mut app.scans.wizard;
                        match i {
                            0 => w.param_query = on,
                            1 => w.param_headers = on,
                            _ => w.param_body = on,
                        }
                    })
                    .build(cx),
            ),
        );
        rows.extend(words_rows(cx, w.kind, w.words(), size));
        rows.push(form::stacked(
            cx,
            "scans-param-words-row",
            cx.text("scans.wizard.extra_names"),
            cx.text("scans.wizard.extra_names_help"),
            ui::text_area(
                "scans-param-words",
                cx.text("scans.wizard.extra_params"),
                &w.param_extra_words_text,
            )
            .placeholder("debug\nadmin\nredirect_uri")
            .mono()
            .on_change(|app: &mut App, _, v| app.scans.wizard.param_extra_words_text = v)
            .build(cx),
        ));
    }

    if w.kind == ScanKind::AiApp {
        rows.push(ai_app::checks_row(cx, &w.ai, two));
    }

    if w.kind == ScanKind::Discovery {
        rows.push(form::row(
            cx,
            "scans-discovery-ext-row",
            size,
            cx.text("scans.wizard.extensions"),
            cx.text("scans.wizard.extensions_help"),
            ui::field(
                cx,
                "scans-discovery-ext",
                cx.text("scans.wizard.extensions"),
                &w.discovery_extensions_text,
            )
            .placeholder("php, bak, old, json")
            .on_change(|app: &mut App, _, v| app.scans.wizard.discovery_extensions_text = v)
            .build(cx)
            .w(WIDE_W),
        ));
    }

    if guess_results::shows(w.kind) {
        rows.push(form::stacked(
            cx,
            "scans-wizard-filter-row",
            cx.text("scans.filter.title"),
            cx.text("scans.filter.help"),
            filter_fields(cx, "scans-wizard-filter", inner, &w.filter, |app| {
                &mut app.scans.wizard.filter
            }),
        ));
    }

    if w.kind.uses_audit(w.api_active_audit) {
        let at = STRATEGIES
            .iter()
            .position(|(s, _)| *s == w.audit_strategy)
            .unwrap_or(1);
        rows.push(form::row(
            cx,
            "scans-audit-strategy-row",
            size,
            cx.text("scans.wizard.intensity"),
            cx.text(strategy_help_key(w.audit_strategy)),
            ui::segmented(
                "scans-audit-strategy",
                cx.text("scans.wizard.audit_intensity"),
                STRATEGIES.iter().map(|(_, l)| cx.text(l)),
            )
            .selected(Some(at))
            .on_select(|app: &mut App, _, i| {
                if let Some(&(s, _)) = STRATEGIES.get(i) {
                    app.scans.wizard.audit_strategy = s;
                }
            })
            .build(cx),
        ));
        let mut groups = col().w_full().pad_xy(0.0, tk.block).gap(tk.block);
        for (slug, title, ids) in CHECK_GROUPS {
            let mut list = ui::option_list(&format!("scans-checks-{slug}"), cx.text(title))
                .two_columns(two && ids.len() > 2);
            for id in ids {
                list = list.option(
                    format!("scans-check-{}", id.slug()),
                    cx.text(check_key(*id)),
                    cx.text(check_about_key(*id)),
                    w.audit_checks.contains(id),
                );
            }
            let toggle_ids: &'static [CheckId] = ids;
            let all_ids: &'static [CheckId] = ids;
            groups = groups.child(
                list.on_toggle(move |app: &mut App, _, i, on| {
                    let Some(&id) = toggle_ids.get(i) else { return };
                    let checks = &mut app.scans.wizard.audit_checks;
                    checks.retain(|&c| c != id);
                    if on {
                        checks.push(id);
                    }
                })
                .on_all(move |app: &mut App, _, all| {
                    let checks = &mut app.scans.wizard.audit_checks;
                    checks.retain(|c| !all_ids.contains(c));
                    if all {
                        checks.extend_from_slice(all_ids);
                    }
                })
                .build(cx),
            );
        }
        rows.push(groups);
        rows.push(
            col().w_full().pad_xy(0.0, tk.block).child(
                ui::option_list("scans-relocate", cx.text("scans.wizard.move"))
                    .option(
                        "scans-relocate-query",
                        "Query string",
                        cx.text("scans.wizard.move_query_help"),
                        w.relocate_query,
                    )
                    .option(
                        "scans-relocate-form",
                        cx.text("scans.wizard.move_form"),
                        cx.text("scans.wizard.move_form_help"),
                        w.relocate_form,
                    )
                    .option(
                        "scans-relocate-json",
                        "JSON",
                        cx.text("scans.wizard.move_json_help"),
                        w.relocate_json,
                    )
                    .on_toggle(|app: &mut App, _, i, on| {
                        let w = &mut app.scans.wizard;
                        match i {
                            0 => w.relocate_query = on,
                            1 => w.relocate_form = on,
                            _ => w.relocate_json = on,
                        }
                    })
                    .build(cx),
            ),
        );
        rows.push(form::row(
            cx,
            "scans-relocate-headers-row",
            size,
            cx.text("scans.wizard.move_headers"),
            cx.text("scans.wizard.move_headers_help"),
            ui::field(
                cx,
                "scans-relocate-headers",
                cx.text("scans.wizard.move_headers"),
                &w.relocate_headers_text,
            )
            .placeholder("X-Search")
            .on_change(|app: &mut App, _, v| app.scans.wizard.relocate_headers_text = v)
            .build(cx)
            .w(WIDE_W),
        ));
        let oast_help = match (&w.oast_server, &w.oast_http_base, &w.oast_dns_zone) {
            (Some(server), ..) => cx.format("scans.wizard.oast.server", &[("server", server)]),
            (None, Some(http), Some(dns)) => {
                cx.format("scans.wizard.oast.both", &[("http", http), ("dns", dns)])
            }
            (None, Some(http), None) => cx.format("scans.wizard.oast.http", &[("http", http)]),
            (None, None, Some(dns)) => cx.format("scans.wizard.oast.dns", &[("dns", dns)]),
            (None, None, None) => cx.text("scans.wizard.oast.off").to_string(),
        };
        rows.push(form::inline(
            cx,
            "scans-wizard-oast-row",
            cx.text("scans.wizard.oob"),
            oast_help,
            check(
                cx,
                "scans-wizard-oast",
                cx.text("scans.wizard.oob"),
                w.use_oast,
                |app, on| app.scans.wizard.use_oast = on,
            ),
        ));
    }

    if rows.is_empty() {
        rows.push(
            row()
                .w_full()
                .pad_xy(0.0, tk.block)
                .child(role::body(t, cx.text("scans.wizard.nothing")).color(t.colors.text_muted)),
        );
    }
    form::section(
        cx,
        "scans-wizard-checks",
        cx.text("scans.wizard.what"),
        w.kind
            .uses_audit(w.api_active_audit)
            .then(|| cx.text("scans.wizard.yaml_note")),
        rows,
    )
}

fn limits_section(cx: &Cx, w: &WizardState, size: Size) -> El<App> {
    let mut rows = Vec::new();
    let mut num =
        |key: &str, label: &str, help: &str, value: &str, set: fn(&mut WizardState, String)| {
            rows.push(form::row(
                cx,
                &format!("{key}-row"),
                size,
                label,
                help,
                num_field(cx, key, label, value, move |app, v| {
                    set(&mut app.scans.wizard, v)
                }),
            ));
        };
    if w.kind.uses_crawl() {
        num(
            "scans-crawl-depth",
            cx.text("scans.wizard.crawl_depth"),
            cx.text("scans.wizard.crawl_depth_help"),
            &w.crawl_max_depth,
            |w, v| w.crawl_max_depth = v,
        );
        num(
            "scans-crawl-pages",
            cx.text("scans.wizard.pages"),
            cx.text("scans.wizard.pages_help"),
            &w.crawl_max_pages,
            |w, v| w.crawl_max_pages = v,
        );
        num(
            "scans-crawl-timeout",
            cx.text("scans.wizard.request_timeout"),
            cx.text("scans.wizard.request_timeout_help"),
            &w.crawl_timeout_ms,
            |w, v| w.crawl_timeout_ms = v,
        );
    }
    if w.kind.uses_browser() {
        num(
            "scans-browser-pages",
            cx.text("scans.wizard.pages"),
            cx.text("scans.wizard.browser_pages_help"),
            &w.browser_max_pages,
            |w, v| w.browser_max_pages = v,
        );
        num(
            "scans-browser-depth",
            cx.text("scans.wizard.crawl_depth"),
            cx.text("scans.wizard.browser_depth_help"),
            &w.browser_max_depth,
            |w, v| w.browser_max_depth = v,
        );
        num(
            "scans-browser-timeout",
            cx.text("scans.wizard.page_timeout"),
            cx.text("scans.wizard.page_timeout_help"),
            &w.browser_page_timeout_ms,
            |w, v| w.browser_page_timeout_ms = v,
        );
    }
    if w.asks_depth() {
        num(
            "scans-discovery-depth",
            cx.text("scans.wizard.depth"),
            cx.text("scans.wizard.depth_help"),
            &w.discovery_max_depth,
            |w, v| w.discovery_max_depth = v,
        );
    }
    if w.kind.guesses_names() {
        num(
            "scans-discovery-maxreq",
            cx.text("scans.wizard.requests"),
            cx.text("scans.wizard.requests_help"),
            &w.discovery_max_requests,
            |w, v| w.discovery_max_requests = v,
        );
        num(
            "scans-discovery-conc",
            cx.text("scans.wizard.concurrency"),
            cx.text("scans.wizard.concurrency_help"),
            &w.discovery_concurrency,
            |w, v| w.discovery_concurrency = v,
        );
    }
    if w.kind == ScanKind::Desync {
        num(
            "scans-desync-timeout",
            cx.text("scans.wizard.probe_timeout"),
            cx.text("scans.wizard.probe_timeout_help"),
            &w.desync_timeout_ms,
            |w, v| w.desync_timeout_ms = v,
        );
    }
    if w.kind == ScanKind::ParamDiscovery {
        num(
            "scans-param-batch",
            cx.text("scans.wizard.batch"),
            cx.text("scans.wizard.batch_help"),
            &w.param_batch_size,
            |w, v| w.param_batch_size = v,
        );
        num(
            "scans-param-maxreq",
            cx.text("scans.wizard.requests"),
            cx.text("scans.wizard.requests_help"),
            &w.param_max_requests,
            |w, v| w.param_max_requests = v,
        );
    }
    if w.kind == ScanKind::AiApp {
        num(
            "scans-ai-tries",
            cx.text("scans.ai.tries"),
            cx.text("scans.ai.tries_help"),
            w.ai.tries_text(),
            |w, v| w.ai.set_tries(v),
        );
    }
    if w.kind.uses_audit(w.api_active_audit) {
        num(
            "scans-audit-maxreq",
            cx.text("scans.wizard.audit_requests"),
            cx.text("scans.wizard.audit_requests_help"),
            &w.audit_max_requests,
            |w, v| w.audit_max_requests = v,
        );
        num(
            "scans-audit-delay",
            cx.text("scans.wizard.time_delay"),
            cx.text("scans.wizard.time_delay_help"),
            &w.audit_time_delay_secs,
            |w, v| w.audit_time_delay_secs = v,
        );
        num(
            "scans-audit-repeats",
            cx.text("scans.wizard.repeats"),
            cx.text("scans.wizard.repeats_help"),
            &w.audit_max_repeats,
            |w, v| w.audit_max_repeats = v,
        );
        rows.push(form::row(
            cx,
            "scans-audit-headers-row",
            size,
            cx.text("scans.wizard.test_headers"),
            cx.text("scans.wizard.test_headers_help"),
            ui::field(
                cx,
                "scans-audit-headers",
                cx.text("scans.wizard.test_headers"),
                &w.audit_headers_text,
            )
            .placeholder("User-Agent, Referer")
            .on_change(|app: &mut App, _, v| app.scans.wizard.audit_headers_text = v)
            .build(cx)
            .w(WIDE_W),
        ));
    }
    form::section(
        cx,
        "scans-wizard-limits",
        cx.text("scans.wizard.limits"),
        Some(cx.text("scans.wizard.limits_note")),
        rows,
    )
}

fn review_section(cx: &Cx, w: &WizardState, size: Size, problem: Option<&str>) -> El<App> {
    let t = cx.theme();
    let tk = Tokens::of(t);
    let targets = if w.kind == ScanKind::AiApp {
        w.ai.target_words()
    } else {
        let (seeds, _) = parse_seeds(&w.seeds_text);
        match parse_traffic_ids(&w.traffic_ids_text).0.len() {
            0 => cx.format("scans.wizard.review.urls", &[("urls", &seeds.len())]),
            n => cx.format(
                "scans.wizard.review.urls_history",
                &[("urls", &seeds.len()), ("exchanges", &n)],
            ),
        }
    };
    let mut rows = vec![
        form::row(
            cx,
            "scans-review-kind",
            size,
            cx.text("scans.wizard.scan_type"),
            "",
            role::body(t, cx.text(w.kind.key())),
        ),
        form::row(
            cx,
            "scans-review-targets",
            size,
            cx.text("scans.wizard.targets"),
            "",
            form::value(t, targets),
        ),
    ];
    if w.kind == ScanKind::AiApp
        && let Some(words) = w.ai.estimate_words(cx)
    {
        rows.push(form::row(
            cx,
            "scans-review-requests",
            size,
            cx.text("scans.wizard.requests"),
            "",
            role::body(t, words),
        ));
    }
    if w.kind.uses_audit(w.api_active_audit) {
        rows.push(form::row(
            cx,
            "scans-review-checks",
            size,
            cx.text("scans.wizard.checks"),
            "",
            role::body(
                t,
                cx.format(
                    "scans.wizard.review.checks",
                    &[
                        ("chosen", &w.audit_checks.len()),
                        ("total", &CheckId::ALL.len()),
                        (
                            "strategy",
                            &cx.text(
                                STRATEGIES
                                    .iter()
                                    .find(|(s, _)| *s == w.audit_strategy)
                                    .map_or("scans.strategy.balanced", |(_, l)| *l),
                            ),
                        ),
                    ],
                ),
            ),
        ));
    }
    if let Some(err) = problem {
        rows.push(
            col()
                .w_full()
                .pad_xy(0.0, tk.block)
                .child(form::error(cx.theme(), "scans-wizard-problem", err).w_full()),
        );
    }
    form::section(
        cx,
        "scans-wizard-review",
        cx.text("scans.wizard.review"),
        None,
        rows,
    )
}

/// The width of a field that takes a sentence (a name, a URL, a list).
pub(super) const WIDE_W: f32 = 280.0;

/// The least height of a list of URLs.
pub(super) const SEEDS_H: f32 = 96.0;
