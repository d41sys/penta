//! New Scan Wizard form: supports all 9 scan kinds with kind-specific option panels,
//! quick "Fill from scope" / "Load latest history" helpers, Collaborator OAST toggle,
//! and live spec validation.

use penta_proxy::active::{ActiveAuditConfig, CheckId};
use penta_proxy::audit_config::AuditStrategy;
use penta_proxy::browser::BrowserCrawlConfig;
use penta_proxy::desync::DesyncOptions;
use penta_proxy::param_miner::ParamMinerConfig;
use weft::kit::{Banner, Checkbox, Textarea, Tone};
use weft::{Align, Cx, El, col, el, row, wrap_row};

use super::model::{
    ApiOptions, CrawlLimits, DiscoveryOptions, STRATEGIES, ScanKind, ScanTaskSpec, check_label,
    parse_csv_list, parse_extensions, parse_header_lines, parse_lines, parse_seeds,
    parse_traffic_ids, strategy_help, validate_spec,
};
use crate::App;
use crate::ui::{self, Kind, Size, Tokens, space, text as role};

/// Editable state backing the New Scan Wizard form.
#[derive(Clone, Debug)]
pub struct WizardState {
    pub name: String,
    pub kind: ScanKind,
    pub kind_open: bool,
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
    pub discovery_wordlist_text: String,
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
    // Active audit options
    pub audit_strategy: AuditStrategy,
    pub strategy_open: bool,
    pub audit_checks: Vec<CheckId>,
    pub audit_max_requests: String,
    pub audit_time_delay_secs: String,
    pub audit_headers_text: String,
    pub use_oast: bool,
    // Live OAST status hint (fetched when wizard opens)
    pub oast_http_base: Option<String>,
    pub oast_dns_zone: Option<String>,
}

impl Default for WizardState {
    fn default() -> Self {
        let base = ScanTaskSpec::default_for(ScanKind::CrawlAndAudit);
        Self {
            name: String::new(),
            kind: base.kind,
            kind_open: false,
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
            discovery_wordlist_text: String::new(),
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
            audit_strategy: base.audit.strategy,
            strategy_open: false,
            audit_checks: CheckId::ALL.to_vec(),
            audit_max_requests: base.audit.max_requests.to_string(),
            audit_time_delay_secs: base.audit.time_delay_secs.to_string(),
            audit_headers_text: base.audit.test_headers.join(", "),
            use_oast: false,
            oast_http_base: None,
            oast_dns_zone: None,
        }
    }
}

impl WizardState {
    pub fn build_spec(&self) -> Result<ScanTaskSpec, String> {
        let (seeds, _) = parse_seeds(&self.seeds_text);
        let traffic_ids = parse_traffic_ids(&self.traffic_ids_text);
        let api_headers = if self.kind == ScanKind::Api {
            parse_header_lines(&self.api_headers_text)?
        } else {
            penta_core::HeaderList::new()
        };

        let crawl = CrawlLimits {
            max_depth: self.crawl_max_depth.trim().parse().unwrap_or(5).min(20),
            max_pages: self
                .crawl_max_pages
                .trim()
                .parse()
                .unwrap_or(200)
                .clamp(1, 5_000),
            request_timeout_ms: self
                .crawl_timeout_ms
                .trim()
                .parse()
                .unwrap_or(10_000)
                .clamp(500, 60_000),
            respect_robots_txt: self.crawl_respect_robots,
        };

        let browser = BrowserCrawlConfig {
            max_pages: self
                .browser_max_pages
                .trim()
                .parse()
                .unwrap_or(50)
                .clamp(1, 1_000),
            max_depth: self.browser_max_depth.trim().parse().unwrap_or(3).min(10),
            page_timeout_ms: self
                .browser_page_timeout_ms
                .trim()
                .parse()
                .unwrap_or(15_000)
                .clamp(1_000, 120_000),
            click_elements: self.browser_click_elements,
            dom_hooks: self.browser_dom_hooks,
        };

        let discovery = DiscoveryOptions {
            wordlist: parse_lines(&self.discovery_wordlist_text),
            extensions: parse_extensions(&self.discovery_extensions_text),
            max_depth: self.discovery_max_depth.trim().parse().unwrap_or(1).min(5),
            max_requests: self
                .discovery_max_requests
                .trim()
                .parse()
                .unwrap_or(5_000)
                .clamp(1, 100_000),
            concurrency: self
                .discovery_concurrency
                .trim()
                .parse()
                .unwrap_or(8)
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
            timeout_ms: self.desync_timeout_ms.trim().parse().unwrap_or(8_000),
            probe_cl_te: self.desync_cl_te,
            probe_te_cl: self.desync_te_cl,
            probe_cl_0: self.desync_cl_0,
        };

        let params = ParamMinerConfig {
            query: self.param_query,
            headers: self.param_headers,
            body: self.param_body,
            extra_words: parse_lines(&self.param_extra_words_text),
            batch_size: self.param_batch_size.trim().parse().unwrap_or(48),
            max_requests: self.param_max_requests.trim().parse().unwrap_or(3_000),
        };

        if self.kind.uses_audit(self.api_active_audit) && self.audit_checks.is_empty() {
            return Err("Select at least one built-in active audit check.".to_string());
        }
        // Empty `checks` in `ActiveAuditConfig` means "run all built-in checks".
        let checks = if self.audit_checks.len() == CheckId::ALL.len() {
            Vec::new()
        } else {
            self.audit_checks.clone()
        };
        let audit = ActiveAuditConfig {
            strategy: self.audit_strategy,
            checks,
            test_headers: parse_csv_list(&self.audit_headers_text),
            oast_callback_base: None,
            oast_dns_zone: None,
            custom_checks: Vec::new(),
            time_delay_secs: self
                .audit_time_delay_secs
                .trim()
                .parse()
                .unwrap_or(5)
                .clamp(2, 20),
            max_requests: self
                .audit_max_requests
                .trim()
                .parse()
                .unwrap_or(5_000)
                .clamp(1, 50_000),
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
            requests: Vec::new(),
            crawl,
            audit,
            use_oast: self.use_oast,
            discovery,
            api,
            desync,
            browser,
            params,
        };

        validate_spec(&spec)?;
        Ok(spec)
    }

    pub fn validation_error(&self) -> Option<String> {
        self.build_spec().err()
    }
}

fn num_input(
    cx: &Cx,
    key: &str,
    label: &str,
    value: String,
    width: f32,
    on_change: impl Fn(&mut App, String) + 'static,
) -> El<App> {
    let t = cx.theme();
    col()
        .shrink(0.0)
        .gap(space::XS)
        .child(role::label(t, label))
        .child(
            ui::field(cx, key, label, value)
                .on_change(move |app: &mut App, _, v| on_change(app, v))
                .build(cx)
                .w(width),
        )
}

fn check_row(
    cx: &Cx,
    key: &str,
    label: &str,
    checked: bool,
    on_change: impl Fn(&mut App, bool) + 'static,
) -> El<App> {
    let tk = Tokens::of(cx.theme());
    row().h(tk.control_h).align(Align::Center).child(
        Checkbox::new(key, label)
            .state(checked)
            .on_change(move |app: &mut App, _, c| on_change(app, c.is_on()))
            .build(cx),
    )
}

pub fn fill_from_scope(app: &mut App) {
    let Some(host) = app.host.clone() else { return };
    app.spawn(host.scope_seed_urls(), |app, _, urls| {
        if urls.is_empty() {
            app.toast(
                Tone::Warning,
                "Workspace scope has no allowed hosts yet. Add hosts in Settings -> Target.",
            );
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
            format!("Loaded {} seed URL(s) from scope.", urls.len()),
        );
    });
}

fn load_recent_history(app: &mut App) {
    let Some(host) = app.host.clone() else { return };
    app.spawn(
        host.recent_in_scope_traffic_ids(10),
        |app, _, result| match result {
            Ok(ids) if ids.is_empty() => {
                app.toast(
                    Tone::Warning,
                    "No in-scope exchanges recorded in History yet.",
                );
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
                    format!("Selected {count} recent in-scope History exchange(s)."),
                );
            }
            Err(err) => app.toast(Tone::Danger, format!("Could not read History: {err}")),
        },
    );
}

pub fn refresh_oast_status(app: &mut App) {
    let Some(host) = app.host.clone() else { return };
    app.spawn(host.oast_status_summary(), |app, _, (http, dns)| {
        app.scans.wizard.oast_http_base = http;
        app.scans.wizard.oast_dns_zone = dns;
    });
}

pub fn view(app: &App, cx: &Cx, size: Size) -> El<App> {
    let t = cx.theme();
    let tk = Tokens::of(t);
    let w = &app.scans.wizard;

    let kind_idx = ScanKind::ALL.iter().position(|&k| k == w.kind).unwrap_or(0);
    let kind_select = ui::select("scans-wizard-kind", "Scan kind")
        .options(ScanKind::ALL.iter().map(|k| k.label()))
        .selected(Some(kind_idx))
        .open(w.kind_open)
        .on_open(|app: &mut App, open| app.scans.wizard.kind_open = open)
        .on_choose(|app: &mut App, i| {
            if let Some(&kind) = ScanKind::ALL.get(i) {
                app.scans.wizard.kind = kind;
            }
        })
        .build(cx);

    let (parsed_seeds, rejected_seeds) = parse_seeds(&w.seeds_text);
    let seed_hint = if rejected_seeds.is_empty() {
        format!(
            "{} URL(s) parsed · only in-scope hosts are requested",
            parsed_seeds.len()
        )
    } else {
        format!(
            "{} URL(s) · skipped invalid: {}",
            parsed_seeds.len(),
            rejected_seeds.join(", ")
        )
    };
    let seed_label = match w.kind {
        ScanKind::Discovery => "Directories to search (one URL per line)",
        ScanKind::Audit | ScanKind::Desync | ScanKind::ParamDiscovery => {
            "Target URLs (one per line, or specify History traffic IDs below)"
        }
        ScanKind::Api => "Additional target URLs (optional, one per line)",
        _ => "Seed URLs (one per line)",
    };

    let problem = w.validation_error();
    let ready = problem.is_none();

    let header = ui::section_header(
        cx,
        "scans-wizard-head",
        "New scan",
        [ui::button(cx, "scans-wizard-close", "Cancel", Kind::Ghost)
            .on_press(|app: &mut App, _| app.scans.wizard_open = false)
            .build(cx)],
    );

    let mut form = col()
        .key("scans-wizard-scroll")
        .w_full()
        .grow(1.0)
        .h(0.0)
        .scroll_y()
        .pad_xy(tk.inset, tk.block)
        .gap(tk.block);

    // 1. Task name + Scan kind
    form = form.child(
        col()
            .w_full()
            .shrink(0.0)
            .gap(space::XS)
            .child(role::label(t, "Task name"))
            .child(
                ui::field(cx, "scans-wizard-name", "Task name", w.name.clone())
                    .placeholder("Optional (defaults to Scan #)")
                    .on_change(|app: &mut App, _, v| app.scans.wizard.name = v)
                    .build(cx)
                    .w_full(),
            ),
    );

    form = form.child(
        col()
            .w_full()
            .shrink(0.0)
            .gap(space::XS)
            .child(role::label(t, "Scan kind"))
            .child(
                wrap_row()
                    .w_full()
                    .gap(tk.gap)
                    .align(Align::Center)
                    .child(kind_select)
                    .child(
                        role::caption(t, w.kind.description())
                            .tooltip(w.kind.description())
                            .min_w(0.0),
                    ),
            ),
    );

    // 2. Seed / Target URLs with Fill from scope
    form = form.child(
        col()
            .w_full()
            .shrink(0.0)
            .gap(space::XS)
            .child(
                row()
                    .w_full()
                    .gap(tk.gap)
                    .align(Align::Center)
                    .child(role::label(t, seed_label).tooltip(seed_label).min_w(0.0))
                    .child(el().grow(1.0))
                    .child(
                        ui::button(cx, "scans-fill-scope", "Fill from scope", Kind::Quiet)
                            .on_press(|app: &mut App, _| fill_from_scope(app))
                            .build(cx),
                    ),
            )
            .child(
                Textarea::new("scans-wizard-seeds", "Seed URLs", w.seeds_text.clone())
                    .placeholder("https://app.example.test/")
                    .min_height(tk.control_h * 3.0)
                    .on_change(|app: &mut App, _, v| app.scans.wizard.seeds_text = v)
                    .build(cx),
            )
            .child(
                role::caption(t, seed_hint.clone())
                    .tooltip(seed_hint)
                    .min_w(0.0),
            ),
    );

    // Optional Traffic IDs picker for request-based scan kinds
    if w.kind.is_request_based() {
        let parsed_ids = parse_traffic_ids(&w.traffic_ids_text);
        let id_hint = format!("{} traffic exchange(s) selected", parsed_ids.len());
        form = form.child(
            col()
                .w_full()
                .shrink(0.0)
                .gap(space::XS)
                .child(
                    row()
                        .w_full()
                        .gap(tk.gap)
                        .align(Align::Center)
                        .child(role::label(t, "History traffic IDs (optional)"))
                        .child(el().grow(1.0))
                        .child(
                            ui::button(
                                cx,
                                "scans-load-history",
                                "Load latest history",
                                Kind::Quiet,
                            )
                            .on_press(|app: &mut App, _| load_recent_history(app))
                            .build(cx),
                        ),
                )
                .child(
                    ui::field(
                        cx,
                        "scans-wizard-traffic-ids",
                        "History traffic IDs",
                        w.traffic_ids_text.clone(),
                    )
                    .placeholder("e.g. 12, 15, 24")
                    .on_change(|app: &mut App, _, v| app.scans.wizard.traffic_ids_text = v)
                    .build(cx)
                    .w_full(),
                )
                .child(
                    role::caption(t, id_hint.clone())
                        .tooltip(id_hint)
                        .min_w(0.0),
                ),
        );
    }

    // 3. Kind-specific option panels
    if w.kind.uses_crawl() {
        form = form.child(ui::divider(t)).child(crawl_options_panel(cx, w));
    }

    if w.kind.uses_browser() {
        form = form
            .child(ui::divider(t))
            .child(browser_options_panel(cx, w));
    }

    if w.kind == ScanKind::Discovery {
        form = form
            .child(ui::divider(t))
            .child(discovery_options_panel(cx, w));
    }

    if w.kind == ScanKind::Api {
        form = form.child(ui::divider(t)).child(api_options_panel(cx, w));
    }

    if w.kind == ScanKind::Desync {
        form = form
            .child(ui::divider(t))
            .child(desync_options_panel(cx, w));
    }

    if w.kind == ScanKind::ParamDiscovery {
        form = form.child(ui::divider(t)).child(param_options_panel(cx, w));
    }

    if w.kind.uses_audit(w.api_active_audit) {
        form = form
            .child(ui::divider(t))
            .child(audit_options_panel(cx, w, size));
    } else {
        // Expose OAST toggle even on non-audit kinds only when relevant; keep clean here.
    }

    // 4. Validation hint & Start Scan footer
    if let Some(err) = &problem {
        form = form
            .child(Banner::callout("scans-wizard-problem", Tone::Warning, err.clone()).build(cx));
    }

    form = form.child(
        wrap_row()
            .w_full()
            .shrink(0.0)
            .gap(tk.gap)
            .align(Align::Center)
            .child(
                ui::button(cx, "scans-wizard-start", "Start Scan", Kind::Primary)
                    .disabled(!ready)
                    .on_press(|app: &mut App, _| super::start_from_wizard(app))
                    .build(cx),
            )
            .child(
                ui::button(cx, "scans-wizard-cancel", "Cancel", Kind::Ghost)
                    .on_press(|app: &mut App, _| app.scans.wizard_open = false)
                    .build(cx),
            ),
    );

    col()
        .key("scans-wizard")
        .w_full()
        .grow(1.0)
        .h_full()
        .child(header)
        .child(form)
}

fn crawl_options_panel(cx: &Cx, w: &WizardState) -> El<App> {
    let t = cx.theme();
    let tk = Tokens::of(t);
    col()
        .w_full()
        .shrink(0.0)
        .gap(tk.gap)
        .child(role::body_strong(t, "Crawl options"))
        .child(
            wrap_row()
                .w_full()
                .gap(tk.gap)
                .align(Align::End)
                .child(num_input(
                    cx,
                    "scans-crawl-depth",
                    "Max depth",
                    w.crawl_max_depth.clone(),
                    88.0,
                    |app, v| app.scans.wizard.crawl_max_depth = v,
                ))
                .child(num_input(
                    cx,
                    "scans-crawl-pages",
                    "Max pages",
                    w.crawl_max_pages.clone(),
                    96.0,
                    |app, v| app.scans.wizard.crawl_max_pages = v,
                ))
                .child(num_input(
                    cx,
                    "scans-crawl-timeout",
                    "Timeout (ms)",
                    w.crawl_timeout_ms.clone(),
                    112.0,
                    |app, v| app.scans.wizard.crawl_timeout_ms = v,
                ))
                .child(check_row(
                    cx,
                    "scans-crawl-robots",
                    "Respect robots.txt",
                    w.crawl_respect_robots,
                    |app, on| app.scans.wizard.crawl_respect_robots = on,
                )),
        )
}

fn browser_options_panel(cx: &Cx, w: &WizardState) -> El<App> {
    let t = cx.theme();
    let tk = Tokens::of(t);
    col()
        .w_full()
        .shrink(0.0)
        .gap(tk.gap)
        .child(role::body_strong(t, "Browser crawl options"))
        .child(role::body(
            t,
            "Launches headless Chrome/Chromium/Edge/Brave through Penta's running MITM proxy.",
        ))
        .child(
            wrap_row()
                .w_full()
                .gap(tk.gap)
                .align(Align::End)
                .child(num_input(
                    cx,
                    "scans-browser-pages",
                    "Max pages",
                    w.browser_max_pages.clone(),
                    96.0,
                    |app, v| app.scans.wizard.browser_max_pages = v,
                ))
                .child(num_input(
                    cx,
                    "scans-browser-depth",
                    "Max depth",
                    w.browser_max_depth.clone(),
                    88.0,
                    |app, v| app.scans.wizard.browser_max_depth = v,
                ))
                .child(num_input(
                    cx,
                    "scans-browser-timeout",
                    "Page timeout (ms)",
                    w.browser_page_timeout_ms.clone(),
                    128.0,
                    |app, v| app.scans.wizard.browser_page_timeout_ms = v,
                )),
        )
        .child(check_row(
            cx,
            "scans-browser-click",
            "Click buttons and script links (skips destructive labels)",
            w.browser_click_elements,
            |app, on| app.scans.wizard.browser_click_elements = on,
        ))
        .child(check_row(
            cx,
            "scans-browser-dom",
            "Report DOM sources reaching sinks (DOM XSS)",
            w.browser_dom_hooks,
            |app, on| app.scans.wizard.browser_dom_hooks = on,
        ))
}

fn discovery_options_panel(cx: &Cx, w: &WizardState) -> El<App> {
    let t = cx.theme();
    let tk = Tokens::of(t);
    col()
        .w_full()
        .shrink(0.0)
        .gap(tk.gap)
        .child(role::body_strong(t, "Content discovery options"))
        .child(
            col()
                .w_full()
                .gap(space::XS)
                .child(role::label(
                    t,
                    "Wordlist (one name per line; empty uses Penta's built-in list)",
                ))
                .child(
                    Textarea::new(
                        "scans-discovery-wordlist",
                        "Discovery wordlist",
                        w.discovery_wordlist_text.clone(),
                    )
                    .placeholder("admin\n.env\nbackup.zip")
                    .min_height(tk.control_h * 3.0)
                    .on_change(|app: &mut App, _, v| app.scans.wizard.discovery_wordlist_text = v)
                    .build(cx),
                ),
        )
        .child(
            col()
                .w_full()
                .gap(space::XS)
                .child(role::label(t, "Extensions (comma-separated)"))
                .child(
                    ui::field(
                        cx,
                        "scans-discovery-ext",
                        "Extensions",
                        w.discovery_extensions_text.clone(),
                    )
                    .placeholder("php, bak, old, json")
                    .on_change(|app: &mut App, _, v| app.scans.wizard.discovery_extensions_text = v)
                    .build(cx)
                    .w_full(),
                ),
        )
        .child(
            wrap_row()
                .w_full()
                .gap(tk.gap)
                .align(Align::End)
                .child(num_input(
                    cx,
                    "scans-discovery-depth",
                    "Max depth",
                    w.discovery_max_depth.clone(),
                    88.0,
                    |app, v| app.scans.wizard.discovery_max_depth = v,
                ))
                .child(num_input(
                    cx,
                    "scans-discovery-maxreq",
                    "Max requests",
                    w.discovery_max_requests.clone(),
                    112.0,
                    |app, v| app.scans.wizard.discovery_max_requests = v,
                ))
                .child(num_input(
                    cx,
                    "scans-discovery-conc",
                    "Concurrency",
                    w.discovery_concurrency.clone(),
                    96.0,
                    |app, v| app.scans.wizard.discovery_concurrency = v,
                )),
        )
}

fn api_options_panel(cx: &Cx, w: &WizardState) -> El<App> {
    let t = cx.theme();
    let tk = Tokens::of(t);
    let headers_err = parse_header_lines(&w.api_headers_text).err();

    let mut panel = col()
        .w_full()
        .shrink(0.0)
        .gap(tk.gap)
        .child(role::body_strong(t, "API schema options"))
        .child(
            col()
                .w_full()
                .gap(space::XS)
                .child(role::label(
                    t,
                    "API definition (OpenAPI / Swagger JSON or YAML, or GraphQL schema)",
                ))
                .child(
                    Textarea::new(
                        "scans-api-spec",
                        "API schema definition",
                        w.api_spec_text.clone(),
                    )
                    .placeholder("openapi: 3.0.0\ninfo:\n  title: API\n  version: '1.0'\npaths: {}")
                    .min_height(tk.control_h * 5.0)
                    .on_change(|app: &mut App, _, v| app.scans.wizard.api_spec_text = v)
                    .build(cx),
                ),
        )
        .child(
            col()
                .w_full()
                .gap(space::XS)
                .child(role::label(t, "Base URL override"))
                .child(
                    ui::field(cx, "scans-api-base", "API base URL", w.api_base_url.clone())
                        .placeholder("https://api.example.test (empty = spec servers)")
                        .on_change(|app: &mut App, _, v| app.scans.wizard.api_base_url = v)
                        .build(cx)
                        .w_full(),
                ),
        )
        .child(
            col()
                .w_full()
                .gap(space::XS)
                .child(role::label(t, "Extra headers (one 'Name: value' per line)"))
                .child(
                    Textarea::new(
                        "scans-api-headers",
                        "Extra API headers",
                        w.api_headers_text.clone(),
                    )
                    .placeholder("Authorization: Bearer ...")
                    .min_height(tk.control_h * 2.5)
                    .on_change(|app: &mut App, _, v| app.scans.wizard.api_headers_text = v)
                    .build(cx),
                ),
        );

    if let Some(err) = headers_err {
        panel = panel.child(Banner::callout("scans-api-hdr-err", Tone::Danger, err).build(cx));
    }

    panel = panel
        .child(check_row(
            cx,
            "scans-api-cors",
            "Probe CORS with a foreign Origin",
            w.api_probe_cors,
            |app, on| app.scans.wizard.api_probe_cors = on,
        ))
        .child(check_row(
            cx,
            "scans-api-gql",
            "Probe GraphQL introspection",
            w.api_probe_graphql,
            |app, on| app.scans.wizard.api_probe_graphql = on,
        ))
        .child(check_row(
            cx,
            "scans-api-unsafe",
            "Include state-changing methods (POST, PUT, PATCH, DELETE)",
            w.api_include_unsafe,
            |app, on| app.scans.wizard.api_include_unsafe = on,
        ));

    if w.api_include_unsafe {
        panel = panel.child(
            Banner::callout(
                "scans-api-unsafe-warn",
                Tone::Warning,
                "State-changing endpoints will be sent with sample bodies and can modify live data.",
            )
            .build(cx),
        );
    }

    panel.child(check_row(
        cx,
        "scans-api-audit",
        "Also run active audit checks on these endpoints",
        w.api_active_audit,
        |app, on| app.scans.wizard.api_active_audit = on,
    ))
}

fn desync_options_panel(cx: &Cx, w: &WizardState) -> El<App> {
    let t = cx.theme();
    let tk = Tokens::of(t);
    col()
        .w_full()
        .shrink(0.0)
        .gap(tk.gap)
        .child(role::body_strong(t, "HTTP request smuggling probes"))
        .child(num_input(
            cx,
            "scans-desync-timeout",
            "Probe timeout (ms)",
            w.desync_timeout_ms.clone(),
            120.0,
            |app, v| app.scans.wizard.desync_timeout_ms = v,
        ))
        .child(check_row(
            cx,
            "scans-desync-clte",
            "CL.TE (front-end Content-Length, back-end Transfer-Encoding)",
            w.desync_cl_te,
            |app, on| app.scans.wizard.desync_cl_te = on,
        ))
        .child(check_row(
            cx,
            "scans-desync-tecl",
            "TE.CL (front-end Transfer-Encoding, back-end Content-Length)",
            w.desync_te_cl,
            |app, on| app.scans.wizard.desync_te_cl = on,
        ))
        .child(check_row(
            cx,
            "scans-desync-cl0",
            "CL.0 (back-end ignores Content-Length on body)",
            w.desync_cl_0,
            |app, on| app.scans.wizard.desync_cl_0 = on,
        ))
        .child(
            Banner::callout(
                "scans-desync-warn",
                Tone::Warning,
                "Sends malformed HTTP/1.1 framing probes. Run only against authorised systems.",
            )
            .build(cx),
        )
}

fn param_options_panel(cx: &Cx, w: &WizardState) -> El<App> {
    let t = cx.theme();
    let tk = Tokens::of(t);
    col()
        .w_full()
        .shrink(0.0)
        .gap(tk.gap)
        .child(role::body_strong(t, "Parameter miner options"))
        .child(check_row(
            cx,
            "scans-param-query",
            "Query string parameters",
            w.param_query,
            |app, on| app.scans.wizard.param_query = on,
        ))
        .child(check_row(
            cx,
            "scans-param-headers",
            "Request headers",
            w.param_headers,
            |app, on| app.scans.wizard.param_headers = on,
        ))
        .child(check_row(
            cx,
            "scans-param-body",
            "Form / JSON body parameters",
            w.param_body,
            |app, on| app.scans.wizard.param_body = on,
        ))
        .child(
            col()
                .w_full()
                .gap(space::XS)
                .child(role::label(
                    t,
                    "Extra parameter names (one per line, added to built-in list)",
                ))
                .child(
                    Textarea::new(
                        "scans-param-words",
                        "Extra parameter names",
                        w.param_extra_words_text.clone(),
                    )
                    .placeholder("debug\nadmin\nredirect_uri")
                    .min_height(tk.control_h * 2.5)
                    .on_change(|app: &mut App, _, v| app.scans.wizard.param_extra_words_text = v)
                    .build(cx),
                ),
        )
        .child(
            wrap_row()
                .w_full()
                .gap(tk.gap)
                .align(Align::End)
                .child(num_input(
                    cx,
                    "scans-param-batch",
                    "Batch size (1-128)",
                    w.param_batch_size.clone(),
                    112.0,
                    |app, v| app.scans.wizard.param_batch_size = v,
                ))
                .child(num_input(
                    cx,
                    "scans-param-maxreq",
                    "Max requests",
                    w.param_max_requests.clone(),
                    112.0,
                    |app, v| app.scans.wizard.param_max_requests = v,
                )),
        )
}

fn audit_options_panel(cx: &Cx, w: &WizardState, size: Size) -> El<App> {
    let t = cx.theme();
    let tk = Tokens::of(t);

    let strat_idx = STRATEGIES
        .iter()
        .position(|(s, _)| *s == w.audit_strategy)
        .unwrap_or(1);
    let strategy_seg = ui::segmented(
        "scans-audit-strategy",
        "Audit intensity",
        STRATEGIES.iter().map(|(_, lbl)| *lbl),
    )
    .selected(Some(strat_idx))
    .on_select(|app: &mut App, _, i| {
        app.scans.wizard.strategy_open = false;
        if let Some(&(s, _)) = STRATEGIES.get(i) {
            app.scans.wizard.audit_strategy = s;
        }
    })
    .fold(size, w.strategy_open, |app: &mut App, open| {
        app.scans.wizard.strategy_open = open;
    })
    .build(cx);

    let mut checks_grid = wrap_row().w_full().gap(tk.gap).align(Align::Center);
    for check_id in CheckId::ALL {
        let on = w.audit_checks.contains(&check_id);
        let key = format!("scans-check-{}", check_id.slug());
        checks_grid = checks_grid.child(check_row(
            cx,
            &key,
            check_label(check_id),
            on,
            move |app, enabled| {
                let list = &mut app.scans.wizard.audit_checks;
                if enabled {
                    if !list.contains(&check_id) {
                        list.push(check_id);
                    }
                } else {
                    list.retain(|&c| c != check_id);
                }
            },
        ));
    }

    let oast_caption = match (&w.oast_http_base, &w.oast_dns_zone) {
        (Some(http), Some(dns)) => format!("Collaborator active: HTTP {http} · DNS *.{dns}"),
        (Some(http), None) => format!("Collaborator HTTP active: {http}"),
        (None, Some(dns)) => format!("Collaborator DNS active: *.{dns}"),
        (None, None) => {
            "Collaborator catchers are stopped; start them in the Collaborator pane for OAST probes."
                .to_string()
        }
    };

    col()
        .w_full()
        .shrink(0.0)
        .gap(tk.gap)
        .child(role::body_strong(t, "Active audit options"))
        .child(
            wrap_row()
                .w_full()
                .gap(tk.gap)
                .align(Align::Center)
                .child(role::label(t, "Intensity"))
                .child(strategy_seg)
                .child(
                    role::caption(t, strategy_help(w.audit_strategy))
                        .tooltip(strategy_help(w.audit_strategy))
                        .min_w(0.0),
                ),
        )
        .child(
            row()
                .w_full()
                .gap(tk.gap)
                .align(Align::Center)
                .child(role::label(
                    t,
                    format!("Checks ({}/{})", w.audit_checks.len(), CheckId::ALL.len()),
                ))
                .child(el().grow(1.0))
                .child(
                    ui::button(cx, "scans-checks-all", "All", Kind::Ghost)
                        .on_press(|app: &mut App, _| {
                            app.scans.wizard.audit_checks = CheckId::ALL.to_vec();
                        })
                        .build(cx),
                )
                .child(
                    ui::button(cx, "scans-checks-none", "None", Kind::Ghost)
                        .on_press(|app: &mut App, _| app.scans.wizard.audit_checks.clear())
                        .build(cx),
                ),
        )
        .child(checks_grid)
        .child(role::caption(
            t,
            "Enabled workspace YAML active templates run automatically alongside built-in checks.",
        ))
        .child(
            wrap_row()
                .w_full()
                .gap(tk.gap)
                .align(Align::End)
                .child(num_input(
                    cx,
                    "scans-audit-maxreq",
                    "Max requests",
                    w.audit_max_requests.clone(),
                    112.0,
                    |app, v| app.scans.wizard.audit_max_requests = v,
                ))
                .child(num_input(
                    cx,
                    "scans-audit-delay",
                    "Delay probe (s)",
                    w.audit_time_delay_secs.clone(),
                    112.0,
                    |app, v| app.scans.wizard.audit_time_delay_secs = v,
                ))
                .child(
                    col()
                        .w(200.0)
                        .grow(1.0)
                        .gap(space::XS)
                        .child(role::label(t, "Headers to test (comma-separated)"))
                        .child(
                            ui::field(
                                cx,
                                "scans-audit-headers",
                                "Headers to test",
                                w.audit_headers_text.clone(),
                            )
                            .placeholder("User-Agent, Referer")
                            .on_change(|app: &mut App, _, v| {
                                app.scans.wizard.audit_headers_text = v;
                            })
                            .build(cx)
                            .w_full(),
                        ),
                ),
        )
        .child(check_row(
            cx,
            "scans-wizard-oast",
            "Use Collaborator OAST (out-of-band HTTP/DNS probes)",
            w.use_oast,
            |app, on| app.scans.wizard.use_oast = on,
        ))
        .child(
            role::caption(t, oast_caption.clone())
                .tooltip(oast_caption)
                .min_w(0.0),
        )
}
