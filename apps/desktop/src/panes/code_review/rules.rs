//! Rules section: the built-in rules, the variant rule and its run, the source routes.

use super::*;

pub(super) fn extract_and_correlate_routes_action(app: &mut App) {
    let root = app.code_review.opened_repo_root.clone().or_else(|| {
        let trimmed = app.code_review.repo_path.trim();
        (!trimmed.is_empty()).then(|| PathBuf::from(trimmed))
    });
    let Some(root) = root else {
        app.code_review.routes_error =
            Some("Open or enter a repository path first to extract routes.".to_string());
        return;
    };
    let store = app.host.as_ref().map(|h| h.store.clone());
    app.code_review.routes_busy = true;
    app.code_review.routes_error = None;
    app.spawn(
        async move {
            tokio::task::spawn_blocking(move || {
                let repo = ConfinedRepo::open(&root).map_err(|e| e.to_string())?;
                let canonical_root = repo.root_path().to_path_buf();
                let routes = extract_repo_routes(&repo).map_err(|e| e.to_string())?;
                let (graph, traffic) = if let Some(store) = store {
                    let graph = store.load_asset_graph().unwrap_or_default();
                    // All of History: a route is matched however long ago it was called.
                    let traffic = store
                        .list_site_exchanges()
                        .unwrap_or_default()
                        .into_iter()
                        .map(|e| domain::TrafficRecord {
                            id: e.id,
                            timestamp_ms: e.timestamp_ms,
                            method: e.method,
                            host: e.host,
                            path: e.path,
                            status_code: e.status_code,
                            scheme: e.scheme,
                            tool: e.tool,
                            ..domain::TrafficRecord::default()
                        })
                        .collect();
                    (graph, traffic)
                } else {
                    (domain::AssetGraph::default(), Vec::new())
                };
                let index = correlate_routes_with_blackbox(&routes, &graph, &traffic);
                Ok::<_, String>((canonical_root, routes, index))
            })
            .await
            .map_err(|e| e.to_string())?
        },
        |app, _, res| {
            app.code_review.routes_busy = false;
            match res {
                Ok((root, routes, index)) => {
                    let route_count = routes.len();
                    let matched_count = index
                        .correlations
                        .iter()
                        .filter(|c| !c.matched_traffic.is_empty() || !c.matched_assets.is_empty())
                        .count();
                    app.code_review.opened_repo_root = Some(root);
                    app.code_review.routes = routes;
                    app.code_review.selected_route =
                        (!index.correlations.is_empty()).then_some(0);
                    app.code_review.route_index = Some(index);
                    app.code_review.routes_error = None;
                    app.toast(
                        Tone::Success,
                        format!(
                            "Extracted {}; {matched_count} correlated with workspace traffic/assets.",
                            ui::count_label(route_count, "route", "routes")
                        ),
                    );
                }
                Err(err) => {
                    app.code_review.routes_error = Some(err.clone());
                    app.toast(Tone::Danger, format!("Route extraction failed: {err}"));
                }
            }
        },
    );
}

pub(super) fn current_variant_input(st: &State) -> VariantFindingInput {
    let sink_kind = sink_kind_from_index(st.variant_sink_idx);
    let severity = SEVERITY_OPTIONS
        .get(st.variant_severity_idx)
        .copied()
        .unwrap_or("high")
        .to_string();
    let line = st.variant_line.trim().parse::<u32>().unwrap_or(1).max(1);
    VariantFindingInput {
        finding_id: st.variant_finding_id.trim().to_string(),
        title: st.variant_title.trim().to_string(),
        severity,
        vuln_class: sink_kind.default_cwe().to_string(),
        file_path: st.variant_file_path.trim().to_string(),
        line,
        sink_snippet: st.variant_snippet.clone(),
        language_hint: None,
        sink_kind: Some(sink_kind),
    }
}

pub(super) fn generate_opengrep_rule_action(app: &mut App) {
    let input = current_variant_input(&app.code_review);
    match generate_opengrep_rule(&input) {
        Ok(rule) => {
            app.toast(
                Tone::Success,
                format!("Generated Opengrep rule '{}'.", rule.rule_id),
            );
            set_generated_rule(&mut app.code_review, rule);
            app.code_review.variant_error = None;
            app.code_review.rule_dialog_open = false;
        }
        Err(err) => {
            app.code_review.variant_error = Some(err.to_string());
            app.toast(Tone::Danger, format!("Rule generation failed: {err}"));
        }
    }
}

/// Show `rule`.
pub(super) fn set_generated_rule(st: &mut State, rule: OpengrepVariantRule) {
    st.generated_rule = Some(rule);
}

pub(super) const ROUTE_COLS: [grid::Col<'static>; 5] = [
    grid::Col::text("Method", 72.0),
    grid::Col::fill("Path", 120.0),
    grid::Col::text("Framework", 88.0),
    grid::Col::num("Traffic", 64.0),
    grid::Col::num("Assets", 56.0),
];

/// The routes' body, the strip naming its columns (only when there are rows) and the chosen
/// route's detail strip.
pub(super) fn routes_parts(app: &App, cx: &Cx) -> (El<App>, Option<El<App>>, Option<El<App>>) {
    let ink = grid::Ink::under_strip(cx.theme(), ui::Surface::Island);
    let t = cx.theme();
    let st = &app.code_review;
    if st.routes_busy {
        return (
            ui::loading_state(cx, "code-review-routes-loading", "Extracting routes…"),
            None,
            None,
        );
    }
    if let Some(err) = &st.routes_error {
        return (
            ui::error_state(cx, "code-review-routes-error", err, |s: &mut App, _| {
                extract_and_correlate_routes_action(s)
            }),
            None,
            None,
        );
    }
    let Some(index) = &st.route_index else {
        return (
            ui::empty_state(
                cx,
                "code-review-routes-empty",
                "No routes yet",
                Some(
                    "Extract the repository's routes to match them with captured traffic and assets.",
                ),
                Some(
                    ui::button(
                        cx,
                        "code-review-routes-extract-inline",
                        "Extract routes",
                        Kind::Quiet,
                    )
                    .icon(Builtin::Refresh)
                    .on_press(|s: &mut App, _| extract_and_correlate_routes_action(s))
                    .build(cx),
                ),
            ),
            None,
            None,
        );
    };
    if index.correlations.is_empty() {
        return (
            ui::empty_state(
                cx,
                "code-review-routes-none",
                "No routes found",
                Some(
                    "Supported: Express, Fastify, Next.js, Axum, Actix, Rocket, FastAPI, Flask, Django, Go net/http, Gin, Chi and Spring.",
                ),
                None,
            ),
            None,
            None,
        );
    }
    let rows = index
        .correlations
        .iter()
        .take(MAX_ROUTE_ROWS)
        .enumerate()
        .map(|(idx, corr)| {
            let r = &corr.route;
            grid::Table::new(&ink, &ROUTE_COLS)
                .row(
                    st.selected_route == Some(idx),
                    vec![
                        Some(ui::text::method(t, &r.method.to_string())),
                        Some(grid::mono(&ink, r.normalized_path.clone(), ink.body)),
                        Some(grid::words(
                            &ink,
                            r.framework.as_str().to_string(),
                            ink.body,
                        )),
                        Some(grid::figure(&ink, corr.matched_traffic.len().to_string())),
                        Some(grid::figure(&ink, corr.matched_assets.len().to_string())),
                    ],
                )
                .key(format!("code-review-route-{idx}"))
                .on_press(move |s: &mut App| s.code_review.selected_route = Some(idx))
        })
        .collect();
    let count = if st.routes.len() > MAX_ROUTE_ROWS {
        format!("{MAX_ROUTE_ROWS} of {} routes", st.routes.len())
    } else {
        ui::count_label(st.routes.len(), "route", "routes")
    };
    let columns = grid::Table::new(&ink, &ROUTE_COLS);
    let bar = columns.strip(t, "code-review-routes-pane-strip");
    let table = columns.body(
        cx,
        "code-review-routes",
        "code-review-routes-scroll",
        rows,
        Some(count),
    );
    let Some(corr) = st.selected_route.and_then(|i| index.correlations.get(i)) else {
        return (table, Some(bar), None);
    };
    let loc = format!("{}:{}", corr.route.file_path, corr.route.line);
    let mut strip = ui::strip(cx, "code-review-route-detail")
        .child(ui::text::data(t, loc.clone()).min_w(0.0).tooltip(loc));
    if corr.matched_traffic.is_empty() {
        strip = strip.child(
            ui::text::body(t, "No captured traffic matches this route.").color(t.colors.text_muted),
        );
    }
    for tm in corr.matched_traffic.iter().take(3) {
        let hit = format!(
            "Request {}: {} {}{}, status {}, {}% confidence",
            tm.traffic_id, tm.method, tm.host, tm.raw_path, tm.status_code, tm.confidence
        );
        strip = strip.child(ui::text::caption(t, hit.clone()).min_w(0.0).tooltip(hit));
    }
    (table, Some(bar), Some(strip))
}

pub(super) fn rule_dialog(app: &App, cx: &Cx) -> Vec<El<App>> {
    let st = &app.code_review;
    if !st.rule_dialog_open {
        return Vec::new();
    }
    let tk = Tokens::of(cx.theme());
    let size = Size::Regular;
    let text_row =
        |key: &str, label: &str, help: &str, value: &str, w: f32, set: fn(&mut State, String)| {
            ui::form::row(
                cx,
                &format!("{key}-row"),
                size,
                label,
                help,
                ui::field(cx, key, label, value.to_string())
                    .on_change(move |s: &mut App, _, v| set(&mut s.code_review, v))
                    .build(cx)
                    .w(w),
            )
        };
    let rows = ui::form::rows(
        cx,
        "code-review-variant-form",
        [
            text_row(
                "code-review-variant-id",
                "Finding ID",
                "",
                &st.variant_finding_id,
                160.0,
                |s, v| s.variant_finding_id = v,
            ),
            text_row(
                "code-review-variant-title",
                "Title",
                "",
                &st.variant_title,
                240.0,
                |s, v| s.variant_title = v,
            ),
            text_row(
                "code-review-variant-file",
                "File",
                "Where the finding was confirmed.",
                &st.variant_file_path,
                240.0,
                |s, v| s.variant_file_path = v,
            ),
            text_row(
                "code-review-variant-line",
                "Line",
                "",
                &st.variant_line,
                80.0,
                |s, v| s.variant_line = v,
            ),
            ui::form::row(
                cx,
                "code-review-variant-sev-row",
                size,
                "Severity",
                "",
                ui::select("code-review-variant-sev", "Severity")
                    .options(SEVERITY_OPTIONS.map(ui::text::capitalize))
                    .selected(Some(st.variant_severity_idx))
                    .open(st.variant_severity_open)
                    .on_open(|s: &mut App, open| s.code_review.variant_severity_open = open)
                    .on_choose(|s, idx| s.code_review.variant_severity_idx = idx)
                    .build(cx),
            ),
            ui::form::row(
                cx,
                "code-review-variant-sink-row",
                size,
                "Sink family",
                "The kind of sink the rule looks for.",
                ui::select("code-review-variant-sink", "Sink family")
                    .options(SINK_KIND_OPTIONS)
                    .selected(Some(st.variant_sink_idx))
                    .open(st.variant_sink_open)
                    .on_open(|s: &mut App, open| s.code_review.variant_sink_open = open)
                    .on_choose(|s, idx| s.code_review.variant_sink_idx = idx)
                    .build(cx),
            ),
            ui::form::stacked(
                cx,
                "code-review-variant-snippet-row",
                "Sink snippet",
                "The vulnerable call as it appears in the code.",
                ui::text_area(
                    "code-review-variant-snippet",
                    "Sink snippet",
                    st.variant_snippet.clone(),
                )
                .mono()
                .min_height(64.0)
                .on_change(|s: &mut App, _, v| s.code_review.variant_snippet = v)
                .build(cx),
            ),
        ],
    );
    let body = col()
        .key("code-review-variant-dialog-body")
        .w_full()
        .gap(tk.block)
        .child(rows)
        .children(st.variant_error.as_ref().map(|err| {
            ui::form::error(cx.theme(), "code-review-variant-dialog-error", &err.clone())
        }))
        .child(
            ui::button_row("code-review-variant-actions")
                .at_end()
                .button("code-review-variant-cancel", "Cancel", Kind::Ghost, |b| {
                    b.on_press(|s: &mut App, _| s.code_review.rule_dialog_open = false)
                })
                .button(
                    "code-review-variant-dialog-generate",
                    "Generate rule",
                    Kind::Primary,
                    |b| b.on_press(|s: &mut App, _| generate_opengrep_rule_action(s)),
                )
                .build(cx),
        );
    Dialog::new("code-review-variant-dialog", "Confirmed finding")
        .size(DIALOG_W)
        .close_label("Close")
        .child(body)
        .initial_focus("code-review-variant-title:input")
        .on_dismiss(|s: &mut App, _| s.code_review.rule_dialog_open = false)
        .build(cx)
        .into()
}

// ---- Triage (W14) -------------------------------------------------------------------------

// ---- The section --------------------------------------------------------------------------

/// The header's tools: the view switch, then what the view runs.
pub(super) fn header_tools(
    app: &App,
    cx: &Cx,
    tools: ui::HeaderTools<App>,
) -> ui::HeaderTools<App> {
    let t = cx.theme();
    let st = &app.code_review;
    let labels = ["Built-in rules", "Variant rule", "Routes"];
    let folded = app.pane_width(cx, Pane::CodeReview) < 1100.0;
    let view = ui::segmented("code-review-rules-view", "Rules view", labels)
        .chrome()
        .selected(Some(match st.rules_view {
            RulesView::BuiltIn => 0,
            RulesView::Variant => 1,
            RulesView::Routes => 2,
        }))
        .on_select(|s: &mut App, _, i| {
            s.code_review.rules_view = match i {
                1 => RulesView::Variant,
                2 => RulesView::Routes,
                _ => RulesView::BuiltIn,
            };
            s.code_review.rules_view_open = false;
        })
        .fold(
            if folded { Size::Compact } else { Size::Wide },
            st.rules_view_open,
            |s, open| s.code_review.rules_view_open = open,
        )
        .build(cx);
    let w = if folded {
        ui::tool::select_w(t, &labels, 200.0)
    } else {
        crate::panes::intercept::table::segmented_w(t, &labels)
    };
    let tools = tools.control(view, w);
    match st.rules_view {
        RulesView::BuiltIn => tools,
        RulesView::Routes => {
            let busy = st.routes_busy;
            tools.primary(
                "code-review-extract-routes",
                if busy {
                    "Extracting routes…"
                } else {
                    "Extract routes"
                },
                Some(Builtin::Refresh),
                busy,
                |s: &mut App, _| extract_and_correlate_routes_action(s),
            )
        }
        RulesView::Variant => {
            let running = st.review.job == Some(state::Job::Opengrep);
            tools
                .tool(
                    "code-review-variant-generate",
                    "Generate Opengrep rule",
                    Builtin::CodeXml,
                    false,
                    |s: &mut App, _| generate_opengrep_rule_action(s),
                )
                .primary(
                    "code-review-run-opengrep",
                    if running {
                        "Running Opengrep…"
                    } else {
                        "Run with Opengrep"
                    },
                    Some(Builtin::Play),
                    running,
                    |s: &mut App, _| scan::run_opengrep_action(s),
                )
        }
    }
}

pub(super) fn view(app: &App, cx: &Cx, size: Size) -> El<App> {
    match app.code_review.rules_view {
        RulesView::BuiltIn => builtin_view(app, cx, size),
        RulesView::Variant => variant_view(app, cx),
        RulesView::Routes => {
            let (table, bar, strip) = routes_parts(app, cx);
            let span = (
                app.pane_width(cx, Pane::CodeReview),
                app.body_box(cx, Pane::CodeReview).1,
            );
            let routes = match bar {
                Some(bar) => ui::part("code-review-routes-pane")
                    .bar(bar)
                    .body([table])
                    .build(cx.theme()),
                None => ui::region(cx, "code-review-routes-pane", "Routes", Vec::new(), table),
            };
            over_detail(
                app,
                cx,
                "code-review-route-split",
                span,
                routes,
                strip.map(|s| ("Route", s)),
            )
        }
    }
}

/// The widest a rule's explanation runs: a line a person reads in one sweep.
const RULE_WORDS_W: f32 = 720.0;

const RULE_COLS: [grid::Col<'static>; 4] = [
    grid::Col::fill("Rule", 140.0),
    grid::Col::text("Severity", 88.0),
    grid::Col::text("Kind", 96.0),
    grid::Col::text("CWE", 80.0),
];

/// The rules the scan runs, each with what it covers and its limits.
fn builtin_view(app: &App, cx: &Cx, _size: Size) -> El<App> {
    let t = cx.theme();
    let ink = grid::Ink::under_strip(t, ui::Surface::Island);
    let st = &app.code_review;
    let rows = domain::review::RULES
        .iter()
        .enumerate()
        .map(|(i, r)| {
            let kind = match r.kind {
                domain::review::RuleKind::Pattern => "Pattern",
                domain::review::RuleKind::Taint => "Taint",
                domain::review::RuleKind::Diff => "Diff",
            };
            grid::Table::new(&ink, &RULE_COLS)
                .row(
                    st.selected_rule == i,
                    vec![
                        Some(grid::words(&ink, r.title.to_string(), ink.body)),
                        Some(ui::tag(
                            cx,
                            viewer::level_word(r.level),
                            viewer::level_tone(r.level),
                        )),
                        Some(grid::words(&ink, kind.to_string(), ink.muted)),
                        Some(grid::mono(&ink, r.cwe.to_string(), ink.muted)),
                    ],
                )
                .key(format!("code-review-rule-{i}"))
                .on_press(move |s: &mut App| s.code_review.selected_rule = i)
        })
        .collect();
    let table = grid::Table::new(&ink, &RULE_COLS);
    let list = ui::part("code-review-rules-pane")
        .bar(table.strip(t, "code-review-rules-pane-strip"))
        .body([table.body(
            cx,
            "code-review-rules",
            "code-review-rules-scroll",
            rows,
            Some(ui::count_label(
                domain::review::RULES.len(),
                "rule",
                "rules",
            )),
        )])
        .build(t);
    let detail = match domain::review::RULES.get(st.selected_rule) {
        // The rule's name and level lead, its id and languages under them; then the two
        // answers, each a named block of a readable width.
        Some(r) => {
            let block = |name: &str, words: &str| {
                col()
                    .w_full()
                    .max_w(RULE_WORDS_W)
                    .gap(space::XXS)
                    .child(ui::text::body_strong(t, name.to_string()))
                    .child(ui::text::body(t, words.to_string()))
            };
            ui::strip(cx, "code-review-rule-detail")
                .gap(space::MD)
                .child(
                    col()
                        .w_full()
                        .gap(space::XS)
                        .child(ui::strip_head(
                            cx,
                            vec![
                                ui::text::title(t, r.title.to_string()).min_w(0.0),
                                ui::tag(
                                    cx,
                                    viewer::level_word(r.level),
                                    viewer::level_tone(r.level),
                                ),
                            ],
                            Vec::new(),
                        ))
                        .child(
                            weft::row()
                                .w_full()
                                .gap(space::SM)
                                .align(weft::Align::Center)
                                .child(ui::text::data_muted(t, r.id.to_string()))
                                .child(ui::text::data_muted(t, r.cwe.to_string()))
                                .child(ui::text::label(t, r.languages.to_string())),
                        ),
                )
                .child(block("What it finds", r.what))
                .child(block("What it does not see", r.limits))
        }
        None => ui::strip(cx, "code-review-rule-detail"),
    };
    let detail = ui::region(
        cx,
        "code-review-rule-pane",
        "What the rule does",
        Vec::new(),
        col()
            .w_full()
            .grow(1.0)
            .h(0.0)
            .fade_scroll_y(cx, "code-review-rule-scroll", ui::Surface::Island)
            .child(detail),
    );
    split(
        app,
        cx,
        "code-review-rules-body",
        (grid::cols_w(&RULE_COLS), 0.0),
        (list, detail),
    )
}

/// The variant rule generated from a confirmed finding, and the button that runs it.
fn variant_view(app: &App, cx: &Cx) -> El<App> {
    let t = cx.theme();
    let tk = Tokens::of(t);
    let st = &app.code_review;
    let edit = ui::button(cx, "code-review-variant-edit", "Edit finding", Kind::Quiet)
        .icon(Builtin::Pencil)
        .on_press(|s: &mut App, _| {
            s.code_review.variant_error = None;
            s.code_review.rule_dialog_open = true;
        })
        .build(cx);
    let mut trailing = Vec::new();
    if let Some(rule) = &st.generated_rule {
        trailing.push(ui::text::caption(
            t,
            format!("{}, {}", rule.sink_kind.as_str(), rule.languages.join(", ")),
        ));
    }
    trailing.push(edit);
    if let Some(rule) = &st.generated_rule {
        let yaml = rule.yaml.clone();
        trailing.push(
            ui::icon_button(
                cx,
                "code-review-variant-copy-yaml",
                "Copy YAML",
                Builtin::Copy,
            )
            .on_press(move |s: &mut App, act: &mut Act| {
                act.copy(yaml.clone());
                s.toast(Tone::Success, "Copied Opengrep YAML rule.");
            })
            .build(cx),
        );
    }
    let rule_body = match &st.generated_rule {
        Some(rule) => {
            let editor = CodeEditor::new(
                "code-review-variant-yaml-view",
                "Generated Opengrep YAML rule",
                rule.yaml.clone(),
            )
            .language("yaml")
            .read_only(true);
            ui::code_editor(cx, "code-review-variant-yaml", editor)
        }
        None => ui::empty_state(
            cx,
            "code-review-variant-empty",
            "No rule yet",
            Some(
                "Describe a confirmed finding with Edit finding, then generate its Opengrep rule from the header.",
            ),
            None,
        ),
    };
    let rule_title = st
        .generated_rule
        .as_ref()
        .map_or("Rule", |r| r.rule_id.as_str());
    let rule = ui::region(
        cx,
        "code-review-variant-pane",
        rule_title,
        trailing,
        rule_body,
    )
    .grow(1.0)
    .h(0.0);
    let run = opengrep_strip(app, cx);
    let mut out = col()
        .key("code-review-variant-body")
        .w_full()
        .grow(1.0)
        .h(0.0)
        .gap(tk.gap);
    out = out.child(rule).child(run);
    out
}

/// What running the rule with Opengrep did, or what it needs.
fn opengrep_strip(app: &App, cx: &Cx) -> El<App> {
    let t = cx.theme();
    let st = &app.code_review;
    let reported = st
        .review
        .items
        .iter()
        .filter(|i| i.f.engine == domain::review::Engine::Opengrep && !i.fixed)
        .count();
    let mut strip = ui::strip(cx, "code-review-opengrep").child(ui::text::caption(
        t,
        "Opengrep or Semgrep runs only when you press Run, in the sandbox, with no network, over the folder under review, with this rule and no other.",
    ).max_lines(3));
    if st.review.job == Some(state::Job::Opengrep) {
        strip = strip.child(ui::text::body(t, "Running Opengrep…"));
    } else if let Some(err) = &st.variant_error {
        strip = strip.child(ui::form::error(
            cx.theme(),
            "code-review-opengrep-error",
            &err.clone(),
        ));
    } else if st.review.opengrep_hint.is_none() && reported > 0 {
        strip = strip.child(ui::strip_head(
            cx,
            vec![ui::text::body(
                t,
                format!("Opengrep's last run left {reported} in the findings."),
            )],
            vec![
                ui::button(
                    cx,
                    "code-review-opengrep-show",
                    "Show in Review",
                    Kind::Quiet,
                )
                .icon(Builtin::Search)
                .on_press(|s: &mut App, _| {
                    s.code_review.tab = CodeReviewTab::Review;
                    s.code_review.review.left = state::LeftList::Findings;
                    s.code_review.review.filter = String::new();
                    s.code_review.review.refresh();
                })
                .build(cx),
            ],
        ));
    }
    strip
}
