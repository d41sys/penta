//! Check bench: one active check against one request.

use super::*;

pub(super) fn view_active_bench(app: &App, cx: &Cx, width: f32, size: Size) -> El<App> {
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
                .on_open(|app: &mut App, open| {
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
                .on_press(|app: &mut App, _| {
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
                .on_open(|app: &mut App, open| {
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
    let yaml_body = col()
        .key("extensions-bench-yaml-col")
        .w_full()
        .grow(1.0)
        .h(0.0)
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

    let yaml_pane = ui::part("extensions-bench-yaml-part")
        .title("Active check")
        .body([yaml_body])
        .build(t);

    let req_body = col()
        .key("extensions-bench-req-col")
        .w_full()
        .grow(1.0)
        .h(0.0)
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
                    .on_change(|app: &mut App, _, v| app.extensions.bench_origin = v)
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
                    .on_change(|app: &mut App, _, v| app.extensions.bench_extra_headers = v)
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

    let req_pane = ui::part("extensions-bench-req-part")
        .title("Request")
        .body([req_body])
        .build(t);

    let span = (width, app.below_toolbar(cx, Pane::Extensions));
    let vertical = split(app, "extensions-bench-split", span)
        .axis(ui::Axis::Vertical)
        .initial(0.55);
    let top_span = vertical.layout().first;
    let editors = split(app, "extensions-bench-edit-split", top_span)
        .stack(size == Size::Compact)
        .build(cx, yaml_pane, req_pane, |s| {
            s.extensions.splits.at("extensions-bench-edit-split")
        });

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
                    ui::button(cx, "extensions-bench-retry", "Try again", Kind::Quiet)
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
                    ui::form::value(t, verdict).color(color),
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
                    ui::form::value(t, baseline),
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
                                .child(role::label(t, ui::text::capitalize(&issue.severity)).color(
                                    ui::tool::tone_ink(t, ui::tool::severity_tone(&issue.severity)),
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
            let cols = [
                grid::Col::text("Insertion point", 140.0).drops(2),
                grid::Col::text("Match", 72.0),
                grid::Col::num("Status", 64.0).drops(1),
                grid::Col::num("Length", 80.0).drops(3),
                grid::Col::fill("Request", 160.0),
            ];
            let table = grid::Table::new(&ink, &cols).fit(results_w);
            let rows: Vec<El<App>> = report
                .steps
                .iter()
                .enumerate()
                .map(|(idx, step)| {
                    let req = format!("{} {}", step.method, step.url);
                    let tip = format!("Payload {}\n{}", step.payload, step.evidence);
                    table
                        .row(
                            false,
                            [
                                Some(grid::words(
                                    &ink,
                                    step.insertion_point
                                        .clone()
                                        .unwrap_or_else(|| "Request".to_string()),
                                    ink.body,
                                )),
                                Some(if step.matched {
                                    grid::words(&ink, "Match", t.colors.warning)
                                } else {
                                    grid::words(&ink, "None", ink.muted)
                                }),
                                Some(grid::figure(
                                    &ink,
                                    step.status
                                        .map_or_else(|| "—".to_string(), |c| c.to_string()),
                                )),
                                Some(grid::figure(&ink, step.length.to_string())),
                                Some(grid::mono(&ink, req, ink.body).tooltip(tip)),
                            ],
                        )
                        .key(format!("extensions-bench-step-{idx}"))
                })
                .collect();
            results = results.child(
                col()
                    .key("extensions-bench-steps-section")
                    .w_full()
                    .gap(tk.gap)
                    .child(ui::text::title(t, "Probe steps"))
                    .child(table.head())
                    .children(rows),
            );
        }
    } else {
        results = results.child(
            role::body(t, "Run sends the check's probes to the target and shows the baseline, each probe and the proof. Nothing is saved as a finding.")
                .color(t.colors.text_muted),
        );
    }

    let results_part = ui::part("extensions-bench-results-part")
        .title("Results")
        .body([col()
            .w_full()
            .grow(1.0)
            .h(0.0)
            .fade_scroll_y(cx, "extensions-bench-results-scroll", ui::Surface::Island)
            .child(results)])
        .build(t);
    col()
        .key("extensions-bench-tab")
        .grow(1.0)
        .h(0.0)
        .w_full()
        .child(bar)
        .child(
            vertical
                .build(cx, editors.w_full().grow(1.0).h(0.0), results_part, |s| {
                    s.extensions.splits.at("extensions-bench-split")
                })
                .grow(1.0)
                .h(0.0),
        )
}
