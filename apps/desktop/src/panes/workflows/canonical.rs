use super::*;

pub(super) fn view_canonical(app: &App, cx: &Cx, size: Size, pane_w: f32) -> El<App> {
    let t = cx.theme();
    let tk = Tokens::of(t);
    let st = &app.workflows;
    let shown = shown_workflows(st);
    let selected = selected_workflow(st);

    let search_w = if size == Size::Compact { 160.0 } else { 240.0 };
    let search = ui::field(
        cx,
        "workflows-search",
        "Search workflows",
        st.query.as_str(),
    )
    .placeholder("Search workflows")
    .on_change(|s: &mut App, _, v| s.workflows.query = v)
    .build(cx)
    .w(search_w);
    let mut suites = vec!["All suites".to_string()];
    suites.extend(ALL_SUITES.iter().map(|s| suite_short_name(*s).to_string()));
    let suite_at = st
        .suite_filter
        .and_then(|f| ALL_SUITES.iter().position(|s| *s == f))
        .map_or(0, |i| i + 1);
    let suite_select = ui::select("workflows-suite-filter", "Suite")
        .options(suites)
        .selected(Some(suite_at))
        .open(st.suite_open)
        .on_open(|s: &mut App, o| s.workflows.suite_open = o)
        .on_choose(|s, i| {
            s.workflows.suite_open = false;
            filter_suite(s, i.checked_sub(1).and_then(|i| ALL_SUITES.get(i).copied()));
        })
        .max_w(200.0)
        .build(cx);
    let count = format!("{} of {}", shown.len(), st.workflows.len());
    let count_w = ui::text_w(tk.text.label.size, &count);
    let bar = ui::toolbar("workflows-toolbar", pane_w)
        .start(Item::new(search, search_w))
        .start(Item::new(suite_select, 200.0).fold(
            1,
            MenuOption::new("Show all suites").on_press(|s: &mut App, _| filter_suite(s, None)),
        ))
        .end(Item::new(ui::text::label(t, count.clone()), count_w).fold_info(2, count))
        .build(app, cx);

    let split = ui::split(
        "workflows-canonical-split",
        "Drag to resize",
        &st.splits.get("workflows-canonical-split"),
        app.body_span(cx, Pane::Workflows),
    )
    .master(size);
    let list_w = split.layout().first.0;
    let cols = [
        grid::Col::fill("Workflow", 160.0),
        grid::Col::num("Steps", 64.0),
        grid::Col::text("Last run", 112.0).drops(1),
    ];
    let ink = grid::Ink::under_strip(t, ui::Surface::Island);
    let table = grid::Table::new(&ink, &cols).fit(list_w);
    let list_body = if shown.is_empty() {
        ui::empty_state(
            cx,
            "workflows-list-empty",
            "No workflows match",
            Some("Clear the search or show all suites."),
            Some(
                ui::button(cx, "workflows-list-clear", "Show all", Kind::Quiet)
                    .on_press(|s: &mut App, _| {
                        s.workflows.query.clear();
                        filter_suite(s, None);
                    })
                    .build(cx),
            ),
        )
    } else {
        let rows = shown
            .iter()
            .map(|wf| {
                let chosen = selected.is_some_and(|s| s.id == wf.id);
                let (run, tone) = last_run_words(st, wf);
                let id = wf.id.clone();
                table
                    .row(
                        chosen,
                        [
                            Some(grid::words(&ink, wf.name.as_str(), ink.strong)),
                            Some(grid::figure(&ink, wf.nodes.len().to_string())),
                            Some(grid::words(&ink, run, tone_ink(t, tone))),
                        ],
                    )
                    .key(format!("workflows-item-{}", wf.id))
                    .label(wf.name.clone())
                    .cursor(Cursor::Pointer)
                    .on_press(move |s: &mut App| {
                        s.workflows.selected_workflow_id = Some(id.clone());
                    })
            })
            .collect();
        table.body(
            cx,
            "workflows-list-pane",
            "workflows-list-scroll",
            rows,
            None,
        )
    };
    let master = ui::part("workflows-list")
        .bar(table.strip(t, "workflows-list-strip"))
        .body([list_body])
        .build(t);

    let detail = match selected {
        Some(wf) => view_workflow_detail(app, cx, Size::of(split.layout().second.0), wf),
        None => ui::part("workflows-detail")
            .title("Workflow")
            .body([ui::empty_state(
                cx,
                "workflows-detail-empty",
                "No workflow chosen",
                Some("Choose a workflow to see its steps and run settings."),
                None,
            )])
            .build(t),
    };

    col()
        .key("workflows-canonical-body")
        .w_full()
        .grow(1.0)
        .h(0.0)
        .child(bar)
        .child(
            split
                .build(cx, master, detail, |s| {
                    s.workflows.splits.at("workflows-canonical-split")
                })
                .grow(1.0)
                .h(0.0),
        )
}

/// Shows only `suite`'s workflows (all of them for `None`) and selects the first one shown.
fn filter_suite(app: &mut App, suite: Option<SuiteId>) {
    let st = &mut app.workflows;
    st.suite_filter = suite;
    let keep = st
        .selected_workflow_id
        .as_deref()
        .and_then(|id| st.workflows.iter().find(|w| w.id == id))
        .is_some_and(|w| suite.is_none_or(|f| w.suite == f));
    if !keep {
        st.selected_workflow_id = st
            .workflows
            .iter()
            .find(|w| suite.is_none_or(|f| w.suite == f))
            .map(|w| w.id.clone());
    }
}

fn view_workflow_detail(app: &App, cx: &Cx, size: Size, wf: &WorkflowSpec) -> El<App> {
    let t = cx.theme();
    let tk = Tokens::of(t);
    let st = &app.workflows;
    let cli = build_workflow_cli_command(&workspace_dir(app), &wf.id);
    let preview = st.dry_run.as_ref().filter(|d| d.workflow_id == wf.id);

    let head = col()
        .w_full()
        .gap(space::XS)
        .child(ui::text::title(t, wf.name.as_str()).tooltip(wf.name.clone()))
        .child(ui::text::body(t, wf.summary.as_str()).color(t.colors.text_muted));

    // The steps, in the order they run.
    let order = wf
        .validate()
        .unwrap_or_else(|_| wf.nodes.iter().map(|n| n.id.clone()).collect());
    let mut steps = Vec::with_capacity(order.len());
    for (at, node_id) in order.iter().enumerate() {
        let Some(node) = wf.nodes.iter().find(|n| &n.id == node_id) else {
            continue;
        };
        let title = if node.title.is_empty() {
            node.id.as_str()
        } else {
            node.title.as_str()
        };
        let stage = preview.and_then(|d| d.stages.iter().find(|s| s.node_id == node.id));
        let next = if node.next.is_empty() {
            "Last step".to_string()
        } else {
            format!("Then {}", node.next.join(", "))
        };
        let mut params = vec![node.id.clone(), next];
        if !node.skills.is_empty() {
            params.push(format!("Skills {}", node.skills.join(", ")));
        }
        let params = params.join("  ");
        let mut line = row()
            .w_full()
            .gap(tk.gap)
            .align(Align::Center)
            .child(
                ui::text::data_muted(t, format!("{}", at + 1))
                    .w(24.0)
                    .shrink(0.0)
                    .text_align(TextAlign::End),
            )
            .child(
                ui::text::body_strong(t, title)
                    .min_w(0.0)
                    .grow(1.0)
                    .tooltip(title.to_string()),
            )
            .child(ui::text::label(t, node_kind_label(node.kind)).shrink(0.0))
            .child(
                ui::text::label(t, risk_label(node.risk))
                    .color(tone_ink(t, risk_tone(node.risk)))
                    .shrink(0.0),
            );
        if let Some(s) = stage {
            let tone = match s.status_label {
                "Ready" => Tone::Success,
                "Approval Required" => Tone::Warning,
                _ => Tone::Danger,
            };
            line = line.child(
                ui::text::label(t, s.status_label)
                    .color(tone_ink(t, tone))
                    .shrink(0.0),
            );
        }
        steps.push(
            col()
                .key(format!("workflows-stage-{}-{}", wf.id, node.id))
                .w_full()
                .pad_xy(0.0, tk.gap)
                .gap(space::XXS)
                .child(line)
                .child(
                    row().w_full().pad_start(24.0 + tk.gap).child(
                        ui::text::data_muted(t, params.as_str())
                            .min_w(0.0)
                            .grow(1.0)
                            .tooltip(params),
                    ),
                ),
        );
    }

    let lock = if wf.safety.passive_only_lock {
        "On (NIST 800-82)"
    } else {
        "Off"
    };
    let standards = if wf.standards.is_empty() {
        "None".to_string()
    } else {
        wf.standards.join(", ")
    };
    let settings = [
        form::row(
            cx,
            "workflows-set-suite",
            size,
            "Suite",
            "",
            ui::form::value(t, suite_short_name(wf.suite)),
        ),
        form::row(
            cx,
            "workflows-set-mode",
            size,
            "Mode",
            "",
            ui::form::value(t, mode_label(wf.mode)),
        ),
        form::row(
            cx,
            "workflows-set-risk",
            size,
            "Highest risk",
            "No step goes beyond this.",
            ui::form::value(t, risk_label(wf.safety.max_risk))
                .color(tone_ink(t, risk_tone(wf.safety.max_risk))),
        ),
        form::row(
            cx,
            "workflows-set-noise",
            size,
            "Noise profile",
            "",
            ui::form::value(t, wf.safety.noise_profile.clone()),
        ),
        form::row(
            cx,
            "workflows-set-budget",
            size,
            "Token budget",
            "",
            ui::text::figure(t, wf.safety.token_budget.to_string()),
        ),
        form::row(
            cx,
            "workflows-set-lock",
            size,
            "Passive lock",
            "",
            ui::form::value(t, lock),
        ),
        form::stacked(
            cx,
            "workflows-set-standards",
            "Standards",
            "",
            ui::text::body(t, standards),
        ),
        form::stacked(
            cx,
            "workflows-set-cli",
            "Command",
            "Close this workspace in the app first, then run this in a terminal.",
            ui::code_view("workflows-cli", cli.as_str(), ui::text_version(&cli))
                .max_height(80.0)
                .build(cx),
        ),
    ];

    let last_run = match preview {
        Some(d) => {
            let mut out = format!("{}\n", d.summary);
            for s in &d.stages {
                out.push_str(&format!(
                    "\n{:>2}  {:<18} {:<9} {}\n    {}",
                    s.order,
                    s.status_label,
                    risk_label(s.risk),
                    s.title,
                    s.note
                ));
            }
            let version = ui::text_version(&out);
            ui::code_view("workflows-last-run", out, version)
                .max_height(260.0)
                .build(cx)
        }
        None => row()
            .key("workflows-last-run-empty")
            .w_full()
            .pad_xy(0.0, tk.block)
            .gap(tk.gap)
            .align(Align::Center)
            .child(
                ui::text::body(t, "A dry run shows each step's plan here.")
                    .color(t.colors.text_muted)
                    .min_w(0.0)
                    .grow(1.0),
            )
            .child(
                ui::button(cx, "workflows-last-run-dry", "Dry run", Kind::Quiet)
                    .icon(Builtin::Play)
                    .on_press({
                        let id = wf.id.clone();
                        move |s: &mut App, _| trigger_dry_run(s, id.clone())
                    })
                    .build(cx),
            ),
    };

    let content = col()
        .key("workflows-detail-pane")
        .w_full()
        .shrink(0.0)
        .pad_xy(tk.inset, tk.inset)
        .gap(space::XL)
        .child(head)
        .child(form::section(
            cx,
            "workflows-steps",
            "Steps",
            Some(&format!("{} steps, in the order they run.", steps.len())),
            steps,
        ))
        .child(form::section(
            cx,
            "workflows-settings",
            "Run settings",
            None,
            settings,
        ))
        .child(
            col()
                .key("workflows-last-run-section")
                .w_full()
                .gap(tk.gap)
                .child(ui::text::title(t, "Last run"))
                .child(last_run),
        );
    let scroll = col()
        .w_full()
        .grow(1.0)
        .h(0.0)
        .fade_scroll_y(cx, "workflows-detail-scroll", ui::Surface::Island)
        .child(content);
    ui::part("workflows-detail")
        .title("Workflow")
        .body([scroll])
        .build(t)
}
