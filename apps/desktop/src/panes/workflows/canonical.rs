use super::*;

/// "->" as the summaries write it, drawn as an arrow.
fn arrows(words: &str) -> String {
    words.replace("<->", "↔").replace("->", "→")
}

pub(super) fn view_canonical(app: &App, cx: &Cx) -> El<App> {
    let st = &app.workflows;
    let shown = shown_workflows(st);
    let selected = selected_workflow(st);
    let split = ui::master_detail(
        "workflows-canonical-split",
        cx.text("workflows.resize_list"),
        &st.splits.get("workflows-canonical-split"),
        app.body_box(cx, Pane::Workflows),
    );
    let detail_w = split.layout().second.0;

    let rows: Vec<ui::RailRow<App>> = shown
        .iter()
        .map(|wf| {
            let id = wf.id.clone();
            let (run, _) = last_run_words(st, wf);
            let steps = cx.plural(
                "workflows.count.steps",
                wf.nodes.len() as f64,
                &[("count", &wf.nodes.len())],
            );
            ui::rail_row(format!("workflows-item-{}", wf.id), wf.name.as_str())
                .wrap_name()
                .detail(format!("{steps}, {}", cx.text(run).to_lowercase()))
                .selected(selected.is_some_and(|s| s.id == wf.id))
                .on_press(move |s: &mut App, _| {
                    s.workflows.selected_workflow_id = Some(id.clone());
                })
        })
        .collect();
    let list = if rows.is_empty() {
        ui::empty_scene(
            cx,
            "workflows-list-empty",
            ui::Art::NoResults,
            cx.text("workflows.none_match"),
            Some(cx.text("workflows.none_match_body")),
            Some(
                ui::button(
                    cx,
                    "workflows-list-clear",
                    cx.text("workflows.show_all"),
                    Kind::Quiet,
                )
                .on_press(|s: &mut App, _| {
                    s.workflows.query.clear();
                    filter_suite(s, None);
                })
                .build(cx),
            ),
        )
    } else {
        ui::rail_list(cx, "workflows-list-pane", cx.text("workflows.list"), rows)
    };
    let rail = col()
        .key("workflows-list")
        .w_full()
        .h_full()
        .child(ui::rail_head(
            cx,
            "workflows-list-head",
            cx.text("workflows.list"),
            [],
        ))
        .child(list);

    let detail = match selected {
        Some(wf) => view_workflow_detail(app, cx, detail_w, wf),
        None => ui::empty_state(
            cx,
            "workflows-detail-empty",
            cx.text("workflows.none_chosen"),
            Some(cx.text("workflows.none_chosen_body")),
            None,
        ),
    };

    split
        .build(cx, rail, detail, |s: &mut App| {
            s.workflows.splits.at("workflows-canonical-split")
        })
        .grow(1.0)
        .h(0.0)
}

/// Shows only `suite`'s workflows (all of them for `None`) and selects the first one shown.
pub(super) fn filter_suite(app: &mut App, suite: Option<SuiteId>) {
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

fn view_workflow_detail(app: &App, cx: &Cx, width: f32, wf: &WorkflowSpec) -> El<App> {
    let t = cx.theme();
    let tk = Tokens::of(t);
    let st = &app.workflows;
    let cli = build_workflow_cli_command(&workspace_dir(app), &wf.id);
    let preview = st.dry_run.as_ref().filter(|d| d.workflow_id == wf.id);

    let head = col()
        .w_full()
        .gap(space::XS)
        .child(
            ui::text::title(t, wf.name.as_str())
                .key("workflows-detail-title")
                .max_lines(3),
        )
        .child(ui::text::body(t, arrows(&wf.summary)).color(t.colors.text_muted));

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
        let next: Vec<&str> = node
            .next
            .iter()
            .map(|id| {
                wf.nodes
                    .iter()
                    .find(|n| &n.id == id && !n.title.is_empty())
                    .map_or(id.as_str(), |n| n.title.as_str())
            })
            .collect();
        let mut after = if next.is_empty() {
            cx.text("workflows.step.last").to_string()
        } else {
            cx.format("workflows.step.then", &[("list", &next.join(", "))])
        };
        if !node.skills.is_empty() {
            after.push_str(". ");
            after.push_str(&cx.format(
                "workflows.step.skills",
                &[("list", &node.skills.join(", "))],
            ));
        }
        let mut facts = wrap_row()
            .w_full()
            .gap(tk.gap)
            .child(ui::text::label(t, cx.text(node_kind_key(node.kind))))
            .child(
                ui::text::label(t, cx.text(risk_key(node.risk)))
                    .color(tone_ink(t, risk_tone(node.risk))),
            );
        if let Some(s) = stage {
            facts = facts.child(
                ui::text::label(t, cx.text(s.status.key())).color(tone_ink(t, s.status.tone())),
            );
        }
        steps.push(
            row()
                .key(format!("workflows-stage-{}-{}", wf.id, node.id))
                .w_full()
                .gap(tk.gap)
                .align(Align::Start)
                .child(
                    ui::text::data_muted(t, format!("{}", at + 1))
                        .w(24.0)
                        .shrink(0.0)
                        .text_align(TextAlign::End),
                )
                .child(
                    col()
                        .grow(1.0)
                        .min_w(0.0)
                        .gap(space::XXS)
                        .child(ui::text::body_strong(t, title).tooltip(node.id.clone()))
                        .child(facts)
                        .child(ui::text::body(t, after).color(t.colors.text_muted)),
                ),
        );
    }

    let lock = if wf.safety.passive_only_lock {
        cx.text("workflows.lock.on_nist")
    } else {
        cx.text("workflows.off")
    };
    let standards = if wf.standards.is_empty() {
        cx.text("ui.none").to_string()
    } else {
        wf.standards.join(", ")
    };
    let value = |key: &str, label: &str, control: El<App>| {
        (form::Width::Short, form::field(cx, key, label, control))
    };
    let form_w = width - 2.0 * (tk.inset + tk.block);
    let settings = form::grid(
        cx,
        form_w,
        vec![
            value(
                "workflows-set-suite",
                cx.text("workflows.suite"),
                ui::form::value(t, suite_short_name(wf.suite)),
            ),
            value(
                "workflows-set-mode",
                cx.text("workflows.mode"),
                ui::form::value(t, cx.text(mode_key(wf.mode))),
            ),
            value(
                "workflows-set-risk",
                cx.text("workflows.highest_risk"),
                ui::form::value(t, cx.text(risk_key(wf.safety.max_risk)))
                    .color(tone_ink(t, risk_tone(wf.safety.max_risk))),
            ),
            value(
                "workflows-set-noise",
                cx.text("workflows.noise"),
                ui::form::value(t, wf.safety.noise_profile.clone()),
            ),
            value(
                "workflows-set-budget",
                cx.text("workflows.token_budget"),
                ui::text::body(t, wf.safety.token_budget.to_string()),
            ),
            value(
                "workflows-set-lock",
                cx.text("workflows.passive_lock"),
                ui::form::value(t, lock),
            ),
            (
                form::Width::Full,
                form::field(
                    cx,
                    "workflows-set-standards",
                    cx.text("workflows.standards"),
                    ui::text::body(t, standards),
                ),
            ),
            (
                form::Width::Full,
                form::field(
                    cx,
                    "workflows-set-cli",
                    cx.text("workflows.command"),
                    ui::code_view("workflows-cli", cli.as_str(), ui::text_version(&cli))
                        .max_height(80.0)
                        .build(cx)
                        .w_full(),
                ),
            ),
        ],
    );

    let last_run = match preview {
        Some(d) => {
            let mut out = format!("{}\n", d.summary());
            for s in &d.stages {
                out.push_str(&format!(
                    "\n{:>2}  {:<18} {:<9} {}\n    {}",
                    s.order,
                    cx.text(s.status.key()),
                    cx.text(risk_key(s.risk)),
                    s.title,
                    s.status.note()
                ));
            }
            let version = ui::text_version(&out);
            ui::code_view("workflows-last-run", out, version)
                .max_height(260.0)
                .build(cx)
        }
        None => ui::text::body(t, cx.text("workflows.dry.empty"))
            .key("workflows-last-run-empty")
            .color(t.colors.text_muted),
    };

    let help = ui::info(
        cx,
        "workflows-settings-help",
        cx.text("workflows.settings_help"),
    );
    let content = col()
        .key("workflows-detail-pane")
        .w_full()
        .shrink(0.0)
        .pad_xy(tk.inset, tk.inset)
        .gap(tk.inset)
        .child(head)
        .child(form::group(
            cx,
            "workflows-steps",
            cx.text("workflows.steps"),
            None,
            steps,
        ))
        .child(form::group(
            cx,
            "workflows-settings",
            cx.text("workflows.run_settings"),
            Some(help),
            [settings],
        ))
        .child(form::group(
            cx,
            "workflows-last-run-section",
            cx.text("workflows.last_run"),
            None,
            [last_run],
        ));
    col()
        .key("workflows-detail")
        .w_full()
        .h_full()
        .fade_scroll_y(cx, "workflows-detail-scroll", ui::Surface::Island)
        .child(content)
}
