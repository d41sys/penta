use super::*;

pub(super) fn view_suites(app: &App, cx: &Cx) -> El<App> {
    let t = cx.theme();
    let tk = Tokens::of(t);
    let st = &app.workflows;

    let selected_suite = st
        .selected_suite_id
        .as_deref()
        .and_then(|id| st.registry.suites.iter().find(|s| s.id == id))
        .or_else(|| st.registry.suites.first());

    if st.registry.suites.is_empty() {
        return ui::empty_state(
            cx,
            "workflows-suites-empty",
            "No domain suites loaded",
            Some("Refresh the plugin registry to list its suites."),
            Some(
                ui::button(cx, "workflows-suites-reload", "Refresh", Kind::Primary)
                    .on_press(|s: &mut App, _| reload_registry(s))
                    .build(cx),
            ),
        );
    }
    let split = ui::master_detail(
        "workflows-suites-split",
        "Resize the suite list and the suite",
        &st.splits.get("workflows-suites-split"),
        app.body_box(cx, Pane::Workflows),
    );
    let form_w = split.layout().second.0 - 2.0 * (tk.inset + tk.block);
    let rows: Vec<ui::RailRow<App>> = st
        .registry
        .suites
        .iter()
        .map(|suite| {
            let tools = st
                .tool_availability
                .iter()
                .filter(|a| a.entry.suite == suite.id)
                .count();
            let flows = st
                .workflows
                .iter()
                .filter(|w| w.suite.as_str() == suite.id)
                .count();
            let sid = suite.id.clone();
            ui::rail_row(format!("workflows-suite-{}", suite.id), suite.name.as_str())
                .wrap_name()
                .detail(format!(
                    "{}, {}",
                    ui::count_label(flows, "workflow", "workflows"),
                    ui::count_label(tools, "tool", "tools")
                ))
                .selected(selected_suite.is_some_and(|s| s.id == suite.id))
                .on_press(move |s: &mut App, _| s.workflows.selected_suite_id = Some(sid.clone()))
        })
        .collect();
    let rail = col()
        .key("workflows-suites-list-part")
        .w_full()
        .h_full()
        .child(ui::rail_head(
            cx,
            "workflows-suites-head",
            "Domain suites",
            [],
        ))
        .child(ui::rail_list(
            cx,
            "workflows-suites-left",
            "Domain suites",
            rows,
        ));

    let detail = match selected_suite {
        Some(suite) => {
            let tools: Vec<&ToolAvailability> = st
                .tool_availability
                .iter()
                .filter(|a| a.entry.suite == suite.id)
                .collect();
            let on_path = tools.iter().filter(|a| a.in_path).count();
            let standards = if suite.standards.is_empty() {
                "None".to_string()
            } else {
                suite.standards.join(", ")
            };
            let value = |key: &str, label: &str, control: El<App>| {
                (form::Width::Medium, form::field(cx, key, label, control))
            };
            let facts = form::grid(
                cx,
                form_w,
                vec![
                    value(
                        "workflows-suite-id",
                        "ID",
                        ui::text::data(t, suite.id.clone()),
                    ),
                    value(
                        "workflows-suite-lock",
                        "Passive lock",
                        ui::form::value(
                            t,
                            if suite.default_passive_only {
                                "On"
                            } else {
                                "Off"
                            },
                        ),
                    ),
                    (
                        form::Width::Full,
                        form::field(
                            cx,
                            "workflows-suite-source",
                            "Registry",
                            ui::form::value(t, st.registry_source.clone())
                                .w_full()
                                .min_w(0.0)
                                .tooltip(st.registry_source.clone()),
                        ),
                    ),
                    (
                        form::Width::Full,
                        form::field(
                            cx,
                            "workflows-suite-standards",
                            "Standards",
                            ui::text::body(t, standards),
                        ),
                    ),
                ],
            );
            let mut tool_rows = Vec::with_capacity(tools.len());
            for avail in &tools {
                let p = &avail.entry;
                let (state, tone) = if avail.in_path {
                    ("On PATH", Tone::Success)
                } else {
                    ("Missing", Tone::Neutral)
                };
                let path = avail
                    .resolved_path
                    .clone()
                    .unwrap_or_else(|| "Install it from Tools, or put it on PATH.".to_string());
                tool_rows.push(
                    col()
                        .key(format!("workflows-suite-tool-{}", p.id))
                        .w_full()
                        .gap(space::XXS)
                        .child(
                            row()
                                .w_full()
                                .gap(tk.gap)
                                .align(Align::Center)
                                .child(
                                    ui::text::body_strong(t, p.name.as_str())
                                        .min_w(0.0)
                                        .grow(1.0)
                                        .tooltip(p.summary.clone()),
                                )
                                .child(
                                    ui::text::label(t, risk_label(p.risk))
                                        .color(tone_ink(t, risk_tone(p.risk)))
                                        .shrink(0.0),
                                )
                                .child(
                                    ui::text::label(t, state)
                                        .color(tone_ink(t, tone))
                                        .shrink(0.0),
                                ),
                        )
                        .child(
                            ui::text::data_muted(
                                t,
                                format!("{}  Tier {}  {}", p.version, p.tier, path),
                            )
                            .min_w(0.0)
                            .tooltip(path),
                        ),
                );
            }
            if tool_rows.is_empty() {
                tool_rows.push(
                    ui::text::body(t, "No plugin in the registry belongs to this suite.")
                        .color(t.colors.text_muted),
                );
            }
            let title = format!("Tools, {on_path} of {} on PATH", tools.len());
            let content = col()
                .key("workflows-suite-detail")
                .w_full()
                .shrink(0.0)
                .pad_xy(tk.inset, tk.inset)
                .gap(tk.inset)
                .child(
                    col()
                        .w_full()
                        .gap(space::XS)
                        .child(ui::text::title(t, suite.name.as_str()))
                        .child(
                            ui::text::body(t, suite.summary.as_str()).color(t.colors.text_muted),
                        ),
                )
                .child(form::group(
                    cx,
                    "workflows-suite-tools",
                    &title,
                    None,
                    tool_rows,
                ))
                .child(form::group(
                    cx,
                    "workflows-suite-facts",
                    "Details",
                    None,
                    [facts],
                ));
            col()
                .key("workflows-suite-part")
                .w_full()
                .h_full()
                .fade_scroll_y(cx, "workflows-suite-detail-scroll", ui::Surface::Island)
                .child(content)
        }
        None => ui::empty_state(
            cx,
            "workflows-suite-detail-empty",
            "No suite chosen",
            Some("Choose a suite to see its tools."),
            None,
        ),
    };

    split
        .build(cx, rail, detail, |s: &mut App| {
            s.workflows.splits.at("workflows-suites-split")
        })
        .grow(1.0)
        .h(0.0)
}
