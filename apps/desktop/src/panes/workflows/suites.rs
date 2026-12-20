use super::*;

pub(super) fn view_suites(app: &App, cx: &Cx, size: Size) -> El<App> {
    let t = cx.theme();
    let tk = Tokens::of(t);
    let st = &app.workflows;
    let ink = grid::Ink::under_strip(t, ui::Surface::Island);

    let selected_suite = st
        .selected_suite_id
        .as_deref()
        .and_then(|id| st.registry.suites.iter().find(|s| s.id == id))
        .or_else(|| st.registry.suites.first());

    let split = ui::split(
        "workflows-suites-split",
        "Drag to resize",
        &st.splits.get("workflows-suites-split"),
        app.body_span(cx, Pane::Workflows),
    )
    .master(size);
    let list_w = split.layout().first.0;
    let detail_size = Size::of(split.layout().second.0);
    let cols = [
        grid::Col::fill("Suite", 160.0),
        grid::Col::num("Flows", 64.0),
        grid::Col::num("Tools", 64.0),
    ];
    let table = grid::Table::new(&ink, &cols).fit(list_w);
    let list_body = if st.registry.suites.is_empty() {
        ui::empty_state(
            cx,
            "workflows-suites-empty",
            "No domain suites loaded",
            Some("Refresh the plugin registry to list its suites."),
            Some(
                ui::button(cx, "workflows-suites-reload", "Refresh", Kind::Quiet)
                    .on_press(|s: &mut App, _| reload_registry(s))
                    .build(cx),
            ),
        )
    } else {
        let rows = st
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
                let chosen = selected_suite.is_some_and(|s| s.id == suite.id);
                let sid = suite.id.clone();
                table
                    .row(
                        chosen,
                        [
                            Some(grid::words(&ink, suite.name.as_str(), ink.strong)),
                            Some(grid::figure(&ink, flows.to_string())),
                            Some(grid::figure(&ink, tools.to_string())),
                        ],
                    )
                    .key(format!("workflows-suite-{}", suite.id))
                    .label(suite.name.clone())
                    .cursor(Cursor::Pointer)
                    .on_press(move |s: &mut App| s.workflows.selected_suite_id = Some(sid.clone()))
            })
            .collect();
        table.body(
            cx,
            "workflows-suites-left",
            "workflows-suites-list",
            rows,
            None,
        )
    };
    let master = ui::part("workflows-suites-list-part")
        .bar(table.strip(t, "workflows-suites-list-part-strip"))
        .body([list_body])
        .build(t);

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
            let facts = [
                form::row(
                    cx,
                    "workflows-suite-id",
                    detail_size,
                    "Id",
                    "",
                    ui::text::data(t, suite.id.clone()),
                ),
                form::row(
                    cx,
                    "workflows-suite-lock",
                    detail_size,
                    "Passive lock",
                    "Whether its workflows start passive only.",
                    ui::form::value(
                        t,
                        if suite.default_passive_only {
                            "On"
                        } else {
                            "Off"
                        },
                    ),
                ),
                form::stacked(
                    cx,
                    "workflows-suite-source",
                    "Registry",
                    "",
                    ui::form::value(t, st.registry_source.clone())
                        .w_full()
                        .min_w(0.0)
                        .tooltip(st.registry_source.clone()),
                ),
                form::stacked(
                    cx,
                    "workflows-suite-standards",
                    "Standards",
                    "",
                    ui::text::body(t, standards),
                ),
            ];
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
                        .pad_xy(0.0, tk.gap)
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
            let tools_section = if tool_rows.is_empty() {
                col()
                    .key("workflows-suite-no-tools")
                    .w_full()
                    .gap(tk.gap)
                    .child(ui::text::title(t, "Tools"))
                    .child(
                        ui::text::body(t, "No plugin in the registry belongs to this suite.")
                            .color(t.colors.text_muted),
                    )
            } else {
                form::section(
                    cx,
                    "workflows-suite-tools",
                    "Tools",
                    Some(&format!("{on_path} of {} on PATH.", tool_rows.len())),
                    tool_rows,
                )
            };
            let scroll = col()
                .key("workflows-suite-detail")
                .w_full()
                .grow(1.0)
                .h(0.0)
                .fade_scroll_y(cx, "workflows-suite-detail-scroll", ui::Surface::Island)
                .pad_xy(tk.inset, tk.inset)
                .gap(space::XL)
                .child(
                    col()
                        .w_full()
                        .gap(space::XS)
                        .child(ui::text::title(t, suite.name.as_str()))
                        .child(
                            ui::text::body(t, suite.summary.as_str()).color(t.colors.text_muted),
                        ),
                )
                .child(tools_section)
                .child(form::section(
                    cx,
                    "workflows-suite-facts",
                    "Suite",
                    None,
                    facts,
                ));
            ui::part("workflows-suite-part")
                .title("Suite")
                .body([scroll])
                .build(t)
        }
        None => ui::part("workflows-suite-part")
            .title("Suite")
            .body([ui::empty_state(
                cx,
                "workflows-suite-detail-empty",
                "No suite chosen",
                Some("Choose a suite to see its tools."),
                None,
            )])
            .build(t),
    };

    split
        .build(cx, master, detail, |s| {
            s.workflows.splits.at("workflows-suites-split")
        })
        .grow(1.0)
        .h(0.0)
}
