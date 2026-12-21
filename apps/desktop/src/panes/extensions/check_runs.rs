//! Check runs: passive checks over the stored History, and their matches.

use super::*;

pub(super) fn view_check_runs(app: &App, cx: &Cx, width: f32, size: Size) -> El<App> {
    let t = cx.theme();
    let tk = Tokens::of(t);
    let st = &app.extensions;
    let ink = grid::Ink::of(t);

    let passive: Vec<&AuditTemplateRecord> = st
        .passive_templates()
        .into_iter()
        .filter(|t| t.enabled)
        .collect();
    let checks: El<App> = if passive.is_empty() {
        col()
            .w_full()
            .gap(tk.gap)
            // The button hugs its words: a column would stretch it across the side.
            .align(Align::Start)
            .child(role::body(t, "No passive check is on.").color(t.colors.text_muted))
            .child(
                ui::button(cx, "extensions-runs-new-check", "New check", Kind::Quiet)
                    .on_press(|app: &mut App, _| new_check(app))
                    .build(cx),
            )
    } else {
        let ids: Vec<String> = passive.iter().map(|t| t.id.clone()).collect();
        let ids_all = ids.clone();
        let mut list = ui::option_list("extensions-run-tpls", "Chosen");
        for tpl in &passive {
            list = list.option(
                format!("extensions-run-tpl-{}", tpl.id),
                tpl.name.as_str(),
                ui::text::capitalize(&tpl.severity),
                st.chosen_templates.contains(&tpl.id),
            );
        }
        list.on_toggle(move |app: &mut App, _, i, on| {
            let Some(id) = ids.get(i).cloned() else {
                return;
            };
            if on {
                app.extensions.chosen_templates.insert(id);
            } else {
                app.extensions.chosen_templates.remove(&id);
            }
        })
        .on_all(move |app: &mut App, _, all| {
            app.extensions.chosen_templates = if all {
                ids_all.iter().cloned().collect()
            } else {
                BTreeSet::new()
            };
        })
        .build(cx)
    };

    let hosts: El<App> = if st.hosts.is_empty() {
        role::body(
            t,
            "No hosts captured yet; every stored exchange is checked.",
        )
        .color(t.colors.text_muted)
    } else {
        let mut list = ui::option_list("extensions-run-hosts", "Chosen");
        for host in &st.hosts {
            list = list.option(
                format!("extensions-run-host-{host}"),
                host.as_str(),
                "",
                st.chosen_hosts.contains(host),
            );
        }
        list.on_toggle(|app: &mut App, _, i, on| {
            let Some(host) = app.extensions.hosts.get(i).cloned() else {
                return;
            };
            if on {
                app.extensions.chosen_hosts.insert(host);
            } else {
                app.extensions.chosen_hosts.remove(&host);
            }
        })
        .on_all(|app: &mut App, _, all| {
            app.extensions.chosen_hosts = if all {
                app.extensions.hosts.iter().cloned().collect()
            } else {
                BTreeSet::new()
            };
        })
        .build(cx)
    };

    let split_at = split(
        app,
        "extensions-runs-split",
        (width, app.below_toolbar(cx, Pane::Extensions)),
    )
    .master(size);
    let config = col()
        .key("extensions-runs-cfg")
        .w_full()
        .grow(1.0)
        .h(0.0)
        .fade_scroll_y(cx, "extensions-runs-left", ui::Surface::Island)
        .pad_xy(tk.inset, tk.inset)
        .gap(space::XL)
        .child(form::section(
            cx,
            "extensions-runs-checks",
            "Checks",
            None,
            [checks],
        ))
        .child(form::section(
            cx,
            "extensions-runs-hosts",
            "Hosts",
            Some("With none chosen, every host is checked."),
            [hosts],
        ))
        .child(form::section(
            cx,
            "extensions-runs-limits",
            "Run",
            Some("Checks stored responses; nothing is sent."),
            [form::stacked(
                cx,
                "extensions-run-limit-row",
                "Max exchanges",
                "",
                ui::field(
                    cx,
                    "extensions-run-limit",
                    "Max exchanges",
                    st.check_limit_text.as_str(),
                )
                .placeholder("1000")
                .on_change(|app: &mut App, _, v| app.extensions.check_limit_text = v)
                .build(cx)
                .w(120.0),
            )],
        ));
    let master = ui::part("extensions-runs-master")
        .title("Run settings")
        .body([config])
        .build(t);

    let detail_w = split_at.layout().second.0;
    let summary = if st.check_running {
        "Running…".to_string()
    } else {
        match &st.last_run_outcome {
            Some(o) if o.stopped => {
                format!("Stopped after {} exchanges, {} matched.", o.done, o.matched)
            }
            Some(o) => format!("Checked {} exchanges, {} matched.", o.done, o.matched),
            None => format!("{} stored matches.", st.check_matches.len()),
        }
    };

    let cols = [
        grid::Col::num("Exchange", 88.0).drops(3),
        grid::Col::text("Check", 180.0),
        grid::Col::text("Severity", 80.0).drops(1),
        grid::Col::num("Status", 72.0).drops(2),
        grid::Col::fill("Request", 160.0),
    ];
    let table = grid::Table::new(&ink, &cols).fit(detail_w);
    let chosen = st.match_sel.filter(|i| *i < st.check_matches.len());
    let rows: Vec<El<App>> = st
        .check_matches
        .iter()
        .enumerate()
        .rev()
        .map(|(idx, m)| {
            let req = format!("{} {}{}", m.method, m.host, m.path);
            table
                .row(
                    chosen == Some(idx),
                    [
                        Some(grid::figure(&ink, format!("#{}", m.traffic_id))),
                        Some(
                            grid::words(&ink, m.template_name.as_str(), ink.strong)
                                .tooltip(m.template_id.clone()),
                        ),
                        Some(grid::words(
                            &ink,
                            ui::text::capitalize(&m.severity),
                            ui::tool::tone_ink(t, ui::tool::severity_tone(&m.severity)),
                        )),
                        Some(grid::figure(&ink, m.status_code.to_string())),
                        Some(grid::mono(&ink, req, ink.body)),
                    ],
                )
                .key(format!("extensions-match-{}-{idx}", m.traffic_id))
                .label(m.template_name.clone())
                .cursor(Cursor::Pointer)
                .on_press(move |app: &mut App| app.extensions.match_sel = Some(idx))
        })
        .collect();
    let body: El<App> = if st.check_matches.is_empty() {
        ui::empty_state(
            cx,
            "extensions-runs-empty",
            "No matches yet",
            Some("Choose checks and run them over History."),
            Some(
                ui::button(
                    cx,
                    "extensions-runs-start-empty",
                    "Run over History",
                    Kind::Quiet,
                )
                .icon(Builtin::Play)
                .disabled(st.check_running || st.chosen_templates.is_empty())
                .on_press(|app: &mut App, _| start_check_run_action(app))
                .build(cx),
            ),
        )
    } else {
        table.list(
            cx,
            "extensions-runs-matches",
            "extensions-matches-scroll",
            rows,
            None,
        )
    };
    let matches_part = ui::part("extensions-runs-matches-part")
        .bar(ui::part::title_strip(
            t,
            "extensions-runs-summary",
            Some("Matches"),
            Some(&summary),
            None,
            [],
        ))
        .body([body])
        .build(t);
    let evidence = chosen.and_then(|i| st.check_matches.get(i)).map(|m| {
        ui::part("extensions-match-detail")
            .title("Evidence")
            .body([col()
                .w_full()
                .grow(1.0)
                .h(0.0)
                .fade_scroll_y(cx, "extensions-match-detail-scroll", ui::Surface::Island)
                .pad_xy(tk.inset, tk.block)
                .gap(tk.gap)
                .child(ui::text::title(t, m.template_name.as_str()))
                .child(role::data(t, format!("{} {}{}", m.method, m.host, m.path)))
                .child(role::body(t, m.evidence.as_str()))])
            .build(t)
    });

    let detail = match evidence {
        Some(evidence) => split(app, "extensions-match-split", split_at.layout().second)
            .axis(ui::Axis::Vertical)
            .initial(0.6)
            .build(cx, matches_part, evidence, |s| {
                s.extensions.splits.at("extensions-match-split")
            })
            .grow(1.0)
            .h(0.0),
        None => matches_part.w_full().grow(1.0).h(0.0),
    };

    col()
        .key("extensions-runs-tab")
        .grow(1.0)
        .h(0.0)
        .w_full()
        .child(
            split_at
                .build(cx, master, detail, |s| {
                    s.extensions.splits.at("extensions-runs-split")
                })
                .grow(1.0)
                .h(0.0),
        )
}
