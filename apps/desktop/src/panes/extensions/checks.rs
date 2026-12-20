//! Checks: saved YAML checks and an editor with live validation.

use super::*;

pub(super) fn view_yaml_templates(app: &App, cx: &Cx, width: f32, size: Size) -> El<App> {
    let t = cx.theme();
    let tk = Tokens::of(t);
    let st = &app.extensions;
    let ink = grid::Ink::of(t);

    let split_at = split(
        app,
        "extensions-tpl-split",
        (width, app.below_toolbar(cx, Pane::Extensions)),
    )
    .master(size);
    let list_w = split_at.layout().first.0;
    let cols = [
        grid::Col::fill("Check", 120.0),
        grid::Col::text("Mode", 72.0).drops(2),
        grid::Col::text("Severity", 76.0).drops(1),
        grid::Col::text("", tk.control_h + 2.0 * tk.gap),
    ];
    let table = grid::Table::new(&ink, &cols).fit(list_w);
    let rows: Vec<El<App>> = st
        .templates
        .iter()
        .map(|tpl| {
            let chosen = st.selected_template_id.as_deref() == Some(tpl.id.as_str());
            let is_active = parse_yaml_template(&tpl.yaml_text)
                .ok()
                .is_some_and(|p| p.active.is_some());
            let (tpl_click, tpl_del) = (tpl.clone(), tpl.id.clone());
            table
                .row(
                    chosen,
                    [
                        Some(grid::words(&ink, tpl.name.as_str(), ink.strong)),
                        Some(grid::words(
                            &ink,
                            if is_active { "Active" } else { "Passive" },
                            ink.body,
                        )),
                        Some(grid::words(
                            &ink,
                            ui::text::capitalize(&tpl.severity),
                            ui::tool::tone_ink(t, ui::tool::severity_tone(&tpl.severity)),
                        )),
                        Some(
                            ui::icon_button(
                                cx,
                                &format!("extensions-tpl-del-{}", tpl.id),
                                &format!("Delete {}", tpl.name),
                                Builtin::Trash,
                            )
                            .on_press(move |app, _| {
                                delete_yaml_template_action(app, tpl_del.clone())
                            })
                            .build(cx)
                            .tooltip("Delete"),
                        ),
                    ],
                )
                .key(format!("extensions-tpl-row-{}", tpl.id))
                .label(tpl.name.clone())
                .cursor(Cursor::Pointer)
                .on_press(move |app: &mut App| app.extensions.select_template(&tpl_click))
        })
        .collect();
    let list: El<App> = if st.templates.is_empty() {
        ui::empty_state(
            cx,
            "extensions-tpl-empty",
            "No saved checks",
            Some("Save the one in the editor to keep it."),
            None,
        )
    } else {
        table.body(
            cx,
            "extensions-tpl-list",
            "extensions-tpl-left",
            rows,
            Some(ui::count_label(st.templates.len(), "check", "checks")),
        )
    };
    let master = ui::part("extensions-tpl-master")
        .bar(table.strip(t, "extensions-tpl-master-strip"))
        .body([list])
        .build(t);

    let detail_w = split_at.layout().second.0;
    let (passive_l, active_l) = ("Passive sample", "Active sample");
    let on_l = "Enabled";
    let bar = ui::toolbar("extensions-tpl-actions", detail_w)
        .start(
            Item::new(
                ui::button(cx, "extensions-tpl-sample-passive", passive_l, Kind::Quiet)
                    .on_press(|app, _| new_check(app))
                    .build(cx),
                ui::control_w(cx.theme(), passive_l, false),
            )
            .fold(
                2,
                MenuOption::new(passive_l).on_press(|app: &mut App, _| new_check(app)),
            ),
        )
        .start(
            Item::new(
                ui::button(cx, "extensions-tpl-sample-active", active_l, Kind::Quiet)
                    .on_press(|app: &mut App, _| {
                        app.extensions.selected_template_id = None;
                        app.extensions.yaml_enabled = true;
                        app.extensions
                            .set_yaml_draft(sample_active_template_yaml().to_string());
                    })
                    .build(cx),
                ui::control_w(cx.theme(), active_l, false),
            )
            .fold(
                1,
                MenuOption::new(active_l).on_press(|app: &mut App, _| {
                    app.extensions.selected_template_id = None;
                    app.extensions.yaml_enabled = true;
                    app.extensions
                        .set_yaml_draft(sample_active_template_yaml().to_string());
                }),
            ),
        )
        .end(Item::new(
            ui::switch("extensions-tpl-enabled", on_l)
                .on(st.yaml_enabled)
                .on_change(|app: &mut App, _, v| app.extensions.yaml_enabled = v)
                .build(cx),
            ui::text_w(tk.text.body.size, on_l) + 2.0 * tk.control_h,
        ))
        .build(app, cx);

    let validation = match &st.yaml_validation {
        Ok(parsed) => note_line(
            cx,
            "extensions-yaml-valid",
            format!(
                "Valid. {} check {}, severity {}; {}.",
                if parsed.active.is_some() {
                    "Active"
                } else {
                    "Passive"
                },
                parsed.id,
                parsed.severity,
                if parsed.active.is_some() {
                    "it runs in scans and the bench"
                } else {
                    "it runs over History without sending anything"
                }
            ),
            t.colors.text_muted,
        ),
        Err(err) => note_line(cx, "extensions-yaml-invalid", err.clone(), t.colors.danger),
    };

    let editor = ui::code_editor(
        cx,
        "extensions-yaml-ed",
        CodeEditor::new(
            "extensions-yaml-source",
            "YAML check",
            st.yaml_draft.as_str(),
        )
        .language("yaml")
        .on_change(|app: &mut App, _, next| app.extensions.set_yaml_draft(next)),
    );

    let detail = ui::part("extensions-tpl-editor")
        .title("Check")
        .body([
            bar,
            validation,
            col().w_full().grow(1.0).h(0.0).child(editor),
        ])
        .build(t);

    col()
        .key("extensions-yaml-tab")
        .grow(1.0)
        .h(0.0)
        .w_full()
        .child(
            split_at
                .build(cx, master, detail, |s| {
                    s.extensions.splits.at("extensions-tpl-split")
                })
                .grow(1.0)
                .h(0.0),
        )
}
