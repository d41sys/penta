//! Checks: saved YAML checks and an editor with live validation.

use super::*;

pub(super) fn view_yaml_templates(app: &App, cx: &Cx) -> El<App> {
    let t = cx.theme();
    let tk = Tokens::of(t);
    let st = &app.extensions;

    let state = st.splits.get("extensions-tpl-split");
    let split_at = ui::master_detail(
        "extensions-tpl-split",
        cx.text("extensions.check.resize"),
        &state,
        app.body_box(cx, Pane::Extensions),
    );
    let rows = st
        .templates
        .iter()
        .map(|tpl| {
            let is_active = parse_yaml_template(&tpl.yaml_text)
                .ok()
                .is_some_and(|p| p.active.is_some());
            let (tpl_click, tpl_del) = (tpl.clone(), tpl.id.clone());
            let delete = ui::icon_button(
                cx,
                &format!("extensions-tpl-del-{}", tpl.id),
                &cx.format("extensions.check.delete_named", &[("name", &tpl.name)]),
                Builtin::Trash,
            )
            .on_press(move |app, _| delete_yaml_template_action(app, tpl_del.clone()))
            .build(cx)
            .tooltip(cx.text("ui.delete"));
            ui::rail_row(format!("extensions-tpl-row-{}", tpl.id), tpl.name.clone())
                .detail(cx.format(
                    if is_active {
                        "extensions.check.row_active"
                    } else {
                        "extensions.check.row_passive"
                    },
                    &[("severity", &severity_words(&tpl.severity))],
                ))
                .trail(delete)
                .selected(st.selected_template_id.as_deref() == Some(tpl.id.as_str()))
                .on_press(move |app: &mut App, _| app.extensions.select_template(&tpl_click))
        })
        .collect::<Vec<_>>();
    let list: El<App> = if st.templates.is_empty() {
        note_line(
            cx,
            "extensions-tpl-empty",
            cx.text("extensions.check.empty"),
            t.colors.text_muted,
        )
    } else {
        ui::rail_list(
            cx,
            "extensions-tpl-list",
            cx.text("extensions.check.saved_list"),
            rows,
        )
    };
    let master = col()
        .w_full()
        .h_full()
        .child(ui::rail_head(
            cx,
            "extensions-tpl-head",
            cx.text("extensions.tab.checks"),
            [],
        ))
        .child(list);

    let enabled = row()
        .key("extensions-tpl-state")
        .w_full()
        .shrink(0.0)
        .pad_xy(tk.inset, tk.block)
        .child(
            ui::switch("extensions-tpl-enabled", cx.text("ui.enabled"))
                .on(st.yaml_enabled)
                .on_change(|app: &mut App, _, v| app.extensions.yaml_enabled = v)
                .build(cx),
        );

    let validation = match &st.yaml_validation {
        Ok(parsed) => note_line(
            cx,
            "extensions-yaml-valid",
            cx.format(
                if parsed.active.is_some() {
                    "extensions.check.valid_active"
                } else {
                    "extensions.check.valid_passive"
                },
                &[("id", &parsed.id), ("severity", &parsed.severity)],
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
            cx.text("extensions.check.yaml_editor"),
            st.yaml_draft.as_str(),
        )
        .language("yaml")
        .on_change(|app: &mut App, _, next| app.extensions.set_yaml_draft(next)),
    );

    let detail = ui::part("extensions-tpl-editor")
        .title(cx.text("extensions.runs.check"))
        .body([
            enabled,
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
