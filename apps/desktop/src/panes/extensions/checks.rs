//! Checks: saved YAML checks and an editor with live validation.

use super::*;

pub(super) fn view_yaml_templates(app: &App, cx: &Cx) -> El<App> {
    let t = cx.theme();
    let tk = Tokens::of(t);
    let st = &app.extensions;

    let state = st.splits.get("extensions-tpl-split");
    let split_at = ui::master_detail(
        "extensions-tpl-split",
        "Resize the check list and the editor",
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
                &format!("Delete {}", tpl.name),
                Builtin::Trash,
            )
            .on_press(move |app, _| delete_yaml_template_action(app, tpl_del.clone()))
            .build(cx)
            .tooltip("Delete");
            ui::rail_row(format!("extensions-tpl-row-{}", tpl.id), tpl.name.clone())
                .detail(format!(
                    "{}, {}",
                    if is_active { "Active" } else { "Passive" },
                    ui::text::capitalize(&tpl.severity)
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
            "No saved checks. Save the one in the editor to keep it.",
            t.colors.text_muted,
        )
    } else {
        ui::rail_list(cx, "extensions-tpl-list", "Saved checks", rows)
    };
    let master = col()
        .w_full()
        .h_full()
        .child(ui::rail_head(cx, "extensions-tpl-head", "Checks", []))
        .child(list);

    let enabled = row()
        .key("extensions-tpl-state")
        .w_full()
        .shrink(0.0)
        .pad_xy(tk.inset, tk.block)
        .child(
            ui::switch("extensions-tpl-enabled", "Enabled")
                .on(st.yaml_enabled)
                .on_change(|app: &mut App, _, v| app.extensions.yaml_enabled = v)
                .build(cx),
        );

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
