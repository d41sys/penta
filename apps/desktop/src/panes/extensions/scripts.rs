//! Scripts: saved Luau scripts, an editor and the output of a run.

use super::*;
use ui::form::Width;

pub(super) fn view_luau_scripts(app: &App, cx: &Cx) -> El<App> {
    let t = cx.theme();
    let tk = Tokens::of(t);
    let st = &app.extensions;

    let state = st.splits.get("extensions-scripts-split");
    let split_at = ui::master_detail(
        "extensions-scripts-split",
        cx.text("extensions.script.resize"),
        &state,
        app.body_box(cx, Pane::Extensions),
    );
    let second = split_at.layout().second;
    let rows = st
        .scripts
        .iter()
        .map(|script| {
            let script_clone = script.clone();
            ui::rail_row(
                format!("extensions-script-row-{}", script.id),
                script.name.clone(),
            )
            .detail(format!("{} B", script.source.len()))
            .selected(st.selected_script_id.as_deref() == Some(script.id.as_str()))
            .on_press(move |app: &mut App, _| app.extensions.select_script(Some(&script_clone)))
        })
        .collect::<Vec<_>>();
    let list: El<App> = if st.scripts.is_empty() {
        note_line(
            cx,
            "extensions-scripts-empty",
            cx.text("extensions.script.empty"),
            t.colors.text_muted,
        )
    } else {
        ui::rail_list(
            cx,
            "extensions-scripts-list",
            cx.text("extensions.script.saved_list"),
            rows,
        )
    };
    let master = col()
        .w_full()
        .h_full()
        .child(ui::rail_head(
            cx,
            "extensions-scripts-head",
            cx.text("extensions.tab.scripts"),
            [],
        ))
        .child(list);

    let mut history_opts = vec![cx.text("extensions.script.sample_exchange").to_string()];
    history_opts.extend(st.history_choices.iter().map(|h| h.label.clone()));
    let name = ui::field(
        cx,
        "extensions-script-name",
        cx.text("extensions.script.name"),
        st.script_name.as_str(),
    )
    .placeholder(cx.text("extensions.script.name"))
    .on_change(|app: &mut App, _, v| app.extensions.script_name = v)
    .build(cx)
    .w_full();
    let entry = ui::field(
        cx,
        "extensions-script-entry",
        cx.text("extensions.script.entry"),
        st.script_entry.as_str(),
    )
    .placeholder("run")
    .on_change(|app: &mut App, _, v| app.extensions.script_entry = v)
    .build(cx)
    .w_full();
    let message = ui::select(
        "extensions-script-msg",
        cx.text("extensions.script.message"),
    )
    .options(history_opts)
    .selected(Some(st.script_history_idx))
    .open(st.open_menu == Some(OpenMenu::ScriptHistory))
    .on_open(|app: &mut App, open| {
        app.extensions.open_menu = open.then_some(OpenMenu::ScriptHistory);
    })
    .on_choose(|app, idx| {
        app.extensions.script_history_idx = idx;
        app.extensions.open_menu = None;
    })
    .max_w(f32::MAX)
    .build(cx)
    .w_full();
    let fields = col()
        .key("extensions-script-fields")
        .w_full()
        .shrink(0.0)
        .pad_xy(tk.inset, tk.block)
        .child(form::grid(
            cx,
            second.0 - 2.0 * tk.inset,
            vec![
                (
                    Width::Medium,
                    form::field(cx, "extensions-script-name-field", cx.text("ui.name"), name),
                ),
                (
                    Width::Short,
                    form::field(
                        cx,
                        "extensions-script-entry-field",
                        cx.text("extensions.script.entry"),
                        entry,
                    ),
                ),
                (
                    Width::Medium,
                    form::field(
                        cx,
                        "extensions-script-msg-field",
                        cx.text("extensions.script.run_on"),
                        message,
                    ),
                ),
            ],
        ));

    let editor = ui::code_editor(
        cx,
        "extensions-luau-ed",
        CodeEditor::new(
            "extensions-luau-source",
            cx.text("extensions.script.source"),
            st.script_source.as_str(),
        )
        .language("lua")
        .on_change(|app: &mut App, _, next| app.extensions.script_source = next),
    );

    let (out_title, out_body): (String, El<App>) = match &st.script_output {
        _ if st.script_running => (
            cx.text("extensions.script.output").to_string(),
            note_line(
                cx,
                "extensions-script-out-busy",
                cx.text("extensions.script.running"),
                t.colors.text_muted,
            ),
        ),
        Some(out) if out.failed => (
            cx.format("extensions.script.error_after", &[("ms", &out.duration_ms)]),
            note_line(
                cx,
                "extensions-script-out-err",
                out.output_pretty.clone(),
                t.colors.danger,
            ),
        ),
        Some(out) => {
            let version = ui::text_version(&out.output_pretty);
            (
                cx.format("extensions.script.output_in", &[("ms", &out.duration_ms)]),
                col()
                    .key("extensions-script-out-ok")
                    .w_full()
                    .grow(1.0)
                    .h(0.0)
                    .child(
                        ui::code_view(
                            "extensions-script-result",
                            out.output_pretty.clone(),
                            version,
                        )
                        .build(cx),
                    ),
            )
        }
        None => (
            cx.text("extensions.script.output").to_string(),
            note_line(
                cx,
                "extensions-script-out-idle",
                cx.text("extensions.script.idle"),
                t.colors.text_muted,
            ),
        ),
    };
    let output = ui::part("extensions-script-output")
        .title(out_title)
        .body([out_body])
        .build(t);

    let editor_part = ui::part("extensions-script-editor")
        .title(cx.text("extensions.script.title"))
        .body([fields, editor.grow(1.0).h(0.0)])
        .build(t);
    let detail = split(app, "extensions-script-out-split", second)
        .axis(ui::Axis::Vertical)
        .initial(0.65)
        .build(cx, editor_part, output, |s| {
            s.extensions.splits.at("extensions-script-out-split")
        })
        .grow(1.0)
        .h(0.0);

    col()
        .key("extensions-luau-tab")
        .grow(1.0)
        .h(0.0)
        .w_full()
        .child(
            split_at
                .build(cx, master, detail, |s| {
                    s.extensions.splits.at("extensions-scripts-split")
                })
                .grow(1.0)
                .h(0.0),
        )
}
