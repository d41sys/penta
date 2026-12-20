//! Scripts: saved Luau scripts, an editor and the output of a run.

use super::*;

pub(super) fn view_luau_scripts(app: &App, cx: &Cx, width: f32, size: Size) -> El<App> {
    let t = cx.theme();
    let st = &app.extensions;
    let ink = grid::Ink::of(t);

    let split_at = split(
        app,
        "extensions-scripts-split",
        (width, app.below_toolbar(cx, Pane::Extensions)),
    )
    .master(size);
    let list_w = split_at.layout().first.0;
    let detail_w = split_at.layout().second.0;
    let cols = [
        grid::Col::fill("Script", 120.0),
        grid::Col::num("Size", 72.0),
    ];
    let table = grid::Table::new(&ink, &cols).fit(list_w);
    let rows: Vec<El<App>> = st
        .scripts
        .iter()
        .map(|script| {
            let chosen = st.selected_script_id.as_deref() == Some(script.id.as_str());
            let script_clone = script.clone();
            table
                .row(
                    chosen,
                    [
                        Some(grid::words(&ink, script.name.as_str(), ink.strong)),
                        Some(grid::figure(&ink, format!("{} B", script.source.len()))),
                    ],
                )
                .key(format!("extensions-script-row-{}", script.id))
                .label(script.name.clone())
                .cursor(Cursor::Pointer)
                .on_press(move |app: &mut App| app.extensions.select_script(Some(&script_clone)))
        })
        .collect();
    let list: El<App> = if st.scripts.is_empty() {
        ui::empty_state(
            cx,
            "extensions-scripts-empty",
            "No saved scripts",
            Some("Save the one in the editor to keep it."),
            None,
        )
    } else {
        table.list(
            cx,
            "extensions-scripts-list",
            "extensions-scripts-left",
            rows,
            None,
        )
    };
    let master = ui::part("extensions-scripts-master")
        .title("Scripts")
        .actions([
            role::label(t, ui::count_label(st.scripts.len(), "script", "scripts"))
                .color(t.colors.text_muted),
        ])
        .body([list])
        .build(t);

    let has_selected = st.selected_script_id.is_some();
    let mut history_opts = vec!["Sample exchange".to_string()];
    history_opts.extend(st.history_choices.iter().map(|h| h.label.clone()));
    let msg_w = if size == Size::Wide { 260.0 } else { 180.0 };
    let name = ui::field(
        cx,
        "extensions-script-name",
        "Script name",
        st.script_name.as_str(),
    )
    .placeholder("Script name")
    .on_change(|app: &mut App, _, v| app.extensions.script_name = v)
    .build(cx);
    // Narrower, the name takes the room the others leave, down to what shows its placeholder.
    let name = if size == Size::Wide {
        Item::new(name.w(220.0), 220.0)
    } else {
        Item::fill(name, 120.0)
    };
    let bar = ui::toolbar("extensions-script-bar", detail_w)
        .start(name)
        .start(Item::new(
            ui::field(
                cx,
                "extensions-script-entry",
                "Entry function",
                st.script_entry.as_str(),
            )
            .placeholder("run")
            .on_change(|app: &mut App, _, v| app.extensions.script_entry = v)
            .build(cx)
            .w(88.0),
            88.0,
        ))
        .start(
            Item::new(
                ui::select("extensions-script-msg", "Message to run on")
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
                    .max_w(msg_w)
                    .build(cx),
                msg_w,
            )
            .fold(
                1,
                MenuOption::new("Run on the sample message")
                    .on_press(|app: &mut App, _| app.extensions.script_history_idx = 0),
            ),
        )
        .more(
            MenuOption::new("Duplicate")
                .disabled(!has_selected)
                .on_press(|app: &mut App, _| save_script_action(app, true)),
        )
        .more(
            MenuOption::new("Delete script")
                .disabled(!has_selected)
                .on_press(|app: &mut App, _| delete_script_action(app)),
        )
        .build(app, cx);

    let editor = ui::code_editor(
        cx,
        "extensions-luau-ed",
        CodeEditor::new(
            "extensions-luau-source",
            "Luau script source",
            st.script_source.as_str(),
        )
        .language("lua")
        .on_change(|app: &mut App, _, next| app.extensions.script_source = next),
    );

    let (out_title, out_body): (String, El<App>) = match &st.script_output {
        _ if st.script_running => (
            "Output".to_string(),
            note_line(
                cx,
                "extensions-script-out-busy",
                "Running…",
                t.colors.text_muted,
            ),
        ),
        Some(out) if out.failed => (
            format!("Error after {} ms", out.duration_ms),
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
                format!("Output in {} ms", out.duration_ms),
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
            "Output".to_string(),
            note_line(
                cx,
                "extensions-script-out-idle",
                "Run shows what the script returns. Scripts run sandboxed, with no file or network access.",
                t.colors.text_muted,
            ),
        ),
    };
    let output = ui::part("extensions-script-output")
        .title(out_title)
        .body([out_body])
        .build(t);

    let editor_part = ui::part("extensions-script-editor")
        .title("Script")
        .body([bar, editor.grow(1.0).h(0.0)])
        .build(t);
    let detail = split(app, "extensions-script-out-split", split_at.layout().second)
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
