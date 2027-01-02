//! The Note pane: every note in a rail, and the chosen one's text beside its rendering (Split)
//! or alone (Source).

use weft::kit::{MenuOption, Tone};
use weft::{Builtin, Cx, El, col};

use super::store::{Attach, Meta, WORKSPACE_PATH};
use super::{Mode, Panel, State, writer};
use crate::App;
use crate::panes::Pane;
use crate::panes::notes::preview_region;
use ui::{self, Size, form};

const MODES: [&str; 2] = ["note.mode_split", "note.mode_source"];

/// More (rename, attach, the file, where it opens, delete) and New note.
pub(super) fn header_tools(app: &App, _cx: &Cx) -> ui::HeaderTools<App> {
    let st = &app.note;
    let tools = ui::header_tools("note-toolbar");
    if !st.loaded || st.load_error.is_some() {
        return tools;
    }
    let listed = st.meta().is_some();
    tools
        .more(
            MenuOption::new(app.text("note.rename_menu"))
                .icon(Builtin::Pencil)
                .disabled(!listed)
                .on_press(|s: &mut App, _| ask_rename(s)),
        )
        .more(attach_entry(app).disabled(!listed))
        .more(MenuOption::separator())
        .more(
            MenuOption::new(crate::i18n::file_manager_label())
                .icon(Builtin::Folder)
                .on_press(super::reveal),
        )
        .more(
            MenuOption::new(app.text("note.copy_path"))
                .icon(Builtin::Copy)
                .on_press(super::copy_path),
        )
        .more(
            MenuOption::new(app.text("note.open_right"))
                .checked(app.shell.layout_prefs.note_at_right)
                .on_press(super::toggle_right),
        )
        .more(MenuOption::separator())
        .more(
            MenuOption::new(app.text("note.delete_menu"))
                .icon(Builtin::Trash)
                .danger(true)
                .disabled(!listed)
                .on_press(|s: &mut App, _| s.note.panel = Some(Panel::Delete)),
        )
        .primary(
            "note-new",
            &app.text("note.new_note"),
            Some(Builtin::Plus),
            false,
            super::new_note,
        )
}

fn ask_rename(app: &mut App) {
    app.note.rename = app.note.meta().map(|m| m.title.clone()).unwrap_or_default();
    app.note.panel = Some(Panel::Rename);
}

/// What the writer says about the shown note.
fn status(st: &State) -> (&'static str, Tone) {
    let path = st.path();
    let unsaved = st.drafts.get(&path).is_some_and(|d| d.text != d.stored);
    if st.writer.failed() {
        ("note.status_not_saved", Tone::Danger)
    } else if unsaved || st.writer.busy() {
        ("note.status_saving", Tone::Neutral)
    } else {
        ("note.status_saved", Tone::Neutral)
    }
}

pub(super) fn view(app: &App, cx: &Cx) -> El<App> {
    let st = &app.note;
    if let Some(err) = &st.load_error {
        return ui::error_state(cx, "note-load-err", err, |s: &mut App, _| {
            s.note.load_error = None;
            s.note.loaded = false;
            super::load(s);
        });
    }
    if !st.loaded {
        return ui::loading_state(cx, "note-loading", cx.text("note.reading"));
    }
    let split = ui::master_detail(
        "note-columns",
        cx.text("note.resize_columns"),
        &st.splits.get("note-columns"),
        app.body_box(cx, Pane::Note),
    );
    let detail_box = split.layout().second;
    let columns = split.build(cx, rail(app, cx), editor(app, cx, detail_box), |s| {
        s.note.splits.at("note-columns")
    });
    col()
        .key("note-pane")
        .w_full()
        .h_full()
        .child(columns)
        .children(dialogs(app, cx))
}

/// Every note by title and date, the workspace note first.
fn rail(app: &App, cx: &Cx) -> El<App> {
    let st = &app.note;
    let listed = st.meta().is_some();
    let head = ui::rail_head(
        cx,
        "note-rail-head",
        &app.text("note.rail_title"),
        [
            ui::icon_button(
                cx,
                "note-rename-open",
                cx.text("note.rename_note"),
                Builtin::Pencil,
            )
            .disabled(!listed)
            .on_press(|s: &mut App, _| ask_rename(s))
            .build(cx),
            ui::icon_button(
                cx,
                "note-delete-open",
                cx.text("note.delete_note"),
                Builtin::Trash,
            )
            .disabled(!listed)
            .on_press(|s: &mut App, _| s.note.panel = Some(Panel::Delete))
            .build(cx),
        ],
    );
    let rows = st.titles().into_iter().enumerate().map(|(i, title)| {
        let meta = i.checked_sub(1).and_then(|i| st.index.get(i));
        let path = meta.map_or_else(|| WORKSPACE_PATH.to_string(), Meta::path);
        let date = st
            .dates
            .get(&path)
            .copied()
            .or_else(|| meta.and_then(Meta::made_ms))
            .map(ui::utc_stamp)
            .unwrap_or_default();
        let detail = match meta.and_then(|m| m.attach.as_ref()) {
            Some(a) => format!("{date}, {}", a.shown()),
            None => date,
        };
        ui::rail_row(format!("note-row-{i}"), title)
            .detail(detail)
            .selected(i == st.active)
            .on_press(move |s: &mut App, _| s.note.select(i))
    });
    col().w_full().h_full().child(head).child(ui::rail_list(
        cx,
        "note-list",
        cx.text("note.notes"),
        rows,
    ))
}

/// The shown note: its text beside its rendering, or the text alone.
fn editor(app: &App, cx: &Cx, size: (f32, f32)) -> El<App> {
    let st = &app.note;
    let t = cx.theme();
    let (words, tone) = status(st);
    let mode = ui::segmented(
        "note-mode",
        cx.text("note.view_name"),
        MODES.map(|key| cx.text(key)),
    )
    .selected(Some(match st.mode {
        Mode::Split => 0,
        Mode::Source => 1,
    }))
    .on_select(|s: &mut App, _, i| s.note.mode = if i == 0 { Mode::Split } else { Mode::Source })
    .build(cx);
    let attached = st
        .meta()
        .and_then(|m| m.attach.as_ref())
        .map(|a| cx.format("note.on", &[("what", &a.shown())]));
    let strip = ui::part::title_strip(
        t,
        "note-source-strip",
        Some("Markdown"),
        attached.as_deref(),
        Some((cx.text(words).to_string(), tone)),
        [mode],
    );
    let area = ui::text_area(
        "note-input",
        cx.text("note.text_name"),
        st.shown_text().to_string(),
    )
    .placeholder(cx.text("note.placeholder"))
    .fill()
    .on_change(|s: &mut App, _, v| writer::edit(s, v))
    .build(cx);
    let source = ui::part("note-source")
        .bar(strip)
        .well(area)
        .build(t)
        .w_full()
        .grow(1.0)
        .h(0.0);
    match st.mode {
        Mode::Source => col().w_full().grow(1.0).h(0.0).child(source),
        Mode::Split => {
            let preview = ui::part("note-preview")
                .title(cx.text("note.preview"))
                .body([preview_region(cx, "note-preview-body", &st.md)])
                .build(t)
                .w_full()
                .grow(1.0)
                .h(0.0);
            col().w_full().grow(1.0).h(0.0).child(
                ui::split(
                    "note-split",
                    cx.text("note.resize"),
                    &st.splits.get("note-split"),
                    size,
                )
                .initial(0.5)
                .stack(Size::of(size.0) == Size::Compact)
                .build(cx, source, preview, |s| s.note.splits.at("note-split")),
            )
        }
    }
}

/// "Attach to…": the pane in focus, the request chosen in History, the finding chosen in
/// Findings, or nothing.
fn attach_entry(app: &App) -> MenuOption<App> {
    let focus = app.note.from;
    let request = app.history.selected();
    let finding = app.findings.selected_finding().map(str::to_string);
    let mut items = Vec::new();
    items.push(
        MenuOption::new(match focus {
            Some(p) => app.format("note.the_pane", &[("title", &app.text(p.title_key()))]),
            None => app.text("note.focused_pane"),
        })
        .disabled(focus.is_none())
        .on_press(move |s: &mut App, _| {
            if let Some(p) = focus {
                super::attach_shown(s, Some(Attach::Pane(p.id().to_string())));
            }
        }),
    );
    items.push(
        MenuOption::new(match request {
            Some(id) => app.format("note.request_menu", &[("id", &id)]),
            None => app.text("note.request_chosen"),
        })
        .disabled(request.is_none())
        .on_press(move |s: &mut App, _| {
            if let Some(id) = request {
                super::attach_shown(s, Some(Attach::Request(id)));
            }
        }),
    );
    items.push(
        MenuOption::new(match &finding {
            Some(id) => app.format("note.finding_menu", &[("id", &id)]),
            None => app.text("note.finding_chosen"),
        })
        .disabled(finding.is_none())
        .on_press(move |s: &mut App, _| {
            if let Some(id) = finding.clone() {
                super::attach_shown(s, Some(Attach::Finding(id)));
            }
        }),
    );
    items.push(MenuOption::separator());
    items.push(
        MenuOption::new(app.text("note.detach"))
            .on_press(|s: &mut App, _| super::attach_shown(s, None)),
    );
    MenuOption::new(app.text("note.attach_to")).submenu(items)
}

fn dialogs(app: &App, cx: &Cx) -> Vec<El<App>> {
    let st = &app.note;
    match st.panel {
        Some(Panel::Rename) => ui::dialog("note-rename-dialog", cx.text("note.rename_note"))
            .field(form::field(
                cx,
                "note-rename-field",
                cx.text("note.title"),
                ui::field(
                    cx,
                    "note-rename",
                    cx.text("note.title_name"),
                    st.rename.clone(),
                )
                .on_change(|s: &mut App, _, v| s.note.rename = v)
                .on_submit(|s: &mut App, _| super::rename_shown(s))
                .build(cx)
                .w_full(),
            ))
            .focus("note-rename:input")
            .primary(cx.text("note.rename"), |s: &mut App, _| {
                super::rename_shown(s)
            })
            .primary_enabled(!st.rename.trim().is_empty())
            .on_dismiss(|s: &mut App, _| s.note.panel = None)
            .build(cx),
        Some(Panel::Delete) => ui::dialog("note-delete-dialog", cx.text("note.delete_note"))
            .field(ui::text::body(cx.theme(), cx.text("note.delete_warning")))
            .primary(cx.text("note.delete_note"), |s: &mut App, _| {
                super::delete_shown(s)
            })
            .danger(true)
            .on_dismiss(|s: &mut App, _| s.note.panel = None)
            .build(cx),
        None => Vec::new(),
    }
}
