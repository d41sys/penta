//! The Note pane: a toolbar, then the note's text beside its rendering (Formatted) or alone
//! (Source).

use weft::kit::{MenuOption, Tone};
use weft::{Builtin, Cx, El, col};

use super::store::Attach;
use super::{Mode, Panel, State, writer};
use crate::App;
use crate::panes::Pane;
use crate::panes::notes::preview_region;
use ui::{self, Item, Size, Tokens, form, space};

const MODES: [&str; 2] = ["Formatted", "Source"];

pub(super) fn header_actions(_app: &App, cx: &Cx) -> Vec<El<App>> {
    vec![
        ui::chrome_button("note-new", "New note", Builtin::Plus)
            .on_press(|s: &mut App, a| super::new_note(s, a))
            .build(cx),
    ]
}

/// What the writer says about the shown note.
fn status(st: &State) -> (&'static str, Tone) {
    let path = st.path();
    let unsaved = st.drafts.get(&path).is_some_and(|d| d.text != d.stored);
    if st.writer.failed() {
        ("Not saved", Tone::Danger)
    } else if unsaved || st.writer.busy() {
        ("Saving…", Tone::Neutral)
    } else {
        ("Saved", Tone::Neutral)
    }
}

pub(super) fn view(app: &App, cx: &Cx) -> El<App> {
    let st = &app.note;
    if let Some(err) = &st.load_error {
        return ui::error_state(cx, "note-load-err", err, |s: &mut App, _| {
            s.note.load_error = None;
            super::load(s);
        });
    }
    if !st.loaded {
        return ui::loading_state(cx, "note-loading", "Reading notes…");
    }
    let size = app.pane_size(cx, Pane::Note);
    let width = app.pane_width(cx, Pane::Note);
    let t = cx.theme();
    let (words, tone) = status(st);
    let mode = ui::segmented("note-mode", "Note view", MODES)
        .selected(Some(match st.mode {
            Mode::Formatted => 0,
            Mode::Source => 1,
        }))
        .on_select(|s: &mut App, _, i| {
            s.note.mode = if i == 0 {
                Mode::Formatted
            } else {
                Mode::Source
            }
        })
        .fold(size, st.mode_open, |s: &mut App, o| s.note.mode_open = o)
        .build(cx);
    let mode_w: f32 = if size == Size::Compact {
        let tk = Tokens::of(t);
        MODES
            .iter()
            .map(|l| ui::text_w(tk.text.label.size, l))
            .fold(0.0, f32::max)
            + 2.0 * space::MD
            + tk.icon
            + 2.0 * space::XS
    } else {
        MODES
            .iter()
            .map(|l| ui::text_w(Tokens::of(t).text.label.size, l) + 2.0 * space::MD)
            .sum::<f32>()
            + 2.0 * space::XS
    };
    let caption = |words: String| {
        let w = ui::text_w(Tokens::of(t).text.caption.size, &words);
        Item::new(
            ui::text::caption(t, words.clone())
                .tooltip(words)
                .min_w(0.0),
            w,
        )
    };
    let mut bar = ui::toolbar("note-toolbar", width).start(Item::new(mode, mode_w));
    if let Some(meta) = st.meta()
        && let Some(a) = &meta.attach
    {
        bar = bar.end(caption(format!("On {}", a.words())));
    }
    bar = bar.end(
        Item::new(
            ui::text::caption(t, words)
                .key("note-status")
                .color(ui::tool::tone_ink(t, tone))
                .tabular_nums(),
            ui::text_w(Tokens::of(t).text.caption.size, "Not saved"),
        )
        .fold_info(0, words),
    );
    if st.meta().is_some() {
        bar =
            bar.more(MenuOption::new("Rename…").icon(Builtin::Pencil).on_press(
                |s: &mut App, _| {
                    s.note.rename = s.note.meta().map(|m| m.title.clone()).unwrap_or_default();
                    s.note.panel = Some(Panel::Rename);
                },
            ))
            .more(attach_entry(app));
        bar = bar.more(
            MenuOption::new("Delete note…")
                .icon(Builtin::Trash)
                .danger(true)
                .on_press(|s: &mut App, _| s.note.panel = Some(Panel::Delete)),
        );
    }
    let bar = bar.build(app, cx);

    let editor = ui::text_area("note-input", "Note text", st.shown_text().to_string())
        .placeholder("Write in Markdown. It saves as you type.")
        .fill()
        .on_change(|s: &mut App, _, v| writer::edit(s, v))
        .build(cx);
    let source = ui::part("note-source")
        .title("Markdown")
        .well(editor)
        .build(t)
        .w_full()
        .grow(1.0)
        .h(0.0);
    let body = match st.mode {
        Mode::Source => col().w_full().grow(1.0).h(0.0).child(source),
        Mode::Formatted => {
            let preview = ui::part("note-preview")
                .title("Preview")
                .body([preview_region(cx, "note-preview-body", &st.md)])
                .build(t)
                .w_full()
                .grow(1.0)
                .h(0.0);
            let span = app.body_span(cx, Pane::Note);
            col().w_full().grow(1.0).h(0.0).child(
                ui::split("note-split", "Resize", &st.splits.get("note-split"), span)
                    .initial(0.5)
                    .stack(size == Size::Compact)
                    .build(cx, source, preview, |s| s.note.splits.at("note-split")),
            )
        }
    };
    col()
        .key("note-pane")
        .w_full()
        .h_full()
        .child(bar)
        .child(body)
        .children(dialogs(app, cx))
}

/// "Attach to…": the pane in focus, the request chosen in History, the finding chosen in
/// Findings, or nothing.
fn attach_entry(app: &App) -> MenuOption<App> {
    let focus = app
        .shell
        .active_tab()
        .map(|t| t.focus)
        .filter(|p| p.kind != Pane::Note);
    let request = app.history.selected();
    let finding = app.findings.selected_finding().map(str::to_string);
    let mut items = Vec::new();
    items.push(
        MenuOption::new(match focus {
            Some(p) => format!("The {} pane", p.title()),
            None => "The focused pane".to_string(),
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
            Some(id) => format!("Request #{id}"),
            None => "The request chosen in History".to_string(),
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
            Some(id) => format!("Finding {id}"),
            None => "The finding chosen in Findings".to_string(),
        })
        .disabled(finding.is_none())
        .on_press(move |s: &mut App, _| {
            if let Some(id) = finding.clone() {
                super::attach_shown(s, Some(Attach::Finding(id)));
            }
        }),
    );
    items.push(MenuOption::separator());
    items.push(MenuOption::new("Detach").on_press(|s: &mut App, _| super::attach_shown(s, None)));
    MenuOption::new("Attach to").submenu(items)
}

fn dialogs(app: &App, cx: &Cx) -> Vec<El<App>> {
    let st = &app.note;
    match st.panel {
        Some(Panel::Rename) => ui::dialog("note-rename-dialog", "Rename note")
            .field(form::field(
                cx,
                "note-rename-field",
                "Title",
                ui::field(cx, "note-rename", "Note title", st.rename.clone())
                    .on_change(|s: &mut App, _, v| s.note.rename = v)
                    .on_submit(|s: &mut App, _| super::rename_shown(s))
                    .build(cx)
                    .w_full(),
            ))
            .focus("note-rename:input")
            .primary("Rename", |s: &mut App, _| super::rename_shown(s))
            .primary_enabled(!st.rename.trim().is_empty())
            .on_dismiss(|s: &mut App, _| s.note.panel = None)
            .build(cx),
        Some(Panel::Delete) => ui::dialog("note-delete-dialog", "Delete note")
            .field(ui::text::body(
                cx.theme(),
                "The note and its file are removed. This cannot be undone.",
            ))
            .primary("Delete note", |s: &mut App, _| super::delete_shown(s))
            .danger(true)
            .on_dismiss(|s: &mut App, _| s.note.panel = None)
            .build(cx),
        None => Vec::new(),
    }
}
