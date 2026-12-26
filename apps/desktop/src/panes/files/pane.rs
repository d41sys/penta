//! The File pane: the open file as a viewer or editor with syntax highlighting.

use weft::kit::{CodeEditor, Tone};
use weft::{Builtin, Cx, El, col};

use super::doc::size_words;
use super::tree::language;
use super::{Body, Doc};
use crate::App;
use ui::{self, HeaderTools, Kind};

/// The open file's buttons, after its path where it lies in a folder (the tab says its name).
pub(super) fn header_tools(app: &App, cx: &Cx) -> HeaderTools<App> {
    let st = &app.files;
    let Some(doc) = st.current() else {
        return HeaderTools::from(Vec::new());
    };
    let text = doc.body == Body::Text;
    let path = doc.path.clone();
    let buttons = vec![
        ui::chrome_button(
            "files-edit",
            if doc.editing { "Stop editing" } else { "Edit" },
            Builtin::PenLine,
        )
        .selected(doc.editing)
        .disabled(!text || doc.locked)
        .on_press(|s: &mut App, _| {
            if let Some(d) = s.files.docs.get_mut(s.files.active) {
                d.editing = !d.editing;
            }
        })
        .build(cx),
        ui::chrome_button("files-save", "Save file", Builtin::Save)
            .disabled(!text || !doc.dirty || doc.saving)
            .on_press(|s: &mut App, _| super::save(s))
            .build(cx),
        ui::chrome_button("files-review", "Send to Code review", Builtin::CodeXml)
            .on_press(move |s: &mut App, a| super::send_to_review(s, a, &path))
            .build(cx),
        ui::chrome_button("files-close", "Close file", Builtin::Close)
            .on_press(|s: &mut App, _| {
                let at = s.files.active;
                super::close_doc(s, at);
            })
            .build(cx),
    ];
    let tools = HeaderTools::from(buttons);
    if doc.path.contains('/') {
        tools.count(doc.path.clone())
    } else {
        tools
    }
}

pub(super) fn view(app: &App, cx: &Cx) -> El<App> {
    let st = &app.files;
    let Some(doc) = st.current() else {
        return ui::empty_state(
            cx,
            "files-pane-empty",
            "No file open",
            Some("Double-click a file in the files panel to open it here."),
            (!st.panel_open).then(|| {
                ui::button(cx, "files-show", "Show files", Kind::Quiet)
                    .icon(Builtin::Sidebar)
                    .on_press(|s: &mut App, a| s.toggle_files_panel(a))
                    .build(cx)
            }),
        );
    };
    let mut root = col()
        .key("files-pane")
        .w_full()
        .h_full()
        .child(body(doc, cx));
    if let Some(path) = &st.closing {
        root = root.children(discard_dialog(cx, path));
    }
    root
}

fn body(doc: &Doc, cx: &Cx) -> El<App> {
    match &doc.body {
        Body::Loading => ui::loading_state(cx, "files-doc-loading", "Reading the file…"),
        Body::Text => {
            // Unsaved edits are marked on the file's tab, so only a lock needs words here.
            let warning = doc
                .locked
                .then(|| "Read only: the file holds U+FEFF characters".to_string());
            editor(doc, cx, !doc.editing, warning)
        }
        Body::Binary(bytes) => ui::empty_state(
            cx,
            "files-doc-binary",
            "Binary file",
            Some(&format!(
                "{} holds {} that are not text, so it is not shown.",
                doc.path,
                size_words(*bytes)
            )),
            None,
        ),
        Body::Large(bytes) if doc.text.is_empty() => ui::empty_state(
            cx,
            "files-doc-large",
            "File too large to open",
            Some(&format!(
                "{}{} is over {} and does not start with text, so it is not loaded.",
                doc.path,
                bytes.map_or(String::new(), |b| format!(" ({})", size_words(b))),
                size_words(super::VIEW_LIMIT)
            )),
            None,
        ),
        Body::Large(bytes) => {
            let words = format!(
                "First {} of {}, read only",
                size_words(super::HEAD_LIMIT),
                bytes.map_or("a larger file".to_string(), size_words)
            );
            editor(doc, cx, true, Some(words))
        }
        Body::Failed(err) => {
            let path = doc.path.clone();
            ui::error_state(cx, "files-doc-err", err, move |s: &mut App, _| {
                if let Some(d) = s.files.docs.iter_mut().find(|d| d.path == path) {
                    d.body = Body::Loading;
                }
                super::read_doc(s, &path);
            })
        }
    }
}

fn discard_dialog(cx: &Cx, path: &str) -> Vec<El<App>> {
    let name = path.rsplit('/').next().unwrap_or(path);
    ui::dialog("files-discard-dialog", "Close with unsaved changes?")
        .field(ui::text::body(
            cx.theme(),
            format!("{name} has edits that are not saved. Closing it throws them away."),
        ))
        .primary("Discard changes", |s: &mut App, _| {
            super::discard_closing(s)
        })
        .danger(true)
        .on_dismiss(|s: &mut App, _| s.files.closing = None)
        .build(cx)
}

/// The file's text under the editor's own strip, and over it why it cannot be edited.
fn editor(doc: &Doc, cx: &Cx, read_only: bool, warning: Option<String>) -> El<App> {
    let editor = CodeEditor::new(
        "files-code",
        format!("Text of {}", doc.path),
        doc.text.as_str(),
    )
    .language(language(&doc.path))
    .read_only(read_only)
    .on_change(|s: &mut App, _, v| super::edit(s, v));
    let strip = warning.map(|words| {
        ui::part::title_strip(
            cx.theme(),
            "files-doc-strip",
            None,
            None,
            Some((words, Tone::Warning)),
            [],
        )
    });
    let mut part = ui::part("files-doc").body([ui::code_editor(cx, "files-code-region", editor)]);
    if let Some(strip) = strip {
        part = part.bar(strip);
    }
    col()
        .w_full()
        .grow(1.0)
        .h(0.0)
        .child(part.build(cx.theme()).h_full())
}
