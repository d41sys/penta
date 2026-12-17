//! The files panel: the folder's name with its switcher, pin, menu and collapse; a filter; the
//! tree; and under it the card of the file last chosen.

use weft::kit::Banner;
use weft::kit::Tone;
use weft::{Align, Builtin, Cx, El, Role, col, el, row};

use super::doc::{head_lines, size_words};
use super::tree::{self, Row, View};
use super::{Menu, PREVIEW_BYTES, PREVIEW_LINES, Preview, State};
use crate::App;
use crate::ui::{self, FadeScroll, Kind, Tokens, form, space};

/// The panel's content; the shell gives it its column.
pub(super) fn view(app: &App, cx: &Cx) -> El<App> {
    let st = &app.files;
    let mut body = col()
        .key("files-panel")
        .w_full()
        .h_full()
        .child(head(app, cx))
        .child(filter(st, cx))
        .child(tree_region(app, cx));
    if st.selected.is_some() {
        body = body.child(card(app, cx));
    }
    body.children(overlays(app, cx))
}

fn folder_label(app: &App, path: &str) -> String {
    if path.is_empty() {
        app.host
            .as_ref()
            .and_then(|h| h.folder.file_name())
            .map_or_else(
                || "Workspace".to_string(),
                |n| n.to_string_lossy().into_owned(),
            )
    } else {
        path.rsplit('/').next().unwrap_or(path).to_string()
    }
}

fn head(app: &App, cx: &Cx) -> El<App> {
    let t = cx.theme();
    let tk = Tokens::of(t);
    let st = &app.files;
    let folders = tree::folders(&st.entries);
    let mut options = vec![folder_label(app, "")];
    options.extend(folders.iter().map(|f| f.to_string()));
    let at = if st.root.is_empty() {
        Some(0)
    } else {
        folders.iter().position(|f| *f == st.root).map(|i| i + 1)
    };
    let paths: Vec<String> = std::iter::once(String::new())
        .chain(folders.iter().map(|f| f.to_string()))
        .collect();
    let switcher = ui::select("files-folder", "Folder")
        .options(options)
        .selected(at)
        .open(st.menu == Some(Menu::Folder))
        .on_open(|s: &mut App, open| s.files.menu = open.then_some(Menu::Folder))
        .on_choose(move |s: &mut App, i| {
            if let Some(p) = paths.get(i) {
                super::set_root(s, p);
            }
        })
        .max_w(f32::MAX)
        .build(cx);
    row()
        .key("files-head")
        .w_full()
        .h(tk.chrome_h + 2.0 * space::XS)
        .pad_xy(space::SM, 0.0)
        .gap(space::XS)
        .align(Align::Center)
        .child(el().grow(1.0).min_w(0.0).child(switcher))
        .child(
            ui::chrome_button(
                "files-pin",
                if st.pinned {
                    "Unpin folder"
                } else {
                    "Pin folder"
                },
                Builtin::Pin,
            )
            .selected(st.pinned)
            .on_press(|s: &mut App, _| s.files.pinned = !s.files.pinned)
            .build(cx),
        )
        .child(
            ui::chrome_button("files-options", "File options", Builtin::Dots)
                .expanded(st.menu == Some(Menu::Options))
                .on_press(|s: &mut App, _| {
                    s.files.menu = (s.files.menu != Some(Menu::Options)).then_some(Menu::Options)
                })
                .build(cx),
        )
        .child(
            ui::chrome_button("files-collapse", "Hide files", Builtin::Sidebar)
                .on_press(|s: &mut App, a| s.toggle_files_panel(a))
                .build(cx),
        )
}

fn filter(st: &State, cx: &Cx) -> El<App> {
    let tk = Tokens::of(cx.theme());
    let field = row()
        .key("files-filter-row")
        .w_full()
        .pad_xy(space::SM, space::XS)
        .child(
            ui::field(cx, "files-filter", "Filter files", st.filter.clone())
                .placeholder("Filter by name")
                .on_change(|s: &mut App, _, v| s.files.filter = v)
                .build(cx)
                .w_full()
                .h(tk.control_h),
        );
    let Some(reason) = &st.git_off else {
        return field;
    };
    col().w_full().child(field).child(
        row()
            .key("files-git-off")
            .w_full()
            .pad_xy(space::SM, space::XS)
            .child(
                ui::text::caption(
                    cx.theme(),
                    "Git marks are off: this repository's config names external programs.",
                )
                .max_lines(2)
                .wrap(true)
                .grow(1.0)
                .min_w(0.0),
            )
            .tooltip(reason.clone()),
    )
}

fn tree_region(app: &App, cx: &Cx) -> El<App> {
    let st = &app.files;
    if let Some(err) = &st.list_error {
        return ui::error_state(cx, "files-list-err", err, |s: &mut App, _| {
            super::refresh(s)
        });
    }
    if !st.listed {
        return ui::loading_state(cx, "files-loading", "Reading files…");
    }
    let rows = tree::rows(
        &st.entries,
        &View {
            root: &st.root,
            filter: &st.filter,
            hidden: st.hidden,
            folded: &st.folded,
            git: &st.git,
        },
    );
    if rows.is_empty() {
        let (title, help) = if st.filter.trim().is_empty() {
            (
                "No files here",
                "Create one from the menu, or run a tool that writes reports.",
            )
        } else {
            (
                "Nothing matches",
                "No file name has those words. Clear the filter to see them all.",
            )
        };
        return ui::empty_state(cx, "files-empty", title, Some(help), None);
    }
    let mut list = col().key("files-tree").w_full();
    for r in &rows {
        list = list.child(tree_row(app, cx, r));
    }
    col()
        .w_full()
        .grow(1.0)
        .h(0.0)
        .fade_scroll_y(cx, "files-tree-scroll", ui::Surface::Page)
        .child(list)
}

fn mark_tone(mark: char) -> Tone {
    match mark {
        'D' | 'U' => Tone::Danger,
        'A' | '?' => Tone::Success,
        _ => Tone::Warning,
    }
}

fn tree_row(app: &App, cx: &Cx, r: &Row) -> El<App> {
    let t = cx.theme();
    let tk = Tokens::of(t);
    let st = &app.files;
    let chosen = !r.dir && st.selected.as_deref() == Some(r.path.as_str());
    let glyph = if r.dir {
        if r.open {
            Builtin::ChevronDown
        } else {
            Builtin::ChevronRight
        }
    } else {
        Builtin::File
    };
    let path = r.path.clone();
    let dbl = r.path.clone();
    let dir = r.dir;
    let mut line = row()
        .key(format!("files-row-{}", r.path))
        .role(Role::Option)
        .label(r.path.clone())
        .selected(chosen)
        .focusable()
        .focus_ring(t.colors.focus_ring)
        .w_full()
        .h(tk.row_h)
        .pad_xy(space::SM, 0.0)
        .gap(space::SM)
        .align(Align::Center)
        .fill(if chosen {
            ui::color::selection(t)
        } else {
            weft::Color::TRANSPARENT
        })
        .hover_fill(if chosen {
            ui::color::selection(t)
        } else {
            ui::color::hover(t)
        })
        .on_press(move |s: &mut App| super::choose(s, &path, dir));
    if !r.dir {
        line = line.on_double_click_with(move |s: &mut App, a| super::open_in_tab(s, a, &dbl));
    }
    line = line.children((r.depth > 0).then(|| el().w(r.depth as f32 * space::LG).shrink(0.0)));
    line = line.child(
        weft::icon(glyph)
            .size(tk.icon)
            .color(t.colors.text_muted)
            .el()
            .shrink(0.0),
    );
    if r.dir {
        line = line.child(
            weft::icon(Builtin::Folder)
                .size(tk.icon)
                .color(t.colors.text_muted)
                .el()
                .shrink(0.0),
        );
    }
    line = line.child(
        {
            let name = ui::text::body(t, r.name.clone());
            if r.dimmed {
                name.color(t.colors.text_muted)
            } else {
                name
            }
        }
        .max_lines(1)
        .min_w(0.0)
        .grow(1.0)
        .tooltip(r.path.clone()),
    );
    if let Some(m) = r.mark {
        line = line.child(
            ui::text::label(t, m.to_string())
                .color(ui::tool::tone_ink(t, mark_tone(m)))
                .shrink(0.0),
        );
    }
    line
}

/// The chosen file as a card under the tree: what it is, its first lines, and what can be done.
fn card(app: &App, cx: &Cx) -> El<App> {
    let t = cx.theme();
    let st = &app.files;
    let Some(path) = st.selected.clone() else {
        return el();
    };
    let name = path.rsplit('/').next().unwrap_or(&path).to_string();
    let armed = st.delete_armed.as_deref() == Some(path.as_str());
    let (open, review, delete) = (path.clone(), path.clone(), path.clone());
    let actions = [
        ui::icon_button(
            cx,
            "files-preview-open",
            "Open in a tab",
            Builtin::ExternalLink,
        )
        .on_press(move |s: &mut App, a| super::open_in_tab(s, a, &open))
        .build(cx),
        ui::icon_button(
            cx,
            "files-preview-review",
            "Send to Code review",
            Builtin::CodeXml,
        )
        .on_press(move |s: &mut App, a| super::send_to_review(s, a, &review))
        .build(cx),
        ui::icon_button(
            cx,
            "files-preview-delete",
            if armed {
                "Press again to delete"
            } else {
                "Delete"
            },
            if armed {
                Builtin::Warning
            } else {
                Builtin::Trash
            },
        )
        .on_press(move |s: &mut App, _| super::press_delete(s, &delete))
        .build(cx),
    ];
    let well = match &st.preview {
        Preview::Ready { path: p, content } if *p == path => match content {
            super::Content::Text(text) => {
                let head = crate::ui::text::sanitize_display(head_lines(
                    text,
                    PREVIEW_LINES,
                    PREVIEW_BYTES,
                ));
                let v = ui::text_version(&head);
                ui::code_view("files-preview-text", head, v)
                    .max_height(PREVIEW_LINES as f32 * 18.0)
                    .build(cx)
            }
            super::Content::Binary { bytes } => note_text(
                t,
                format!("Binary file, {}. Not shown.", size_words(*bytes)),
            ),
            super::Content::Large { bytes, .. } => note_text(
                t,
                format!(
                    "Large file{}. Not loaded.",
                    bytes.map_or(String::new(), |b| format!(", {}", size_words(b)))
                ),
            ),
        },
        Preview::Failed { path: p, error } if *p == path => {
            Banner::callout("files-preview-err", Tone::Danger, error.clone()).build(cx)
        }
        _ => note_text(t, "Reading…".to_string()),
    };
    col().key("files-card").w_full().shrink(0.0).child(
        ui::part("files-preview")
            .title(name)
            .actions(actions)
            .body([well])
            .build(t),
    )
}

fn note_text(t: &weft::Theme, words: String) -> El<App> {
    ui::text::body(t, words)
        .key("files-preview-note")
        .color(t.colors.text_muted)
}

fn overlays(app: &App, cx: &Cx) -> Vec<El<App>> {
    let st = &app.files;
    let mut out = Vec::new();
    if st.menu == Some(Menu::Options) {
        let t = cx.theme();
        let hidden = ui::checkbox("files-hidden", "Show hidden files")
            .state(st.hidden)
            .on_change(|s: &mut App, _, c| s.files.hidden = c.is_on())
            .build(cx);
        let new_file = ui::button(cx, "files-new", "New file…", Kind::Quiet)
            .icon(Builtin::Plus)
            .on_press(|s: &mut App, _| {
                s.files.menu = None;
                s.files.creating = Some(String::new());
            })
            .build(cx);
        let refresh = ui::button(cx, "files-refresh", "Refresh", Kind::Quiet)
            .icon(Builtin::Refresh)
            .on_press(|s: &mut App, _| super::refresh(s))
            .build(cx);
        let fold = ui::button(cx, "files-fold-all", "Fold all folders", Kind::Quiet)
            .on_press(|s: &mut App, _| {
                let dirs: Vec<String> = s
                    .files
                    .entries
                    .iter()
                    .filter(|e| e.dir)
                    .map(|e| e.path.clone())
                    .collect();
                s.files.folded.extend(dirs);
            })
            .build(cx);
        let git = ui::text::caption(
            t,
            if st.git_on {
                "Git marks: M changed, A added, D deleted, ? untracked. Ignored files are dimmed."
            } else {
                "Not a git work tree: no marks."
            },
        );
        out.push(
            ui::popover_panel("files-options-panel", "files-options", "Files")
                .width(260.0)
                .child(
                    col()
                        .gap(space::SM)
                        .child(hidden)
                        .child(new_file)
                        .child(refresh)
                        .child(fold)
                        .child(git),
                )
                .on_close(|s: &mut App, _| s.files.menu = None)
                .build(cx),
        );
    }
    if let Some(name) = &st.creating {
        let at = if st.root.is_empty() {
            "the workspace".to_string()
        } else {
            st.root.clone()
        };
        out.extend(
            ui::dialog("files-new-dialog", "New file")
                .field(form::field(
                    cx,
                    "files-new-name-field",
                    &format!("Name, in {at}"),
                    ui::field(cx, "files-new-name", "New file name", name.clone())
                        .placeholder("reports/summary.md")
                        .on_change(|s: &mut App, _, v| s.files.creating = Some(v))
                        .on_submit(|s: &mut App, _| super::create_file(s))
                        .build(cx)
                        .w_full(),
                ))
                .focus("files-new-name:input")
                .primary("Create", |s: &mut App, _| super::create_file(s))
                .primary_enabled(!name.trim().is_empty())
                .on_dismiss(|s: &mut App, _| s.files.creating = None)
                .build(cx),
        );
    }
    out
}
