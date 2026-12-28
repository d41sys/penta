//! The files panel: the folder's name with its switcher, pin, menu and collapse; a filter; the
//! tree; and under it the card of the file last chosen.

use weft::kit::{MenuOption, Tone};
use weft::{Align, Builtin, Cross, Cx, Edges, El, Role, Side, col, el, row};

use super::doc::{head_lines, size_words};
use super::tree::{self, Row, View};
use super::{Menu, PREVIEW_BYTES, PREVIEW_LINES, Preview, State};
use crate::App;
use ui::{self, FadeScroll, Tokens, form, space};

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
                || app.text("files.workspace"),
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
    let switcher = ui::select("files-folder", cx.text("files.folder"))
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
                cx.text(if st.pinned {
                    "files.unpin_folder"
                } else {
                    "files.pin_folder"
                }),
                Builtin::Pin,
            )
            .selected(st.pinned)
            .on_press(|s: &mut App, _| s.files.pinned = !s.files.pinned)
            .build(cx),
        )
        .child(options_menu(st, cx))
        .child(
            ui::chrome_button(
                "files-collapse",
                cx.text("files.hide_files"),
                Builtin::Sidebar,
            )
            .on_press(|s: &mut App, a| s.toggle_files_panel(a))
            .build(cx),
        )
}

/// What can be done to the whole tree, and whether hidden files are in it.
fn options_menu(st: &State, cx: &Cx) -> El<App> {
    let mut entries = vec![
        MenuOption::new(cx.text("files.new_file_menu"))
            .icon(Builtin::Plus)
            .on_press(|s: &mut App, _| s.files.creating = Some(String::new())),
        MenuOption::new(cx.text("files.refresh"))
            .icon(Builtin::Refresh)
            .on_press(|s: &mut App, _| s.refreshing(super::refresh)),
        MenuOption::new(cx.text("files.fold_all")).on_press(|s: &mut App, _| {
            let dirs: Vec<String> = s
                .files
                .entries
                .iter()
                .filter(|e| e.dir)
                .map(|e| e.path.clone())
                .collect();
            s.files.folded.extend(dirs);
        }),
        MenuOption::separator(),
        MenuOption::new(cx.text("files.show_hidden"))
            .checked(st.hidden)
            .on_press(|s: &mut App, _| s.files.hidden = !s.files.hidden),
    ];
    if !st.git_on && st.git_off.is_none() {
        entries.push(MenuOption::new(cx.text("files.not_git")).disabled(true));
    }
    let trigger = ui::chrome_button("files-options", cx.text("files.options"), Builtin::Dots)
        .build(cx)
        .shrink(0.0);
    ui::dropdown(
        cx,
        "files-options",
        cx.text("files.options"),
        trigger,
        st.menu == Some(Menu::Options),
    )
    .items(entries)
    .placement(Side::Bottom, Cross::End)
    .on_open(|s: &mut App, open| s.files.menu = open.then_some(Menu::Options))
    .build(cx)
}

fn filter(st: &State, cx: &Cx) -> El<App> {
    let tk = Tokens::of(cx.theme());
    let field = row()
        .key("files-filter-row")
        .w_full()
        .pad_xy(space::SM, space::XS)
        .child(
            ui::field(
                cx,
                "files-filter",
                cx.text("files.filter_files"),
                st.filter.clone(),
            )
            .placeholder(cx.text("files.filter_by_name"))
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
                ui::text::caption(cx.theme(), cx.text("files.git_off"))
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
        return ui::loading_state(cx, "files-loading", cx.text("files.reading_files"));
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
            (cx.text("files.no_files"), cx.text("files.no_files_hint"))
        } else {
            (cx.text("files.no_match"), cx.text("files.no_match_hint"))
        };
        return ui::empty_state(cx, "files-empty", title, Some(help), None);
    }
    let mut list = col()
        .key("files-tree")
        .w_full()
        .gap(space::XXS)
        .pad_xy(space::SM, space::XS);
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

fn mark_key(mark: char) -> &'static str {
    match mark {
        'M' => "files.mark.changed",
        'A' => "files.mark.added",
        'D' => "files.mark.deleted",
        '?' => "files.mark.untracked",
        'U' => "files.mark.unmerged",
        _ => "files.mark.since_commit",
    }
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
        .shrink(0.0)
        .h(tk.control_h)
        // The rail's row: words 8 px in from the rounded box, 16 px a level.
        .pad_edges(Edges {
            top: 0.0,
            right: space::SM,
            bottom: 0.0,
            left: space::SM + space::LG * r.depth as f32,
        })
        .gap(tk.gap)
        .radius(tk.radius.control)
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
    let glyph_el = |g: Builtin| {
        weft::icon(g)
            .size(tk.icon)
            .color(t.colors.text_muted)
            .el()
            .shrink(0.0)
    };
    // A file keeps the chevron's column, so names at one depth line up.
    line = if r.dir {
        line.child(glyph_el(if r.open {
            Builtin::ChevronDown
        } else {
            Builtin::ChevronRight
        }))
        .child(glyph_el(Builtin::Folder))
    } else {
        line.child(el().w(tk.icon).shrink(0.0))
            .child(glyph_el(Builtin::File))
    };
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
                .shrink(0.0)
                .tooltip(cx.text(mark_key(m))),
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
            cx.text("files.open_in_tab"),
            Builtin::ExternalLink,
        )
        .on_press(move |s: &mut App, a| super::open_in_tab(s, a, &open))
        .build(cx),
        ui::icon_button(
            cx,
            "files-preview-review",
            cx.text("files.send_to_review"),
            Builtin::CodeXml,
        )
        .on_press(move |s: &mut App, a| super::send_to_review(s, a, &review))
        .build(cx),
        ui::icon_button(
            cx,
            "files-preview-delete",
            cx.text(if armed {
                "files.press_again"
            } else {
                "files.delete"
            }),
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
                let head =
                    ui::text::sanitize_display(head_lines(text, PREVIEW_LINES, PREVIEW_BYTES));
                let v = ui::text_version(&head);
                ui::code_view("files-preview-text", head, v)
                    .max_height(PREVIEW_LINES as f32 * 18.0)
                    .build(cx)
            }
            super::Content::Binary { bytes } => note_text(
                t,
                cx.format("files.preview_binary", &[("size", &size_words(*bytes))]),
            ),
            super::Content::Large { bytes, .. } => note_text(
                t,
                cx.format(
                    "files.preview_large",
                    &[(
                        "size",
                        &bytes.map_or(String::new(), |b| format!(", {}", size_words(b))),
                    )],
                ),
            ),
        },
        Preview::Failed { path: p, error } if *p == path => {
            form::error(t, "files-preview-err", error).pad_xy(Tokens::of(t).inset, space::SM)
        }
        _ => note_text(t, cx.text("files.reading").to_string()),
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
    if let Some(name) = &st.creating {
        let at = if st.root.is_empty() {
            cx.text("files.the_workspace").to_string()
        } else {
            st.root.clone()
        };
        out.extend(
            ui::dialog("files-new-dialog", cx.text("files.new_file"))
                .field(form::field(
                    cx,
                    "files-new-name-field",
                    &cx.format("files.name_in", &[("at", &at)]),
                    ui::field(
                        cx,
                        "files-new-name",
                        cx.text("files.new_file_name"),
                        name.clone(),
                    )
                    .placeholder("reports/summary.md")
                    .on_change(|s: &mut App, _, v| s.files.creating = Some(v))
                    .on_submit(|s: &mut App, _| super::create_file(s))
                    .build(cx)
                    .w_full(),
                ))
                .focus("files-new-name:input")
                .primary(cx.text("files.create"), |s: &mut App, _| {
                    super::create_file(s)
                })
                .primary_enabled(!name.trim().is_empty())
                .on_dismiss(|s: &mut App, _| s.files.creating = None)
                .build(cx),
        );
    }
    out
}
