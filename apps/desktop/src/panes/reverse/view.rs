//! What the Reverse Engineering pane draws: the empty, busy and error states, and the three
//! parts of an open binary (summary over navigator beside main view), with the Open and
//! Rename/Comment popovers.

use std::path::Path;

use domain::re::{Stage, XrefInfo, XrefKind};
use weft::{
    Act, Align, Builtin, Cursor, Cx, DropAction, DropPayload, DropPhase, El, OpenOptions, col, el,
    row,
};

use super::summary::{bytes_words, hex};
use super::{
    Doc, FILE_TAG, FileEntry, LISTING_PAGE, Load, Panel, Tab, cancel, go, go_to_listing,
    hex as hex_tab, nav, on_drop, open, open_edit, poll_progress, retry, save_edit, set_cursor,
    summary, toggle_open_panel,
};
use crate::App;
use crate::panes::Pane;
use ui::{self, FadeScroll, Kind, Surface, Tokens, grid, space, text};

const SPLIT_ROWS: &str = "reverse-split-rows";
const SPLIT_COLS: &str = "reverse-split-cols";
const PANEL_W: f32 = 480.0;
const PROGRESS_TICK: f32 = 0.2;
/// References shown at a time under the code; the rest scroll.
const XREF_ROWS_SHOWN: f32 = 5.0;
/// Files the Open popover lists at a time.
const FILES_SHOWN: usize = 200;

fn listing_cols<'a>(cx: &'a Cx) -> [grid::Col<'a>; 4] {
    [
        grid::Col::text(cx.text("reverse.col.address"), 112.0),
        grid::Col::text(cx.text("reverse.col.bytes"), 112.0).drops(2),
        grid::Col::fill(cx.text("reverse.col.instruction"), 200.0),
        grid::Col::text(cx.text("reverse.col.comment"), 200.0).drops(1),
    ]
}

fn xref_cols<'a>(cx: &'a Cx) -> [grid::Col<'a>; 3] {
    [
        grid::Col::fill(cx.text("reverse.col.from"), 140.0),
        grid::Col::text(cx.text("reverse.col.address"), 112.0),
        grid::Col::text(cx.text("reverse.col.kind"), 72.0).drops(1),
    ]
}

fn file_cols<'a>(cx: &'a Cx) -> [grid::Col<'a>; 2] {
    [
        grid::Col::fill(cx.text("reverse.col.file"), 200.0),
        grid::Col::num(cx.text("reverse.col.size"), 88.0),
    ]
}

fn kind_key(k: XrefKind) -> &'static str {
    match k {
        XrefKind::Call => "reverse.xref.call",
        XrefKind::Jump => "reverse.xref.jump",
        XrefKind::Data => "reverse.xref.data",
        XrefKind::String => "reverse.xref.string",
    }
}

pub fn view(app: &App, cx: &Cx) -> El<App> {
    let s = &app.reverse;
    let mut pane = col()
        .key("reverse-pane")
        .w_full()
        .h_full()
        .accepts_drop(|p| matches!(p, DropPayload::Files(_)).then_some(DropAction::Copy))
        .on_drop(|app: &mut App, ev| {
            if ev.phase == DropPhase::Drop {
                on_drop(app, &ev.paths);
            }
        });
    let body = if app.host.is_none() {
        ui::empty_state(
            cx,
            "reverse-no-workspace",
            cx.text("reverse.no_workspace"),
            Some(cx.text("reverse.no_workspace_help")),
            None,
        )
    } else {
        match (&s.load, &s.doc) {
            (Load::Running { path, progress, .. }, _) => loading(cx, path, *progress),
            (Load::Failed { path, message, .. }, _) => ui::error_state(
                cx,
                "reverse-error",
                &cx.format(
                    "reverse.could_not_open",
                    &[
                        (
                            "name",
                            &path
                                .file_name()
                                .map_or_else(|| path.to_string_lossy(), |n| n.to_string_lossy()),
                        ),
                        ("error", message),
                    ],
                ),
                |app: &mut App, _| retry(app),
            ),
            (Load::Idle, None) => ui::empty_state(
                cx,
                "reverse-empty",
                cx.text("reverse.no_binary"),
                Some(cx.text("reverse.no_binary_help")),
                Some(
                    ui::button(
                        cx,
                        "reverse-empty-open",
                        cx.text("reverse.open_binary"),
                        Kind::Quiet,
                    )
                    .icon(Builtin::Folder)
                    .on_press(|app: &mut App, _| toggle_open_panel(app, true))
                    .build(cx),
                ),
            ),
            (Load::Idle, Some(doc)) => parts(app, cx, doc),
        }
    };
    pane = pane.child(body);
    match s.panel {
        Panel::None => pane,
        Panel::Open => pane.child(open_panel(app, cx)),
        Panel::Rename | Panel::Comment => pane.children(edit_dialog(app, cx)),
    }
}

/// `path` with its middle left out when long: the start says where, the end which file.
fn middle(path: &str) -> String {
    const HEAD: usize = 14;
    const TAIL: usize = 30;
    let n = path.chars().count();
    if n <= HEAD + TAIL + 1 {
        return path.to_string();
    }
    let head: String = path.chars().take(HEAD).collect();
    let tail: String = path.chars().skip(n - TAIL).collect();
    format!("{head}…{tail}")
}

fn loading(cx: &Cx, path: &Path, (stage, done, total): (Stage, u64, u64)) -> El<App> {
    let words = cx.text(match stage {
        Stage::Loading => "reverse.stage.reading",
        Stage::Functions => "reverse.stage.functions",
        Stage::References => "reverse.stage.references",
        Stage::Strings => "reverse.stage.strings",
    });
    let progress = if total > 0 {
        cx.format(
            "reverse.stage.of",
            &[("stage", &words), ("done", &done), ("total", &total)],
        )
    } else {
        format!("{words}…")
    };
    let name = path.file_name().map_or_else(
        || path.display().to_string(),
        |n| n.to_string_lossy().into_owned(),
    );
    col()
        .key("reverse-loading")
        .w_full()
        .grow(1.0)
        .h(0.0)
        .child(ui::empty_state(
            cx,
            "reverse-loading-state",
            &cx.format("reverse.analysing", &[("name", &name)]),
            Some(&progress),
            Some(
                ui::button(cx, "reverse-cancel", cx.text("ui.cancel"), Kind::Quiet)
                    .on_press(|app: &mut App, _| cancel(app))
                    .build(cx),
            ),
        ))
        .child(
            el().key("reverse-progress-tick")
                .on_interval_with(PROGRESS_TICK, poll_progress),
        )
}

// ---- The three parts -----------------------------------------------------------------------

/// What the summary, the navigator and the main view get in a pane too narrow to set the
/// navigator beside the main view: each its own height to start with, in a scroll.
const STACKED_PART_H: [f32; 3] = [220.0, 360.0, 560.0];

/// The summary over the navigator beside the main view.
fn parts(app: &App, cx: &Cx, doc: &Doc) -> El<App> {
    let s = &app.reverse;
    let (w, h) = crate::shell::pane_body_size(app, cx, Pane::Reverse)
        .unwrap_or((app.pane_width(cx, Pane::Reverse), 600.0));
    let rows = ui::split(
        SPLIT_ROWS,
        cx.text("reverse.resize_summary"),
        &s.splits.get(SPLIT_ROWS),
        (w, h),
    )
    .axis(ui::Axis::Vertical)
    .min(120.0, 240.0)
    .initial_px(176.0)
    .bounds(0.1, 0.5);
    let below = rows.layout().second;
    let cols = ui::split(
        SPLIT_COLS,
        cx.text("reverse.resize_navigator"),
        &s.splits.get(SPLIT_COLS),
        below,
    )
    .min(320.0, 360.0)
    .initial_px(400.0)
    .bounds(0.2, 0.6);
    let layout = cols.layout();
    if layout.stacked {
        // The three parts one over the other in a scroll, each as high as its share of the
        // `STACKED_PART_H` they start at, the two dividers moving the shares.
        let [summary_h, nav_h, main_h] = STACKED_PART_H;
        let total = (w, summary_h + nav_h + main_h + 2.0 * ui::DIVIDER);
        let rows = ui::split(
            SPLIT_ROWS,
            cx.text("reverse.resize_summary"),
            &s.splits.get(SPLIT_ROWS),
            total,
        )
        .axis(ui::Axis::Vertical)
        .min(120.0, 240.0)
        .initial_px(summary_h)
        .bounds(0.1, 0.9);
        let below = rows.layout().second;
        let cols = ui::split(
            SPLIT_COLS,
            cx.text("reverse.resize_navigator"),
            &s.splits.get(SPLIT_COLS),
            below,
        )
        .axis(ui::Axis::Vertical)
        .min(120.0, 120.0)
        .initial_px(nav_h)
        .bounds(0.1, 0.9);
        let nav = nav::part(app, cx, doc, w);
        let main = main_part(app, cx, doc, w);
        let lower = cols.build(cx, nav, main, |app| app.reverse.splits.at(SPLIT_COLS));
        let all = rows.build(cx, summary::part(cx, doc), lower, |app| {
            app.reverse.splits.at(SPLIT_ROWS)
        });
        return col()
            .w_full()
            .grow(1.0)
            .h(0.0)
            .fade_scroll_y(cx, "reverse-stacked-scroll", ui::Surface::Island)
            .child(col().w_full().h(total.1).shrink(0.0).child(all));
    }
    let nav = nav::part(app, cx, doc, layout.first.0);
    let main = main_part(app, cx, doc, layout.second.0);
    let lower = cols.build(cx, nav, main, |app| app.reverse.splits.at(SPLIT_COLS));
    rows.build(cx, summary::part(cx, doc), lower, |app| {
        app.reverse.splits.at(SPLIT_ROWS)
    })
    .grow(1.0)
    .h(0.0)
}

/// The main part: the code, the bytes or the headers, under its title and actions.
fn main_part(app: &App, cx: &Cx, doc: &Doc, width: f32) -> El<App> {
    let s = &app.reverse;
    let t = cx.theme();
    let mut part = ui::part("reverse-main");
    match s.tab {
        Tab::Listing | Tab::PseudoC => {
            let place = s
                .function
                .as_ref()
                .map(|f| {
                    doc.bin
                        .name_of(&doc.project, f.start)
                        .unwrap_or_else(|| hex(f.start))
                })
                .map(|n| super::data::demangle(&n).into_owned());
            let words = cx.text(if s.tab == Tab::Listing {
                "reverse.tab.listing"
            } else {
                "reverse.tab.pseudo_c"
            });
            part = part.title(match place {
                Some(p) => format!("{words}: {p}"),
                None => words.to_string(),
            });
            let none = s.cursor.is_none();
            part = part.actions([
                ui::icon_button(
                    cx,
                    "reverse-rename",
                    cx.text("reverse.rename"),
                    Builtin::Pencil,
                )
                .disabled(none)
                .on_press(|app: &mut App, _| {
                    let on = app.reverse.panel != Panel::Rename;
                    open_edit(app, Panel::Rename, on);
                })
                .build(cx),
                ui::icon_button(
                    cx,
                    "reverse-comment",
                    cx.text("reverse.comment"),
                    Builtin::Message,
                )
                .disabled(none)
                .on_press(|app: &mut App, _| {
                    let on = app.reverse.panel != Panel::Comment;
                    open_edit(app, Panel::Comment, on);
                })
                .build(cx),
            ]);
            let code = if !doc.summary.arch.disassembles() {
                ui::empty_state(
                    cx,
                    "reverse-code-none",
                    &cx.format(
                        "reverse.no_disassembly",
                        &[("machine", &doc.summary.machine)],
                    ),
                    Some(cx.text("reverse.no_disassembly_help")),
                    None,
                )
            } else if s.tab == Tab::Listing {
                listing_view(app, cx, doc, width)
            } else {
                decompiled_view(app, cx)
            };
            let mut body = vec![col().w_full().grow(1.0).h(0.0).min_h(120.0).child(code)];
            if doc.summary.arch.disassembles() {
                let place = s
                    .cursor
                    .map(|a| doc.bin.name_of(&doc.project, a).unwrap_or_else(|| hex(a)))
                    .unwrap_or_default();
                body.push(xrefs(
                    cx,
                    // A short window gives the code the room.
                    if crate::shell::pane_body_size(app, cx, Pane::Reverse)
                        .is_some_and(|(_, h)| h < 700.0)
                    {
                        1.0
                    } else {
                        XREF_ROWS_SHOWN
                    },
                    "reverse-xrefs",
                    &place,
                    &s.xrefs,
                    s.xrefs_total,
                    width,
                ));
            }
            part.body(body).build(t)
        }
        Tab::Hex => {
            let mut body = vec![col().w_full().grow(1.0).h(0.0).child(hex_tab::view(
                s,
                cx,
                doc,
                crate::shell::pane_body_size(app, cx, Pane::Reverse).map_or(0.0, |(w, _)| w),
            ))];
            if s.chosen_string.is_some() && s.tab == Tab::Hex {
                let place = s
                    .chosen_string
                    .and_then(|r| doc.string_rows.get(r))
                    .and_then(|&i| doc.bin.string_table().get(i as usize))
                    .map(|st| hex(st.addr))
                    .unwrap_or_default();
                body.push(xrefs(
                    cx,
                    2.0,
                    "reverse-string-xrefs",
                    &place,
                    &s.string_xrefs,
                    s.string_xrefs.len(),
                    width,
                ));
            }
            part.title(cx.text("reverse.tab.hex")).body(body).build(t)
        }
        Tab::Headers => part
            .title(cx.text("reverse.tab.headers"))
            .body([summary::headers(cx, doc).grow(1.0).h(0.0).fade_scroll_y(
                cx,
                "reverse-headers-scroll",
                Surface::Island,
            )])
            .build(t),
    }
}

// ---- Listing, pseudo-C, references ---------------------------------------------------------

fn listing_view(app: &App, cx: &Cx, doc: &Doc, width: f32) -> El<App> {
    let t = cx.theme();
    let s = &app.reverse;
    let Some(f) = &s.function else {
        return ui::empty_state(
            cx,
            "reverse-listing-none",
            cx.text("reverse.no_function"),
            Some(cx.text("reverse.no_function_help")),
            None,
        );
    };
    if let Some(e) = &f.listing_error {
        return ui::empty_state(
            cx,
            "reverse-listing-error",
            cx.text("reverse.no_listing"),
            Some(e),
            None,
        );
    }
    let ink = grid::Ink::under_strip(t, Surface::Island);
    let cols = listing_cols(cx);
    let table = grid::Table::new(&ink, &cols).fit(width);
    let total = f.lines.len();
    let first = (s.listing_page * LISTING_PAGE).min(total);
    let last = (first + LISTING_PAGE).min(total);
    let mut rows = Vec::with_capacity(last - first + 8);
    for (i, line) in f.lines[first..last].iter().enumerate() {
        let at = first + i;
        if let Some(label) = &line.label {
            rows.push(
                table
                    .row(
                        false,
                        vec![
                            None,
                            None,
                            Some(grid::mono(&ink, format!("{label}:"), ink.strong)),
                            None,
                        ],
                    )
                    .key(format!("reverse-label-{at}")),
            );
        }
        let addr = line.addr;
        let target = line
            .target
            .filter(|&t| t != addr && doc.bin.function_of(t).is_some());
        let mnemonic = grid::data(&ink, line.mnemonic.clone(), ink.strong)
            .w(64.0)
            .grow(0.0)
            .shrink(0.0);
        let operands = match target {
            Some(to) => grid::data(&ink, line.operands.clone(), t.colors.accent)
                .key(format!("reverse-line-{at}-target"))
                .role(weft::Role::Link)
                .cursor(Cursor::Pointer)
                .tooltip(cx.format("reverse.go_to", &[("address", &hex(to))]))
                .on_press(move |app: &mut App| go(app, to, true)),
            None => grid::mono(&ink, line.operands.clone(), ink.body),
        };
        let instruction = row()
            .w_full()
            .min_w(0.0)
            .gap(space::SM)
            .align(Align::Center)
            .child(mnemonic)
            .child(operands);
        let comment = match (&line.comment, &line.auto_comment) {
            (Some(c), _) => Some(grid::words(&ink, c.clone(), ink.body)),
            (None, Some(a)) => Some(grid::mono(&ink, a.clone(), ink.muted)),
            (None, None) => None,
        };
        rows.push(
            table
                .row(
                    s.cursor == Some(addr),
                    vec![
                        Some(grid::data(&ink, hex(addr), ink.muted)),
                        Some(grid::data(&ink, line.bytes.clone(), ink.muted)),
                        Some(instruction),
                        comment,
                    ],
                )
                .key(format!("reverse-line-{at}"))
                .on_press(move |app: &mut App| set_cursor(app, addr)),
        );
    }
    let list = table.list(cx, "reverse-listing", "reverse-listing-scroll", rows, None);
    let mut out = col()
        .key("reverse-listing-region")
        .w_full()
        .grow(1.0)
        .h(0.0)
        .child(list);
    if total > LISTING_PAGE {
        let page = s.listing_page;
        let pages = total.div_ceil(LISTING_PAGE);
        out = out.child(ui::strip(cx, "reverse-listing-pages").child(ui::strip_head(
            cx,
            vec![text::caption(
                t,
                cx.format(
                    "reverse.lines",
                    &[("first", &(first + 1)), ("last", &last), ("total", &total)],
                ),
            )],
            vec![
                ui::button(
                    cx,
                    "reverse-listing-earlier",
                    cx.text("reverse.earlier"),
                    Kind::Ghost,
                )
                    .icon(Builtin::ChevronUp)
                    .disabled(page == 0)
                    .on_press(|app: &mut App, _| {
                        app.reverse.listing_page = app.reverse.listing_page.saturating_sub(1);
                    })
                    .build(cx),
                ui::button(
                    cx,
                    "reverse-listing-later",
                    cx.text("reverse.later"),
                    Kind::Ghost,
                )
                    .icon(Builtin::ChevronDown)
                    .disabled(page + 1 >= pages)
                    .on_press(move |app: &mut App, _| {
                        app.reverse.listing_page = (app.reverse.listing_page + 1).min(pages - 1);
                    })
                    .build(cx),
            ],
        )));
    }
    out
}

fn decompiled_view(app: &App, cx: &Cx) -> El<App> {
    let Some(f) = &app.reverse.function else {
        return ui::empty_state(
            cx,
            "reverse-decompiled-none",
            cx.text("reverse.no_function"),
            Some(cx.text("reverse.no_function_help")),
            None,
        );
    };
    if let Some(e) = &f.decompile_error {
        return ui::empty_state(
            cx,
            "reverse-decompiled-error",
            cx.text("reverse.no_pseudo_c"),
            Some(e),
            None,
        );
    }
    col()
        .key("reverse-decompiled-region")
        .w_full()
        .grow(1.0)
        .h(0.0)
        .child(
            ui::code_view(
                "reverse-decompiled",
                f.decompiled.clone(),
                f.decompiled_version,
            )
            .build(cx),
        )
}

/// The references to an address under the code or the bytes: a strip with its place and count,
/// then the table of them.
fn xrefs(
    cx: &Cx,
    rows: f32,
    key: &str,
    place: &str,
    items: &[XrefInfo],
    total: usize,
    width: f32,
) -> El<App> {
    let t = cx.theme();
    let tk = Tokens::of(t);
    let ink = grid::Ink::of(t);
    let head = ui::strip(cx, &format!("{key}-head")).child(ui::strip_head(
        cx,
        vec![
            text::body_strong(t, cx.format("reverse.references_to", &[("place", &place)]))
                .max_lines(1),
        ],
        (total > 0)
            .then(|| {
                text::caption(
                    t,
                    cx.plural(
                        "reverse.reference_count",
                        total as f64,
                        &[("count", &total)],
                    ),
                )
            })
            .into_iter()
            .collect(),
    ));
    let body = if items.is_empty() {
        col()
            .w_full()
            .grow(1.0)
            .h(0.0)
            .pad_xy(tk.inset, tk.block)
            .child(text::caption(t, cx.text("reverse.no_references")))
    } else {
        let cols = xref_cols(cx);
        let table = grid::Table::new(&ink, &cols).fit(width);
        let rows = items
            .iter()
            .enumerate()
            .map(|(i, x)| {
                let from = x.from;
                let place = match (&x.from_name, x.from_function) {
                    (Some(name), Some(start)) if from > start => {
                        format!("{name}+0x{:x}", from - start)
                    }
                    (Some(name), _) => name.clone(),
                    _ => hex(from),
                };
                table
                    .row(
                        false,
                        vec![
                            Some(grid::mono(&ink, place, ink.body)),
                            Some(grid::data(&ink, hex(from), ink.muted)),
                            Some(grid::words(
                                &ink,
                                cx.text(kind_key(x.kind)).to_string(),
                                ink.muted,
                            )),
                        ],
                    )
                    .key(format!("{key}-{i}"))
                    .cursor(Cursor::Pointer)
                    .tooltip(cx.text("reverse.show_in_listing"))
                    .on_press(move |app: &mut App| go_to_listing(app, from))
            })
            .collect();
        let note = (total > items.len()).then(|| {
            cx.format(
                "reverse.references_of",
                &[("shown", &items.len()), ("total", &total)],
            )
        });
        table.list(cx, key, &format!("{key}-scroll"), rows, note)
    };
    col()
        .key(format!("{key}-region"))
        .w_full()
        .h(tk.control_h + tk.block * 2.0 + (rows + 1.0) * tk.row_h)
        .shrink(0.0)
        .child(head)
        .child(body)
}

// ---- Popovers ------------------------------------------------------------------------------

fn file_lines(
    ink: &grid::Ink,
    prefix: &str,
    files: &[&FileEntry],
    open_at: fn(&FileEntry) -> std::path::PathBuf,
) -> Vec<grid::Line<App>> {
    files
        .iter()
        .take(FILES_SHOWN)
        .enumerate()
        .map(|(i, f)| {
            let path = open_at(f);
            grid::Line::new(
                format!("{prefix}-{i}"),
                vec![
                    grid::mono(ink, middle(&f.shown), ink.body).tooltip(f.shown.clone()),
                    grid::figure(ink, bytes_words(f.bytes)),
                ],
            )
            .chosen(false, move |app: &mut App| open(app, path.clone(), None))
        })
        .collect()
}

fn open_panel(app: &App, cx: &Cx) -> El<App> {
    let t = cx.theme();
    let s = &app.reverse;
    let ink = grid::Ink::of(t);
    let search = ui::field(
        cx,
        "reverse-open-search",
        cx.text("reverse.open.search"),
        s.file_query.clone(),
    )
    .placeholder(cx.text("reverse.open.search"))
    .leading_icon(Builtin::Search)
    .clearable(true)
    .on_change(|app: &mut App, _, v| app.reverse.file_query = v)
    .build(cx)
    .w_full();
    let needle = s.file_query.trim().to_ascii_lowercase();
    let matches = |shown: &str| needle.is_empty() || shown.to_ascii_lowercase().contains(&needle);
    let cols = file_cols(cx);
    let table = grid::Table::new(&ink, &cols).fit(PANEL_W);
    let mut panel = ui::popover_panel(
        "reverse-open-panel",
        "reverse-open",
        cx.text("reverse.open_binary"),
    )
    .width(PANEL_W)
    .child(text::caption(t, cx.text("reverse.open.help")))
    .child(
        row().w_full().child(
            ui::button(
                cx,
                "reverse-open-choose",
                cx.text("reverse.open.choose"),
                Kind::Quiet,
            )
            .icon(Builtin::File)
            .on_press(|app: &mut App, act: &mut Act| {
                let title = app.text("reverse.open_binary");
                act.open_panel(FILE_TAG, OpenOptions::new().title(title));
            })
            .build(cx),
        ),
    );
    let recent: Vec<FileEntry> = s
        .recent
        .iter()
        .flatten()
        .filter(|p| matches(p))
        .map(|p| FileEntry {
            shown: p.clone(),
            path: p.into(),
            bytes: 0,
        })
        .collect();
    if !recent.is_empty() {
        let lines = recent
            .iter()
            .take(FILES_SHOWN)
            .enumerate()
            .map(|(i, f)| {
                let path = f.path.clone();
                grid::Line::new(
                    format!("reverse-recent-{i}"),
                    vec![grid::mono(&ink, middle(&f.shown), ink.body).tooltip(f.shown.clone())],
                )
                .chosen(false, move |app: &mut App| open(app, path.clone(), None))
            })
            .collect::<Vec<_>>();
        let one = [grid::Col::fill(cx.text("reverse.col.recent"), 200.0)];
        panel = panel.child(
            grid::Table::new(&ink, &one)
                .fit(PANEL_W)
                .block("reverse-open-recent", lines),
        );
    }
    let workspace = match &s.files {
        Some(Ok(files)) => {
            let shown: Vec<&FileEntry> = files.iter().filter(|f| matches(&f.shown)).collect();
            if files.is_empty() {
                text::caption(t, cx.text("reverse.open.no_files"))
            } else if shown.is_empty() {
                text::caption(t, cx.text("reverse.open.no_match"))
            } else {
                let more = shown.len().saturating_sub(FILES_SHOWN);
                let block = table.block(
                    "reverse-open-files",
                    file_lines(&ink, "reverse-open-file", &shown, |f| f.path.clone()),
                );
                if more > 0 {
                    col().w_full().child(block).child(text::caption(
                        t,
                        cx.format("reverse.open.more", &[("count", &more)]),
                    ))
                } else {
                    block
                }
            }
        }
        Some(Err(e)) => text::caption(t, cx.format("reverse.open.not_listed", &[("error", e)]))
            .color(t.colors.danger),
        None => text::caption(t, cx.text("reverse.open.reading")),
    };
    panel
        .child(search)
        .child(workspace)
        .on_close(|app: &mut App, _| toggle_open_panel(app, false))
        .build(cx)
}

fn edit_dialog(app: &App, cx: &Cx) -> Vec<El<App>> {
    let t = cx.theme();
    let s = &app.reverse;
    let rename = s.panel == Panel::Rename;
    let at = s.cursor.map(hex).unwrap_or_default();
    let control = if rename {
        ui::form::field(
            cx,
            "reverse-edit-name-field",
            cx.text("reverse.edit.name"),
            ui::field(
                cx,
                "reverse-edit-name",
                cx.text("reverse.edit.name"),
                s.edit_text.clone(),
            )
            .placeholder(cx.text("reverse.edit.empty_name"))
            .on_change(|app: &mut App, _, v| app.reverse.edit_text = v)
            .on_submit(|app: &mut App, _| save_edit(app))
            .build(cx)
            .w_full(),
        )
    } else {
        ui::form::field(
            cx,
            "reverse-edit-comment-field",
            cx.text("reverse.edit.text"),
            ui::text_area(
                "reverse-edit-comment",
                cx.text("reverse.comment"),
                &s.edit_text,
            )
            .placeholder(cx.text("reverse.edit.empty_comment"))
            .on_change(|app: &mut App, _, v: String| app.reverse.edit_text = v)
            .build(cx),
        )
    };
    let mut dialog = ui::dialog(
        "reverse-edit",
        cx.text(if rename {
            "reverse.rename"
        } else {
            "reverse.comment"
        }),
    )
    .width(PANEL_W)
    .field(text::caption(
        t,
        cx.format("reverse.edit.at", &[("address", &at)]),
    ))
    .field(control);
    if let Some(e) = &s.edit_error {
        dialog = dialog.field(
            text::caption(t, e.clone())
                .color(t.colors.danger)
                .w_full()
                .max_lines(4),
        );
    }
    dialog
        .primary_enabled(!s.saving)
        .primary(cx.text("ui.save"), |app: &mut App, _| save_edit(app))
        .on_dismiss(|app: &mut App, _| {
            let panel = app.reverse.panel;
            open_edit(app, panel, false);
        })
        .build(cx)
}
