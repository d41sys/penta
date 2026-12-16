//! What the Reverse Engineering pane draws: the toolbar, the four states and each section.

use penta_core::re::{
    Arch, AsmTokenKind, Format, NavBandKind, Stage, XrefInfo, XrefKind, tokenize_instruction,
};
use weft::{Act, Align, Builtin, Cursor, Cx, El, OpenOptions, col, el, row};

use super::{
    Doc, FILE_TAG, HEX_ROWS_PER_PAGE, LIST_ROWS, LISTING_PAGE, Load, Panel, Tab, cancel,
    choose_string, go, go_to_listing, hex_rows_for, jump_to_nav_segment, open_edit,
    open_jump_panel, open_patch_panel, open_path, poll_progress, redo_mutation, retry,
    revert_all_patches, save_edit, set_cursor, set_function_query, shift_hex_page, submit_jump,
    submit_patch, toggle_open_panel, undo_mutation,
};
use crate::App;
use crate::panes::Pane;
use crate::ui::{self, Item, Kind, Tokens, grid, space};

const TOOLBAR: &str = "reverse-toolbar";
const FUNCTIONS_SPLIT: &str = "reverse-functions-split";
const CODE_SPLIT: &str = "reverse-code-split";
const STRINGS_SPLIT: &str = "reverse-strings-split";
const PANEL_W: f32 = 440.0;
/// Height of the address-space navigation band strip.
const NAV_BAND_H: f32 = 28.0;
/// How often a running analysis's progress is read.
const PROGRESS_TICK: f32 = 0.2;
/// Reference rows the references region shows before it scrolls.
const XREF_ROWS_SHOWN: f32 = 5.0;

const FUNCTION_COLS: [grid::Col<'static>; 2] = [
    grid::Col::fill("Function", 120.0),
    grid::Col::text("Address", 112.0).drops(1),
];

const LISTING_COLS: [grid::Col<'static>; 4] = [
    grid::Col::text("Address", 112.0),
    grid::Col::text("Bytes", 112.0).drops(2),
    grid::Col::fill("Instruction", 200.0),
    grid::Col::text("Comment", 200.0).drops(1),
];

const XREF_COLS: [grid::Col<'static>; 3] = [
    grid::Col::fill("From", 140.0),
    grid::Col::text("Address", 112.0),
    grid::Col::text("Kind", 72.0).drops(1),
];

const STRING_COLS: [grid::Col<'static>; 3] = [
    grid::Col::text("Address", 112.0).drops(1),
    grid::Col::fill("String", 160.0),
    grid::Col::num("Uses", 56.0),
];

const SYMBOL_COLS: [grid::Col<'static>; 4] = [
    grid::Col::text("Kind", 80.0),
    grid::Col::fill("Name", 160.0),
    grid::Col::text("Library", 200.0).drops(1),
    grid::Col::text("Address", 112.0).drops(2),
];

const SECTION_COLS: [grid::Col<'static>; 5] = [
    grid::Col::fill("Name", 140.0),
    grid::Col::text("Address", 112.0),
    grid::Col::num("Size", 88.0),
    grid::Col::num("File offset", 104.0).drops(1),
    grid::Col::text("Access", 72.0),
];

const FILE_COLS: [grid::Col<'static>; 2] =
    [grid::Col::fill("File", 200.0), grid::Col::num("Size", 88.0)];

const CFG_COLS: [grid::Col<'static>; 4] = [
    grid::Col::text("Block", 112.0),
    grid::Col::text("End", 112.0).drops(1),
    grid::Col::num("Size", 72.0),
    grid::Col::fill("Successors", 160.0),
];

const CALL_GRAPH_COLS: [grid::Col<'static>; 3] = [
    grid::Col::text("Relation", 80.0),
    grid::Col::fill("Function", 160.0),
    grid::Col::text("Address", 112.0).drops(1),
];

const HEX_COLS: [grid::Col<'static>; 3] = [
    grid::Col::text("Address", 112.0),
    grid::Col::fill("Bytes", 260.0),
    grid::Col::text("ASCII", 148.0).drops(1),
];

fn hex(addr: u64) -> String {
    format!("0x{addr:x}")
}

fn format_words(f: Format) -> &'static str {
    match f {
        Format::Elf => "ELF",
        Format::MachO => "Mach-O",
        Format::Pe => "PE",
    }
}

fn arch_words(a: Arch) -> &'static str {
    match a {
        Arch::X86_64 => "x86-64",
        Arch::X86 => "x86",
        Arch::Aarch64 => "AArch64",
        Arch::Other => "Not disassembled",
    }
}

fn kind_words(k: XrefKind) -> &'static str {
    match k {
        XrefKind::Call => "Call",
        XrefKind::Jump => "Jump",
        XrefKind::Data => "Data",
        XrefKind::String => "String",
    }
}

fn bytes_words(n: u64) -> String {
    match n {
        n if n >= 1 << 20 => format!("{:.1} MiB", n as f64 / f64::from(1u32 << 20)),
        n if n >= 1 << 10 => format!("{:.1} KiB", n as f64 / 1024.0),
        n => format!("{n} B"),
    }
}

pub fn view(app: &App, cx: &Cx) -> El<App> {
    let width = app.pane_width(cx, Pane::Reverse);
    let s = &app.reverse;
    let mut pane = col().key("reverse-pane").w_full().h_full();
    let body = if app.host.is_none() {
        ui::empty_state(
            cx,
            "reverse-no-workspace",
            "No workspace is open",
            Some("Open a workspace to read the binaries in its folder."),
            None,
        )
    } else {
        match (&s.load, &s.doc) {
            (Load::Running { path, progress, .. }, _) => loading(cx, path, *progress),
            (Load::Failed { path, message }, _) => ui::error_state(
                cx,
                "reverse-error",
                &format!("{path} could not be opened: {message}"),
                |app: &mut App, _| retry(app),
            ),
            (Load::Idle, None) => ui::empty_state(
                cx,
                "reverse-empty",
                "No binary open",
                Some(
                    "Open an executable or library from this workspace folder to read its functions, code, strings and references.",
                ),
                Some(
                    ui::button(cx, "reverse-empty-open", "Open binary", Kind::Primary)
                        .icon(Builtin::Folder)
                        .on_press(|app: &mut App, _| toggle_open_panel(app, true))
                        .build(cx),
                ),
            ),
            (Load::Idle, Some(doc)) => {
                pane = pane.child(toolbar(app, cx, doc, width));
                if show_nav_band(app, cx) {
                    pane = pane.child(nav_band_bar(app, cx, doc));
                }
                match s.tab {
                    Tab::Listing => code_tab(app, cx, doc, true),
                    Tab::Decompiler => code_tab(app, cx, doc, false),
                    Tab::Strings => strings_tab(app, cx, doc),
                    Tab::Symbols => symbols_tab(app, cx, doc),
                    Tab::Sections => sections_tab(cx, doc),
                    Tab::Graph => graph_tab(app, cx, doc),
                    Tab::Hex => hex_tab(app, cx, doc),
                }
            }
        }
    };
    pane = pane.child(body);
    match s.panel {
        Panel::None => pane,
        Panel::Open => pane.child(open_panel(app, cx)),
        Panel::Rename | Panel::Comment => pane.child(edit_panel(app, cx)),
        Panel::Jump => pane.child(jump_panel(app, cx)),
        Panel::Patch => pane.child(patch_panel(app, cx)),
    }
}

fn loading(cx: &Cx, path: &str, (stage, done, total): (Stage, u64, u64)) -> El<App> {
    let words = match stage {
        Stage::Loading => "Reading the file",
        Stage::Functions => "Finding functions",
        Stage::References => "Finding references",
        Stage::Strings => "Finding strings",
    };
    let progress = if total > 0 {
        format!("{words}: {done} of {total}")
    } else {
        format!("{words}…")
    };
    col()
        .key("reverse-loading")
        .w_full()
        .grow(1.0)
        .h(0.0)
        .child(ui::empty_state(
            cx,
            "reverse-loading-state",
            &format!("Analysing {path}"),
            Some(&progress),
            Some(
                ui::button(cx, "reverse-cancel", "Cancel", Kind::Quiet)
                    .on_press(|app: &mut App, _| cancel(app))
                    .build(cx),
            ),
        ))
        .child(
            el().key("reverse-progress-tick")
                .on_interval_with(PROGRESS_TICK, poll_progress),
        )
}

fn nav_band_bar(app: &App, cx: &Cx, doc: &Doc) -> El<App> {
    let t = cx.theme();
    let tk = Tokens::of(t);
    let mut track = row()
        .key("reverse-nav-band-track")
        .grow(1.0)
        .h(8.0)
        .gap(2.0)
        .align(Align::Center);
    if doc.nav_band.is_empty() {
        track = track.child(
            el().key("reverse-nav-band-empty")
                .grow(1.0)
                .h(8.0)
                .fill(t.colors.sunken)
                .radius(2.0),
        );
    } else {
        for (i, seg) in doc.nav_band.iter().take(24).enumerate() {
            let color = match seg.kind {
                NavBandKind::Function => t.colors.accent,
                NavBandKind::Code => t.colors.success,
                NavBandKind::Strings => t.colors.warning,
                NavBandKind::Data => t.colors.text_muted,
                NavBandKind::Unexplored => t.colors.sunken,
            };
            let span = seg.end.saturating_sub(seg.start).max(1);
            let weight = (span as f32).ln_1p().max(1.0);
            let start = seg.start;
            let end = seg.end;
            let tip = format!(
                "{} ({}, {} – {}, {} fn)",
                seg.name,
                seg.kind.label(),
                hex(seg.start),
                hex(seg.end),
                seg.function_count
            );
            track = track.child(
                el().key(format!("reverse-nav-seg-{i}"))
                    .grow(weight)
                    .h(8.0)
                    .fill(color)
                    .radius(2.0)
                    .cursor(Cursor::Pointer)
                    .tooltip(tip)
                    .on_press(move |app: &mut App| jump_to_nav_segment(app, start, end)),
            );
        }
    }
    let backend_label = format!("Engine: {}", app.reverse.backend.badge_label());
    row()
        .key("reverse-nav-band")
        .w_full()
        .h(NAV_BAND_H)
        .shrink(0.0)
        .pad_xy(tk.inset, 0.0)
        .gap(tk.gap)
        .align(Align::Center)
        .child(ui::text::caption(t, "Map").shrink(0.0))
        .child(track)
        .child(ui::text::caption(t, backend_label).shrink(0.0))
}

fn show_nav_band(app: &App, cx: &Cx) -> bool {
    !matches!(app.reverse.tab, Tab::Listing | Tab::Decompiler)
        || app.below_toolbar(cx, Pane::Reverse) >= 520.0
}

fn below_nav(app: &App, cx: &Cx) -> f32 {
    let base = app.below_toolbar(cx, Pane::Reverse);
    if show_nav_band(app, cx) {
        (base - NAV_BAND_H).max(120.0)
    } else {
        base
    }
}

// ---- Toolbar --------------------------------------------------------------------------------

fn toolbar(app: &App, cx: &Cx, doc: &Doc, width: f32) -> El<App> {
    let t = cx.theme();
    let tk = Tokens::of(t);
    let s = &app.reverse;
    let code = matches!(s.tab, Tab::Listing | Tab::Decompiler);
    let graph = s.tab == Tab::Graph;
    let hex_tab_active = s.tab == Tab::Hex;
    let jump_w = ui::control_w(t, "Jump", true);
    let rename_w = ui::control_w(t, "Rename", true);
    let comment_w = ui::control_w(t, "Comment", true);
    let undo_w = ui::control_w(t, "Undo", true);
    let redo_w = ui::control_w(t, "Redo", true);
    let patch_w = ui::control_w(t, "Patch", true);
    let revert_w = ui::control_w(t, "Revert", true);
    let ends = if code {
        jump_w + rename_w + comment_w + undo_w + redo_w + 5.0 * tk.gap
    } else if graph {
        jump_w + tk.gap
    } else if hex_tab_active {
        jump_w + patch_w + revert_w + undo_w + redo_w + 5.0 * tk.gap
    } else {
        0.0
    };
    let search_w = (width - 2.0 * tk.inset - ends - tk.gap)
        .min(ui::control_w(t, "Search name or library", true).max(240.0))
        .max(120.0);
    let search = match s.tab {
        Tab::Listing | Tab::Decompiler | Tab::Graph => Some(
            ui::field(
                cx,
                "reverse-function-search",
                "Search functions",
                s.function_query.clone(),
            )
            .placeholder("Search name or address")
            .on_change(|app: &mut App, _, v| set_function_query(app, v)),
        ),
        Tab::Strings => Some(
            ui::field(
                cx,
                "reverse-string-search",
                "Search strings",
                s.string_query.clone(),
            )
            .placeholder("Search strings")
            .on_change(|app: &mut App, _, v| app.reverse.string_query = v),
        ),
        Tab::Symbols => Some(
            ui::field(
                cx,
                "reverse-symbol-search",
                "Search imports and exports",
                s.symbol_query.clone(),
            )
            .placeholder("Search name or library")
            .on_change(|app: &mut App, _, v| app.reverse.symbol_query = v),
        ),
        Tab::Sections | Tab::Hex => None,
    };
    let start = match search {
        Some(field) => Item::new(
            field
                .leading_icon(Builtin::Search)
                .clearable(true)
                .build(cx)
                .w(search_w),
            search_w,
        ),
        None if hex_tab_active => {
            let words = ui::count_label(s.patches.len(), "patch", "patches");
            let w = ui::text_w(tk.text.body.size, &words);
            Item::new(ui::text::body(t, words).max_lines(1), w)
        }
        None => {
            let words = ui::count_label(doc.sections.len(), "section", "sections");
            let w = ui::text_w(tk.text.body.size, &words);
            Item::new(ui::text::body(t, words).max_lines(1), w)
        }
    };
    let mut bar = ui::toolbar(TOOLBAR, width).start(start);
    if code || graph || hex_tab_active {
        let jump = ui::button(cx, "reverse-jump", "Jump", Kind::Quiet)
            .icon(Builtin::Compass)
            .on_press(|app: &mut App, _| {
                let on = app.reverse.panel != Panel::Jump;
                open_jump_panel(app, on);
            })
            .build(cx);
        bar = bar.end(Item::new(jump, jump_w));
    }
    if code {
        let none = s.cursor.is_none();
        let rename = ui::button(cx, "reverse-rename", "Rename", Kind::Quiet)
            .icon(Builtin::Pencil)
            .disabled(none)
            .on_press(|app: &mut App, _| {
                let on = app.reverse.panel != Panel::Rename;
                open_edit(app, Panel::Rename, on);
            })
            .build(cx);
        let comment = ui::button(cx, "reverse-comment", "Comment", Kind::Quiet)
            .icon(Builtin::PenLine)
            .disabled(none)
            .on_press(|app: &mut App, _| {
                let on = app.reverse.panel != Panel::Comment;
                open_edit(app, Panel::Comment, on);
            })
            .build(cx);
        bar = bar
            .end(Item::new(rename, rename_w))
            .end(Item::new(comment, comment_w));
    }
    if hex_tab_active {
        let none = s.cursor.is_none();
        let patch = ui::button(cx, "reverse-patch", "Patch", Kind::Quiet)
            .icon(Builtin::Wrench)
            .disabled(none)
            .on_press(|app: &mut App, _| {
                let on = app.reverse.panel != Panel::Patch;
                open_patch_panel(app, on);
            })
            .build(cx);
        let revert = ui::button(cx, "reverse-revert-patches", "Revert", Kind::Quiet)
            .icon(Builtin::RotateCcw)
            .disabled(s.patches.is_empty())
            .on_press(|app: &mut App, _| revert_all_patches(app))
            .build(cx);
        bar = bar
            .end(Item::new(patch, patch_w))
            .end(Item::new(revert, revert_w));
    }
    if code || hex_tab_active {
        let undo = ui::button(cx, "reverse-undo", "Undo", Kind::Quiet)
            .icon(Builtin::RotateCcw)
            .disabled(!s.undo.can_undo())
            .on_press(|app: &mut App, _| undo_mutation(app))
            .build(cx);
        let redo = ui::button(cx, "reverse-redo", "Redo", Kind::Quiet)
            .icon(Builtin::Refresh)
            .disabled(!s.undo.can_redo())
            .on_press(|app: &mut App, _| redo_mutation(app))
            .build(cx);
        bar = bar
            .end(Item::new(undo, undo_w))
            .end(Item::new(redo, redo_w));
    }
    bar.build(app, cx)
}

// ---- Listing and Decompiler -----------------------------------------------------------------

fn code_tab(app: &App, cx: &Cx, doc: &Doc, listing: bool) -> El<App> {
    let s = &app.reverse;
    let split = ui::split(
        FUNCTIONS_SPLIT,
        "Resize the function list",
        &s.splits.get(FUNCTIONS_SPLIT),
        (app.pane_width(cx, Pane::Reverse), below_nav(app, cx)),
    )
    .min(200.0, 400.0)
    .initial_px(260.0)
    .bounds(0.15, 0.5);
    let layout = split.layout();
    let functions = function_list(app, cx, layout.first.0);
    let (w, h) = layout.second;
    let detail = if listing {
        let inner = ui::split(
            CODE_SPLIT,
            "Resize the listing and the pseudo-C",
            &s.splits.get(CODE_SPLIT),
            (w, h),
        )
        .min(360.0, 240.0)
        .initial(0.58)
        .stack(w < 640.0);
        let inner_layout = inner.layout();
        let left = col()
            .key("reverse-listing-side")
            .w_full()
            .h_full()
            .child(listing_view(app, cx, doc, inner_layout.first.0))
            .child(xrefs_region(app, cx, doc, inner_layout.first.0));
        inner
            .build(cx, left, decompiled_view(app, cx), |app| {
                app.reverse.splits.at(CODE_SPLIT)
            })
            .grow(1.0)
            .h(0.0)
    } else {
        col()
            .key("reverse-decompiler-side")
            .w_full()
            .h_full()
            .child(decompiled_view(app, cx))
            .child(xrefs_region(app, cx, doc, w))
    };
    split
        .build(cx, functions, detail, |app| {
            app.reverse.splits.at(FUNCTIONS_SPLIT)
        })
        .grow(1.0)
        .h(0.0)
}

fn function_list(app: &App, cx: &Cx, width: f32) -> El<App> {
    let s = &app.reverse;
    if s.function_rows.is_empty() {
        return ui::empty_state(
            cx,
            "reverse-functions-none",
            "No functions match",
            Some("Search by name or by address in hex."),
            Some(
                ui::button(cx, "reverse-functions-clear", "Clear search", Kind::Quiet)
                    .on_press(|app: &mut App, _| set_function_query(app, String::new()))
                    .build(cx),
            ),
        );
    }
    let ink = grid::Ink::of(cx.theme());
    let table = grid::Table::new(&ink, &FUNCTION_COLS).fit(width);
    let current = s.function.as_ref().map(|f| f.start);
    let rows = s
        .function_rows
        .iter()
        .enumerate()
        .map(|(i, (addr, name, _))| {
            let addr = *addr;
            table
                .row(
                    current == Some(addr),
                    vec![
                        Some(grid::mono(&ink, name.clone(), ink.body)),
                        Some(grid::data(&ink, hex(addr), ink.muted)),
                    ],
                )
                .key(format!("reverse-function-{i}"))
                .cursor(Cursor::Pointer)
                .on_press(move |app: &mut App| go(app, addr, true))
        })
        .collect();
    let note = if s.function_total > s.function_rows.len() {
        format!(
            "{} of {} functions. Search to find the others.",
            s.function_rows.len(),
            s.function_total
        )
    } else {
        ui::count_label(s.function_total, "function", "functions")
    };
    table.list(
        cx,
        "reverse-functions",
        "reverse-functions-scroll",
        rows,
        Some(note),
    )
}

fn listing_view(app: &App, cx: &Cx, doc: &Doc, width: f32) -> El<App> {
    let t = cx.theme();
    let s = &app.reverse;
    let Some(f) = &s.function else {
        return ui::empty_state(cx, "reverse-listing-none", "No function chosen", None, None);
    };
    if let Some(e) = &f.listing_error {
        return ui::empty_state(
            cx,
            "reverse-listing-error",
            "No listing for this function",
            Some(e),
            None,
        );
    }
    let ink = grid::Ink::of(t);
    let table = grid::Table::new(&ink, &LISTING_COLS).fit(width);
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
        let tokens = tokenize_instruction(&line.mnemonic, &line.operands);
        let is_branch = tokens
            .first()
            .is_some_and(|tok| tok.kind == AsmTokenKind::BranchMnemonic);
        let mnemonic_color = if is_branch {
            t.colors.accent
        } else {
            ink.strong
        };
        let mnemonic = grid::data(&ink, line.mnemonic.clone(), mnemonic_color)
            .w(64.0)
            .grow(0.0)
            .shrink(0.0);
        let operands = match target {
            Some(to) => grid::data(&ink, line.operands.clone(), t.colors.accent)
                .key(format!("reverse-line-{at}-target"))
                .role(weft::Role::Link)
                .cursor(Cursor::Pointer)
                .tooltip(format!("Go to {}", hex(to)))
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
            vec![ui::text::caption(
                t,
                format!("Lines {}–{} of {total}", first + 1, last),
            )],
            vec![
                    ui::button(cx, "reverse-listing-earlier", "Earlier", Kind::Ghost)
                        .icon(Builtin::ChevronUp)
                        .disabled(page == 0)
                        .on_press(|app: &mut App, _| {
                            app.reverse.listing_page = app.reverse.listing_page.saturating_sub(1);
                        })
                        .build(cx),
                    ui::button(cx, "reverse-listing-later", "Later", Kind::Ghost)
                        .icon(Builtin::ChevronDown)
                        .disabled(page + 1 >= pages)
                        .on_press(move |app: &mut App, _| {
                            app.reverse.listing_page =
                                (app.reverse.listing_page + 1).min(pages - 1);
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
            "No function chosen",
            None,
            None,
        );
    };
    if let Some(e) = &f.decompile_error {
        return ui::empty_state(
            cx,
            "reverse-decompiled-error",
            "No pseudo-C for this function",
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

/// The references to the cursor's address.
fn xrefs_region(app: &App, cx: &Cx, doc: &Doc, width: f32) -> El<App> {
    let t = cx.theme();
    let tk = Tokens::of(t);
    let s = &app.reverse;
    let ink = grid::Ink::of(t);
    let place = s
        .cursor
        .map(|a| doc.bin.name_of(&doc.project, a).unwrap_or_else(|| hex(a)))
        .unwrap_or_default();
    let body = if s.xrefs.is_empty() {
        col()
            .w_full()
            .grow(1.0)
            .h(0.0)
            .pad_xy(tk.inset, tk.block)
            .child(ui::text::caption(
                t,
                "Nothing in the code refers to this address.",
            ))
    } else {
        let note = (s.xrefs_total > s.xrefs.len())
            .then(|| format!("{} of {} references", s.xrefs.len(), s.xrefs_total));
        xref_table(cx, &ink, "reverse-xrefs", &s.xrefs, width, note)
    };
    ui::region(
        cx,
        "reverse-xrefs-region",
        &format!("References to {place}"),
        vec![ui::text::caption(
            t,
            ui::count_label(s.xrefs_total, "reference", "references"),
        )],
        body,
    )
    .w_full()
    .h(tk.control_h + (XREF_ROWS_SHOWN + 1.0) * tk.row_h)
    .shrink(0.0)
}

fn xref_table(
    cx: &Cx,
    ink: &grid::Ink,
    key: &str,
    xrefs: &[XrefInfo],
    width: f32,
    note: Option<String>,
) -> El<App> {
    let table = grid::Table::new(ink, &XREF_COLS).fit(width);
    let rows = xrefs
        .iter()
        .enumerate()
        .map(|(i, x)| {
            let from = x.from;
            let place = match (&x.from_name, x.from_function) {
                (Some(name), Some(start)) if from > start => format!("{name}+0x{:x}", from - start),
                (Some(name), _) => name.clone(),
                _ => hex(from),
            };
            table
                .row(
                    false,
                    vec![
                        Some(grid::mono(ink, place, ink.body)),
                        Some(grid::data(ink, hex(from), ink.muted)),
                        Some(grid::words(ink, kind_words(x.kind), ink.muted)),
                    ],
                )
                .key(format!("{key}-{i}"))
                .cursor(Cursor::Pointer)
                .tooltip("Show in the listing")
                .on_press(move |app: &mut App| go_to_listing(app, from))
        })
        .collect();
    table.list(cx, key, &format!("{key}-scroll"), rows, note)
}

// ---- Strings --------------------------------------------------------------------------------

fn strings_tab(app: &App, cx: &Cx, doc: &Doc) -> El<App> {
    let t = cx.theme();
    let s = &app.reverse;
    let needle = s.string_query.trim().to_ascii_lowercase();
    let mut total = 0usize;
    let mut shown = Vec::new();
    for st in &doc.strings {
        if needle.is_empty() || st.value.to_ascii_lowercase().contains(&needle) {
            if shown.len() < LIST_ROWS {
                shown.push(st);
            }
            total += 1;
        }
    }
    if shown.is_empty() {
        return if doc.strings.is_empty() {
            ui::empty_state(
                cx,
                "reverse-strings-empty",
                "No strings found",
                Some("Strings are runs of four or more readable characters outside the code."),
                None,
            )
        } else {
            ui::empty_state(
                cx,
                "reverse-strings-none",
                "No strings match",
                Some("Nothing found in the binary contains this text."),
                Some(
                    ui::button(cx, "reverse-strings-clear", "Clear search", Kind::Quiet)
                        .on_press(|app: &mut App, _| app.reverse.string_query.clear())
                        .build(cx),
                ),
            )
        };
    }
    let ink = grid::Ink::of(t);
    let split = ui::split(
        STRINGS_SPLIT,
        "Resize the strings and their references",
        &s.splits.get(STRINGS_SPLIT),
        (app.pane_width(cx, Pane::Reverse), below_nav(app, cx)),
    )
    .list_detail(320.0, 320.0);
    let layout = split.layout();
    let table = grid::Table::new(&ink, &STRING_COLS).fit(layout.first.0);
    let rows = shown
        .iter()
        .enumerate()
        .map(|(i, st)| {
            let addr = st.addr;
            table
                .row(
                    s.chosen_string == Some(addr),
                    vec![
                        Some(grid::data(&ink, hex(addr), ink.muted)),
                        Some(grid::mono(&ink, st.value.clone(), ink.body)),
                        Some(grid::figure(&ink, st.xrefs.to_string())),
                    ],
                )
                .key(format!("reverse-string-{i}"))
                .cursor(Cursor::Pointer)
                .on_press(move |app: &mut App| choose_string(app, addr))
        })
        .collect();
    let note = if total > shown.len() {
        format!(
            "{} of {total} strings. Search to find the others.",
            shown.len()
        )
    } else {
        ui::count_label(total, "string", "strings")
    };
    let list = table.list(
        cx,
        "reverse-strings",
        "reverse-strings-scroll",
        rows,
        Some(note),
    );
    let chosen = s
        .chosen_string
        .and_then(|a| doc.strings.iter().find(|st| st.addr == a));
    let detail = match chosen {
        None => ui::empty_state(
            cx,
            "reverse-string-unchosen",
            "Choose a string",
            Some("The code that uses it is listed here."),
            None,
        ),
        Some(st) if s.string_xrefs.is_empty() => ui::empty_state(
            cx,
            "reverse-string-unused",
            "Nothing refers to this string",
            Some(&format!(
                "No instruction the analysis found uses {}.",
                hex(st.addr)
            )),
            None,
        ),
        Some(st) => {
            let head = ui::strip(cx, "reverse-string-head")
                .child(ui::text::data(t, st.value.clone()).max_lines(3))
                .child(ui::text::caption(
                    t,
                    format!(
                        "{}, {}, {}",
                        hex(st.addr),
                        bytes_words(st.len),
                        if st.utf16 { "UTF-16" } else { "ASCII" }
                    ),
                ));
            col()
                .key("reverse-string-detail")
                .w_full()
                .h_full()
                .child(head)
                .child(xref_table(
                    cx,
                    &ink,
                    "reverse-string-xrefs",
                    &s.string_xrefs,
                    layout.second.0,
                    None,
                ))
        }
    };
    split
        .build(cx, list, detail, |app| app.reverse.splits.at(STRINGS_SPLIT))
        .grow(1.0)
        .h(0.0)
}

// ---- Imports and exports --------------------------------------------------------------------

fn symbols_tab(app: &App, cx: &Cx, doc: &Doc) -> El<App> {
    let t = cx.theme();
    let s = &app.reverse;
    let needle = s.symbol_query.trim().to_ascii_lowercase();
    let mut total = 0usize;
    let mut shown = Vec::new();
    for sym in &doc.symbols {
        let hit = needle.is_empty()
            || sym.name.to_ascii_lowercase().contains(&needle)
            || sym
                .library
                .as_ref()
                .is_some_and(|l| l.to_ascii_lowercase().contains(&needle));
        if hit {
            if shown.len() < LIST_ROWS {
                shown.push(sym);
            }
            total += 1;
        }
    }
    if shown.is_empty() {
        return if doc.symbols.is_empty() {
            ui::empty_state(
                cx,
                "reverse-symbols-empty",
                "No imports or exports",
                Some("This binary names no functions it takes from libraries or offers to others."),
                None,
            )
        } else {
            ui::empty_state(
                cx,
                "reverse-symbols-none",
                "Nothing matches",
                Some("No import or export has this name or library."),
                Some(
                    ui::button(cx, "reverse-symbols-clear", "Clear search", Kind::Quiet)
                        .on_press(|app: &mut App, _| app.reverse.symbol_query.clear())
                        .build(cx),
                ),
            )
        };
    }
    let ink = grid::Ink::of(t);
    let table = grid::Table::new(&ink, &SYMBOL_COLS).fit(app.pane_width(cx, Pane::Reverse));
    let rows = shown
        .iter()
        .enumerate()
        .map(|(i, sym)| {
            let place = sym.addr.or(sym.slot);
            let reachable = sym.addr.filter(|&a| doc.bin.function_of(a).is_some());
            let r = table
                .row(
                    false,
                    vec![
                        Some(grid::words(
                            &ink,
                            if sym.export { "Export" } else { "Import" },
                            ink.muted,
                        )),
                        Some(grid::mono(&ink, sym.name.clone(), ink.body)),
                        Some(grid::mono(
                            &ink,
                            sym.library.clone().unwrap_or_default(),
                            ink.muted,
                        )),
                        place.map(|a| grid::data(&ink, hex(a), ink.muted)),
                    ],
                )
                .key(format!("reverse-symbol-{i}"));
            match reachable {
                Some(a) => r
                    .cursor(Cursor::Pointer)
                    .tooltip("Show in the listing")
                    .on_press(move |app: &mut App| go_to_listing(app, a)),
                None => r,
            }
        })
        .collect();
    let imports = doc.symbols.iter().filter(|s| !s.export).count();
    let note = format!(
        "{}, {}{}",
        ui::count_label(imports, "import", "imports"),
        ui::count_label(doc.symbols.len() - imports, "export", "exports"),
        if total > shown.len() {
            format!(
                ". {} of {total} shown; search to find the others.",
                shown.len()
            )
        } else {
            String::new()
        }
    );
    table.list(
        cx,
        "reverse-symbols",
        "reverse-symbols-scroll",
        rows,
        Some(note),
    )
}

// ---- Sections -------------------------------------------------------------------------------

fn sections_tab(cx: &Cx, doc: &Doc) -> El<App> {
    let t = cx.theme();
    let sum = &doc.summary;
    let ink = grid::Ink::of(t);
    let mut facts = vec![
        format_words(sum.format).to_string(),
        format!("{} ({})", sum.machine, arch_words(sum.arch)),
        format!("{}-bit", sum.bits),
        bytes_words(sum.size),
    ];
    if let Some(e) = sum.entry {
        facts.push(format!("entry {}", hex(e)));
    }
    let mut head = ui::strip(cx, "reverse-summary")
        .child(ui::text::heading(t, doc.path.clone()).max_lines(2))
        .child(ui::text::body(t, facts.join(", ")))
        .child(ui::text::data_muted(t, format!("BLAKE3 {}", sum.binary_blake3)).max_lines(2));
    if !sum.libraries.is_empty() {
        head = head.child(
            ui::text::caption(t, format!("Libraries: {}", sum.libraries.join(", "))).max_lines(3),
        );
    }
    if sum.fat_slices.len() > 1 {
        let slices: Vec<&str> = sum.fat_slices.iter().map(|s| s.arch.as_str()).collect();
        head = head.child(ui::text::caption(
            t,
            format!(
                "Universal binary with {}; this view reads {}.",
                slices.join(", "),
                sum.machine
            ),
        ));
    }
    for note in &sum.notes {
        head = head.child(ui::text::caption(t, note.clone()).color(t.colors.warning));
    }
    let table = grid::Table::new(&ink, &SECTION_COLS);
    let rows = doc
        .sections
        .iter()
        .enumerate()
        .map(|(i, sec)| {
            let access = format!(
                "{}{}{}",
                if sec.readable { 'r' } else { '-' },
                if sec.writable { 'w' } else { '-' },
                if sec.executable { 'x' } else { '-' }
            );
            table
                .row(
                    false,
                    vec![
                        Some(grid::mono(&ink, sec.name.clone(), ink.body)),
                        Some(grid::data(&ink, hex(sec.addr), ink.muted)),
                        Some(grid::figure(&ink, bytes_words(sec.size))),
                        Some(grid::figure(&ink, hex(sec.file_offset))),
                        Some(grid::data(&ink, access, ink.body)),
                    ],
                )
                .key(format!("reverse-section-{i}"))
        })
        .collect();
    col()
        .key("reverse-sections")
        .w_full()
        .grow(1.0)
        .h(0.0)
        .child(head)
        .child(table.list(
            cx,
            "reverse-section-list",
            "reverse-section-scroll",
            rows,
            Some(ui::count_label(doc.sections.len(), "section", "sections")),
        ))
}

// ---- Graph (CFG & Call Graph) ---------------------------------------------------------------

fn graph_tab(app: &App, cx: &Cx, _doc: &Doc) -> El<App> {
    let t = cx.theme();
    let tk = Tokens::of(t);
    let s = &app.reverse;
    let split = ui::split(
        FUNCTIONS_SPLIT,
        "Resize the function list",
        &s.splits.get(FUNCTIONS_SPLIT),
        (app.pane_width(cx, Pane::Reverse), below_nav(app, cx)),
    )
    .min(200.0, 400.0)
    .initial_px(260.0)
    .bounds(0.15, 0.5);
    let layout = split.layout();
    let functions = function_list(app, cx, layout.first.0);
    let width = layout.second.0;
    let ink = grid::Ink::of(t);

    let detail = match &s.function {
        None => ui::empty_state(
            cx,
            "reverse-graph-none",
            "No function chosen",
            Some("Choose a function to inspect its basic blocks and callers/callees."),
            None,
        ),
        Some(f) => {
            let cfg_body = match &f.graph {
                None => ui::empty_state(
                    cx,
                    "reverse-cfg-empty",
                    "No control-flow blocks",
                    Some("No basic blocks were decoded for this function."),
                    None,
                ),
                Some(fg) => {
                    let table = grid::Table::new(&ink, &CFG_COLS).fit(width);
                    let rows = fg
                        .blocks
                        .iter()
                        .enumerate()
                        .map(|(i, b)| {
                            let start = b.start;
                            let succs = if b.succs.is_empty() {
                                "return".to_string()
                            } else {
                                b.succs
                                    .iter()
                                    .map(|&a| hex(a))
                                    .collect::<Vec<_>>()
                                    .join(", ")
                            };
                            table
                                .row(
                                    s.cursor.is_some_and(|c| c >= b.start && c < b.end),
                                    vec![
                                        Some(grid::data(&ink, hex(b.start), ink.strong)),
                                        Some(grid::data(&ink, hex(b.end), ink.muted)),
                                        Some(grid::figure(
                                            &ink,
                                            bytes_words(b.end.saturating_sub(b.start)),
                                        )),
                                        Some(grid::mono(&ink, succs, ink.body)),
                                    ],
                                )
                                .key(format!("reverse-cfg-block-{i}"))
                                .cursor(Cursor::Pointer)
                                .tooltip("Show block in listing")
                                .on_press(move |app: &mut App| go_to_listing(app, start))
                        })
                        .collect();
                    let note = if fg.blocks_truncated {
                        Some(format!("Showing first {} blocks.", fg.blocks.len()))
                    } else {
                        Some(ui::count_label(fg.blocks.len(), "block", "blocks"))
                    };
                    table.list(cx, "reverse-cfg", "reverse-cfg-scroll", rows, note)
                }
            };

            let cg_rows_data: Vec<(&'static str, u64, String)> = match &f.call_graph {
                Some(cg) => cg
                    .callers
                    .iter()
                    .map(|(a, n)| ("Caller", *a, n.clone()))
                    .chain(cg.callees.iter().map(|(a, n)| ("Callee", *a, n.clone())))
                    .collect(),
                None => Vec::new(),
            };
            let cg_count = cg_rows_data.len();
            let cg_body = if cg_rows_data.is_empty() {
                col()
                    .w_full()
                    .grow(1.0)
                    .h(0.0)
                    .pad_xy(tk.inset, tk.block)
                    .child(ui::text::caption(
                        t,
                        "No direct callers or callees recorded for this function.",
                    ))
            } else {
                let table = grid::Table::new(&ink, &CALL_GRAPH_COLS).fit(width);
                let rows = cg_rows_data
                    .into_iter()
                    .enumerate()
                    .map(|(i, (rel, addr, name))| {
                        table
                            .row(
                                false,
                                vec![
                                    Some(grid::words(&ink, rel, ink.muted)),
                                    Some(grid::mono(&ink, name, ink.body)),
                                    Some(grid::data(&ink, hex(addr), ink.muted)),
                                ],
                            )
                            .key(format!("reverse-cg-row-{i}"))
                            .cursor(Cursor::Pointer)
                            .tooltip("Go to function")
                            .on_press(move |app: &mut App| go(app, addr, true))
                    })
                    .collect();
                table.list(
                    cx,
                    "reverse-call-graph",
                    "reverse-call-graph-scroll",
                    rows,
                    None,
                )
            };

            let cg_region = ui::region(
                cx,
                "reverse-call-graph-region",
                "Call graph",
                vec![ui::text::caption(
                    t,
                    ui::count_label(cg_count, "edge", "edges"),
                )],
                cg_body,
            )
            .w_full()
            .h(tk.control_h + (XREF_ROWS_SHOWN + 1.0) * tk.row_h)
            .shrink(0.0);

            col()
                .key("reverse-graph-detail")
                .w_full()
                .h_full()
                .child(cfg_body)
                .child(cg_region)
        }
    };
    let left_part = ui::part("reverse-graph-functions")
        .body([functions])
        .build(t);
    let right_part = ui::part("reverse-graph-detail-part")
        .body([detail])
        .build(t);
    split
        .build(cx, left_part, right_part, |app| {
            app.reverse.splits.at(FUNCTIONS_SPLIT)
        })
        .grow(1.0)
        .h(0.0)
}

// ---- Hex Viewer & Byte Patching -------------------------------------------------------------

fn hex_tab(app: &App, cx: &Cx, doc: &Doc) -> El<App> {
    let t = cx.theme();
    let s = &app.reverse;
    let width = app.pane_width(cx, Pane::Reverse);
    let ink = grid::Ink::of(t);
    let rows_data = match hex_rows_for(app, doc) {
        Ok(r) => r,
        Err(e) => {
            return ui::empty_state(
                cx,
                "reverse-hex-error",
                "Address is not file-backed",
                Some(&e),
                None,
            );
        }
    };
    if rows_data.is_empty() {
        return ui::empty_state(
            cx,
            "reverse-hex-empty",
            "No mapped bytes",
            Some("This binary has no readable file-backed sections."),
            None,
        );
    }
    let table = grid::Table::new(&ink, &HEX_COLS).fit(width);
    let first_addr = rows_data.first().map(|r| r.addr).unwrap_or(0);
    let last_addr = rows_data
        .last()
        .map(|r| r.addr.saturating_add(r.bytes.len() as u64))
        .unwrap_or(first_addr);
    let rows = rows_data
        .iter()
        .enumerate()
        .map(|(i, r)| {
            let addr = r.addr;
            let has_patch = r.patched_flags.iter().any(|&f| f);
            let bytes_color = if has_patch {
                t.colors.warning
            } else {
                ink.body
            };
            let selected = s
                .cursor
                .is_some_and(|c| c >= r.addr && c < r.addr.saturating_add(16));
            table
                .row(
                    selected,
                    vec![
                        Some(grid::data(&ink, hex(addr), ink.muted)),
                        Some(grid::mono(&ink, r.hex_column.clone(), bytes_color)),
                        Some(grid::mono(&ink, r.ascii_column.clone(), ink.muted)),
                    ],
                )
                .key(format!("reverse-hex-row-{i}"))
                .cursor(Cursor::Pointer)
                .on_press(move |app: &mut App| set_cursor(app, addr))
        })
        .collect();
    let page_bytes = (HEX_ROWS_PER_PAGE * 16) as i64;
    let footer = ui::strip(cx, "reverse-hex-pages").child(ui::strip_head(
        cx,
        vec![ui::text::caption(
            t,
            format!("{} – {}", hex(first_addr), hex(last_addr)),
        )],
        vec![
            ui::button(cx, "reverse-hex-earlier", "Earlier", Kind::Ghost)
                .icon(Builtin::ChevronUp)
                .on_press(move |app: &mut App, _| shift_hex_page(app, -page_bytes))
                .build(cx),
            ui::button(cx, "reverse-hex-later", "Later", Kind::Ghost)
                .icon(Builtin::ChevronDown)
                .on_press(move |app: &mut App, _| shift_hex_page(app, page_bytes))
                .build(cx),
        ],
    ));
    col()
        .key("reverse-hex")
        .w_full()
        .grow(1.0)
        .h(0.0)
        .child(table.list(cx, "reverse-hex-list", "reverse-hex-scroll", rows, None))
        .child(footer)
}

// ---- Popovers -------------------------------------------------------------------------------

fn open_panel(app: &App, cx: &Cx) -> El<App> {
    let t = cx.theme();
    let s = &app.reverse;
    let ink = grid::Ink::of(t);
    let search = ui::field(
        cx,
        "reverse-open-search",
        "Search files",
        s.file_query.clone(),
    )
    .placeholder("Search files")
    .leading_icon(Builtin::Search)
    .clearable(true)
    .on_change(|app: &mut App, _, v| app.reverse.file_query = v)
    .build(cx)
    .w_full();
    let list = match &s.files {
        Some(Ok(files)) if files.is_empty() => ui::text::caption(
            t,
            "This workspace folder has no files yet. Copy a binary into it, or choose one below.",
        ),
        Some(Ok(files)) => {
            let needle = s.file_query.trim().to_ascii_lowercase();
            let lines: Vec<grid::Line<App>> = files
                .iter()
                .filter(|f| needle.is_empty() || f.path.to_ascii_lowercase().contains(&needle))
                .enumerate()
                .map(|(i, f)| {
                    let path = f.path.clone();
                    grid::Line::new(
                        format!("reverse-open-file-{i}"),
                        vec![
                            grid::mono(&ink, f.path.clone(), ink.body),
                            grid::figure(&ink, bytes_words(f.bytes)),
                        ],
                    )
                    .chosen(false, move |app: &mut App| open_path(app, path.clone()))
                })
                .collect();
            if lines.is_empty() {
                ui::text::caption(t, "No file matches this search.")
            } else {
                grid::Table::new(&ink, &FILE_COLS)
                    .fit(PANEL_W)
                    .block("reverse-open-files", lines)
            }
        }
        Some(Err(e)) => {
            ui::text::caption(t, format!("The workspace folder could not be listed. {e}"))
                .color(t.colors.danger)
        }
        None => ui::text::caption(t, "Reading the workspace folder…"),
    };
    let choose = ui::button(cx, "reverse-open-choose", "Choose file…", Kind::Quiet)
        .icon(Builtin::File)
        .on_press(|_: &mut App, act: &mut Act| {
            act.open_panel(FILE_TAG, OpenOptions::new().title("Open binary"));
        })
        .build(cx);
    ui::popover_panel("reverse-open-panel", "reverse-open", "Open binary")
        .width(PANEL_W)
        .child(ui::text::caption(
            t,
            "Binaries are read from this workspace folder only.",
        ))
        .child(search)
        .child(list)
        .child(row().w_full().child(choose))
        .on_close(|app: &mut App, _| toggle_open_panel(app, false))
        .build(cx)
}

fn edit_panel(app: &App, cx: &Cx) -> El<App> {
    let t = cx.theme();
    let s = &app.reverse;
    let rename = s.panel == Panel::Rename;
    let at = s.cursor.map(hex).unwrap_or_default();
    let control = if rename {
        ui::form::field(
            cx,
            "reverse-edit-name-field",
            "Name",
            ui::field(cx, "reverse-edit-name", "Name", s.edit_text.clone())
                .placeholder("Leave empty to remove the name")
                .on_change(|app: &mut App, _, v| app.reverse.edit_text = v)
                .on_submit(|app: &mut App, _| save_edit(app))
                .build(cx)
                .w_full(),
        )
    } else {
        ui::form::field(
            cx,
            "reverse-edit-comment-field",
            "Comment",
            ui::text_area("reverse-edit-comment", "Comment", &s.edit_text)
                .placeholder("Leave empty to remove the comment")
                .on_change(|app: &mut App, _, v: String| app.reverse.edit_text = v)
                .build(cx),
        )
    };
    let mut panel = ui::popover_panel(
        "reverse-edit-panel",
        if rename {
            "reverse-rename"
        } else {
            "reverse-comment"
        },
        if rename { "Rename" } else { "Comment" },
    )
    .width(PANEL_W)
    .child(ui::text::caption(
        t,
        format!("At {at}. Saved in this workspace folder."),
    ))
    .child(control);
    if let Some(e) = &s.edit_error {
        panel = panel.child(
            ui::text::caption(t, e.clone())
                .color(t.colors.danger)
                .w_full()
                .max_lines(4),
        );
    }
    panel
        .child(ui::dialog_footer(
            cx,
            vec![
                ui::button(cx, "reverse-edit-save", "Save", Kind::Primary)
                    .disabled(s.saving)
                    .on_press(|app: &mut App, _| save_edit(app))
                    .build(cx),
            ],
        ))
        .on_close(|app: &mut App, _| {
            let panel = app.reverse.panel;
            open_edit(app, panel, false);
        })
        .build(cx)
}

fn jump_panel(app: &App, cx: &Cx) -> El<App> {
    let t = cx.theme();
    let s = &app.reverse;
    let mut panel = ui::popover_panel("reverse-jump-panel", "reverse-jump", "Jump to address")
        .width(PANEL_W)
        .child(ui::text::caption(
            t,
            "Enter a hex address or expression such as entry + 0x10 or main + 8.",
        ))
        .child(ui::form::field(
            cx,
            "reverse-jump-expr-field",
            "Expression",
            ui::field(cx, "reverse-jump-expr", "Expression", s.jump_expr.clone())
                .placeholder("0x401000 or main + 0x10")
                .on_change(|app: &mut App, _, v| app.reverse.jump_expr = v)
                .on_submit(|app: &mut App, _| submit_jump(app))
                .build(cx)
                .w_full(),
        ));
    if let Some(e) = &s.jump_error {
        panel = panel.child(
            ui::text::caption(t, e.clone())
                .color(t.colors.danger)
                .w_full()
                .max_lines(3),
        );
    }
    panel
        .child(ui::dialog_footer(
            cx,
            vec![
                ui::button(cx, "reverse-jump-go", "Go", Kind::Primary)
                    .on_press(|app: &mut App, _| submit_jump(app))
                    .build(cx),
            ],
        ))
        .on_close(|app: &mut App, _| open_jump_panel(app, false))
        .build(cx)
}

fn patch_panel(app: &App, cx: &Cx) -> El<App> {
    let t = cx.theme();
    let s = &app.reverse;
    let at = s.cursor.map(hex).unwrap_or_default();
    let mut panel = ui::popover_panel("reverse-patch-panel", "reverse-patch", "Patch byte")
        .width(PANEL_W)
        .child(ui::text::caption(
            t,
            format!("Non-destructive in-session patch at {at} (file on disk is unchanged)."),
        ))
        .child(ui::form::field(
            cx,
            "reverse-patch-byte-field",
            "Hex byte",
            ui::field(cx, "reverse-patch-byte", "Hex byte", s.patch_hex.clone())
                .placeholder("90")
                .on_change(|app: &mut App, _, v| app.reverse.patch_hex = v)
                .on_submit(|app: &mut App, _| submit_patch(app))
                .build(cx)
                .w_full(),
        ));
    if let Some(e) = &s.patch_error {
        panel = panel.child(
            ui::text::caption(t, e.clone())
                .color(t.colors.danger)
                .w_full()
                .max_lines(3),
        );
    }
    panel
        .child(ui::dialog_footer(
            cx,
            vec![
                ui::button(cx, "reverse-patch-apply", "Apply", Kind::Primary)
                    .on_press(|app: &mut App, _| submit_patch(app))
                    .build(cx),
            ],
        ))
        .on_close(|app: &mut App, _| open_patch_panel(app, false))
        .build(cx)
}
