//! The navigator: one part with the file's functions, sections, symbols and strings, each a
//! virtual table that builds the rows in sight and no others.

use std::rc::Rc;

use weft::{Builtin, Cx, El, col, row};

use super::data::{StringEnc, SymFilter, SymKind, demangle, sym_view};
use super::vlist::{Head, Row, VList, vlist};
use super::{
    Doc, Nav, State, choose_section, choose_string, choose_symbol, set_function_query, set_nav,
    set_string_enc, set_string_query, set_sym_filter, set_symbol_query, show_function,
};
use crate::App;
use grid::Col;
use ui::{self, Kind, Tokens, grid, space, text};

// A column's title here is its catalog key: `head_of` says it, and a row reads no title.
const FUNCTION_COLS: [Col; 3] = [
    Col::fill("reverse.col.function", 160.0),
    Col::text("reverse.col.address", 112.0).drops(1),
    Col::num("reverse.col.size", 64.0).drops(2),
];
const SECTION_COLS: [Col; 6] = [
    Col::fill("reverse.col.name", 120.0),
    Col::text("reverse.col.address", 112.0).drops(2),
    Col::num("reverse.col.size", 80.0),
    Col::num("reverse.col.entropy", 64.0),
    Col::text("reverse.col.access", 68.0).drops(1),
    Col::num("reverse.col.at", 80.0).drops(3),
];
const SYMBOL_COLS: [Col; 4] = [
    Col::text("reverse.col.kind", 72.0),
    Col::fill("reverse.col.name", 160.0),
    Col::fill("reverse.col.library", 120.0).drops(1),
    Col::text("reverse.col.address", 112.0).drops(2),
];
const STRING_COLS: [Col; 4] = [
    Col::text("reverse.col.offset", 104.0).drops(1),
    Col::fill("reverse.col.string", 160.0),
    Col::text("reverse.col.kind", 56.0).drops(2),
    Col::num("reverse.col.uses", 48.0).drops(3),
];

/// Entropy (bits per byte) from which bytes read as compressed or encrypted.
const PACKED_MILLI: u32 = 7_200;

/// A row of the sections list: the segments first, then the sections. A PE file's segments
/// are its sections, so only the sections are listed.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum SectionRow {
    Segment(usize),
    Section(usize),
}

fn lists_segments(doc: &Doc) -> bool {
    doc.summary.format != domain::re::Format::Pe
}

pub(super) fn section_count(doc: &Doc) -> usize {
    doc.sections.len()
        + if lists_segments(doc) {
            doc.segments.len()
        } else {
            0
        }
}

pub(super) fn section_rows(doc: &Doc) -> SectionRows<'_> {
    SectionRows(doc)
}

/// The sections list by position, without making the list.
pub(super) struct SectionRows<'a>(&'a Doc);

impl SectionRows<'_> {
    pub(super) fn get(&self, at: usize) -> Option<SectionRow> {
        let segments = if lists_segments(self.0) {
            self.0.segments.len()
        } else {
            0
        };
        if at < segments {
            Some(SectionRow::Segment(at))
        } else {
            let i = at - segments;
            (i < self.0.sections.len()).then_some(SectionRow::Section(i))
        }
    }
}

/// The navigator part: its lists in the strip, the search, then the list.
/// `w` is the part's width, which the table columns are fitted to.
pub(super) fn part(app: &App, cx: &Cx, doc: &Doc, w: f32) -> El<App> {
    let s = &app.reverse;
    let tabs = ui::segmented(
        "reverse-nav-tabs",
        cx.text("reverse.navigator"),
        Nav::ALL.iter().map(|n| cx.text(n.key())),
    )
    .selected(Nav::ALL.iter().position(|n| *n == s.nav))
    .on_select(|app: &mut App, _, i| {
        if let Some(&n) = Nav::ALL.get(i) {
            set_nav(app, n);
        }
    })
    .build(cx);
    let body = match s.nav {
        Nav::Functions => functions(s, cx, doc, w),
        Nav::Sections => sections(s, cx, doc, w),
        Nav::Symbols => symbols(s, cx, doc, w),
        Nav::Strings => strings(s, cx, doc, w),
    };
    ui::part("reverse-nav")
        .actions([tabs])
        .body([body])
        .build(cx.theme())
}

/// A search field over a list, and `filter` (the list's second choice) beside it.
fn search_strip(
    cx: &Cx,
    key: &str,
    label: &str,
    placeholder: &str,
    value: &str,
    on_change: fn(&mut App, String),
    filter: Option<El<App>>,
) -> El<App> {
    let field = ui::field(cx, key, label, value.to_string())
        .placeholder(placeholder)
        .leading_icon(Builtin::Search)
        .clearable(true)
        .on_change(move |app: &mut App, _, v| on_change(app, v))
        .build(cx);
    let strip = ui::strip(cx, &format!("{key}-strip")).child(field.w_full());
    match filter {
        Some(f) => strip.child(f),
        None => strip,
    }
}

fn count_line(cx: &Cx, key: &str, words: String) -> El<App> {
    let tk = Tokens::of(cx.theme());
    row()
        .key(key)
        .w_full()
        .shrink(0.0)
        .pad_xy(tk.inset, space::SM)
        .child(text::caption(cx.theme(), words).max_lines(1))
}

/// The list's body: the search over it, the list, the count under it.
fn frame(strip: Option<El<App>>, list: El<App>, count: Option<El<App>>) -> El<App> {
    col()
        .w_full()
        .h_full()
        .min_h(0.0)
        .children(strip)
        .child(col().w_full().grow(1.0).min_h(0.0).child(list))
        .children(count)
}

// ---- Functions -----------------------------------------------------------------------------

fn functions(s: &State, cx: &Cx, doc: &Doc, w: f32) -> El<App> {
    let strip = search_strip(
        cx,
        "reverse-function-search",
        cx.text("reverse.search.functions"),
        cx.text("reverse.search.name_or_address"),
        &s.function_query,
        set_function_query,
        None,
    );
    if !doc.summary.arch.disassembles() {
        return frame(
            None,
            ui::empty_state(
                cx,
                "reverse-functions-none",
                &cx.format(
                    "reverse.no_disassembly",
                    &[("machine", &doc.summary.machine)],
                ),
                Some(cx.text("reverse.no_functions_arch")),
                None,
            ),
            None,
        );
    }
    let rows = doc.functions.clone();
    if rows.is_empty() {
        let filtered = !s.function_query.trim().is_empty();
        let empty = if filtered {
            ui::empty_state(
                cx,
                "reverse-functions-none",
                cx.text("reverse.no_function_match"),
                Some(cx.text("reverse.search_by_address")),
                Some(
                    ui::button(
                        cx,
                        "reverse-functions-clear",
                        cx.text("reverse.clear_search"),
                        Kind::Quiet,
                    )
                    .on_press(|app: &mut App, _| set_function_query(app, String::new()))
                    .build(cx),
                ),
            )
        } else {
            ui::empty_state(
                cx,
                "reverse-functions-none",
                cx.text("reverse.no_functions"),
                Some(cx.text("reverse.no_functions_help")),
                None,
            )
        };
        return frame(Some(strip), empty, None);
    }
    let current = s.function.as_ref().map(|f| f.start);
    let chosen = current.and_then(|c| rows.iter().position(|f| f.addr == c));
    let ink = grid::Ink::of(cx.theme());
    let table = Rc::new(grid::Table::new(&ink, &FUNCTION_COLS).fit(w));
    let (head, row) = (head_of(cx, &FUNCTION_COLS, w), {
        let (table, rows) = (table.clone(), rows.clone());
        Rc::new(move |_: &App, _: &Cx, i: usize| {
            let f = &rows[i];
            let name = demangle(&f.name).into_owned();
            table
                .row(
                    Some(i) == chosen,
                    [
                        Some(grid::mono(&ink, name, ink.strong)),
                        Some(grid::mono(&ink, format!("0x{:x}", f.addr), ink.muted)),
                        Some(grid::figure(&ink, f.size.to_string())),
                    ],
                )
                .key(format!("reverse-function:{i}"))
                .cursor(weft::Cursor::Pointer)
                .on_press({
                    let addr = f.addr;
                    move |app: &mut App| show_function(app, addr)
                })
        }) as Row
    });
    let list = vlist(
        cx,
        VList {
            key: "reverse-functions".into(),
            row_key: "reverse-function:",
            label: cx.text("reverse.nav.functions"),
            count: rows.len(),
            columns: FUNCTION_COLS.len(),
            head,
            row,
            chosen,
            choose: choose_function,
        },
    );
    let total = doc.summary.functions;
    let words = if rows.len() == total {
        cx.plural("reverse.function_count", total as f64, &[("count", &total)])
    } else {
        cx.format(
            "reverse.functions_of",
            &[("shown", &rows.len()), ("total", &total)],
        )
    };
    frame(
        Some(strip),
        list,
        Some(count_line(cx, "reverse-functions-count", words)),
    )
}

fn choose_function(app: &mut App, at: usize) {
    let addr = app
        .reverse
        .doc
        .as_ref()
        .and_then(|d| d.functions.get(at))
        .map(|f| f.addr);
    if let Some(addr) = addr {
        show_function(app, addr);
    }
}

// ---- Sections ------------------------------------------------------------------------------

fn sections(s: &State, cx: &Cx, doc: &Doc, w: f32) -> El<App> {
    let count = section_count(doc);
    if count == 0 {
        return frame(
            None,
            ui::empty_state(
                cx,
                "reverse-sections-none",
                cx.text("reverse.no_sections"),
                Some(cx.text("reverse.no_sections_help")),
                None,
            ),
            None,
        );
    }
    let ink = grid::Ink::of(cx.theme());
    let table = Rc::new(grid::Table::new(&ink, &SECTION_COLS).fit(w));
    let head = head_of(cx, &SECTION_COLS, w);
    let row: Row = {
        let table = table.clone();
        Rc::new(move |app: &App, cx: &Cx, i: usize| {
            let Some(doc) = &app.reverse.doc else {
                return col();
            };
            let (name, segment, addr, size, offset, flags, entropy) = match section_rows(doc).get(i)
            {
                Some(SectionRow::Segment(n)) => {
                    let g = &doc.segments[n];
                    (
                        g.name.as_str(),
                        true,
                        g.addr,
                        g.size,
                        g.file_offset,
                        (g.readable, g.writable, g.executable),
                        doc.bin.segment_entropy().get(n).copied().unwrap_or(0),
                    )
                }
                Some(SectionRow::Section(n)) => {
                    let g = &doc.sections[n];
                    (
                        g.name.as_str(),
                        false,
                        g.addr,
                        g.size,
                        g.file_offset,
                        (g.readable, g.writable, g.executable),
                        doc.bin.section_entropy().get(n).copied().unwrap_or(0),
                    )
                }
                None => return col(),
            };
            let t = cx.theme();
            let ink = &ink;
            let hot = entropy >= PACKED_MILLI;
            let entropy_cell = grid::figure(ink, format!("{:.2}", f64::from(entropy) / 1000.0))
                .color(if hot { t.colors.warning } else { ink.body })
                .tooltip(cx.text(if hot {
                    "reverse.entropy_hot"
                } else {
                    "reverse.entropy_scale"
                }));
            let ink_name = if segment { ink.muted } else { ink.strong };
            let tip = cx.format(
                if segment {
                    "reverse.segment_tip"
                } else {
                    "reverse.section_tip"
                },
                &[("name", &name)],
            );
            table
                .row(
                    app.reverse.chosen_section == Some(i),
                    [
                        Some(grid::mono(ink, name, ink_name).tooltip(tip)),
                        Some(grid::mono(ink, format!("0x{addr:x}"), ink.muted)),
                        Some(
                            grid::figure(ink, super::summary::bytes_words(size)).tooltip(
                                cx.plural("reverse.byte_count", size as f64, &[("count", &size)]),
                            ),
                        ),
                        Some(entropy_cell),
                        Some(grid::mono(ink, access(flags), ink.muted)),
                        Some(grid::figure(ink, format!("0x{offset:x}"))),
                    ],
                )
                .key(format!("reverse-section:{i}"))
                .cursor(weft::Cursor::Pointer)
                .on_press(move |app: &mut App| choose_section(app, i))
        })
    };
    let list = vlist(
        cx,
        VList {
            key: "reverse-sections".into(),
            row_key: "reverse-section:",
            label: cx.text("reverse.sections_segments"),
            count,
            columns: SECTION_COLS.len(),
            head,
            row,
            chosen: s.chosen_section.filter(|&c| c < count),
            choose: choose_section,
        },
    );
    let segments = if lists_segments(doc) {
        doc.segments.len()
    } else {
        0
    };
    let words = format!(
        "{}, {}",
        cx.plural(
            "reverse.section_count",
            doc.sections.len() as f64,
            &[("count", &doc.sections.len())],
        ),
        cx.plural(
            "reverse.segment_count",
            segments as f64,
            &[("count", &segments)],
        )
    );
    frame(
        None,
        list,
        Some(count_line(cx, "reverse-sections-count", words)),
    )
}

fn access((r, w, x): (bool, bool, bool)) -> String {
    format!(
        "{}{}{}",
        if r { 'r' } else { '-' },
        if w { 'w' } else { '-' },
        if x { 'x' } else { '-' }
    )
}

// ---- Symbols -------------------------------------------------------------------------------

fn symbols(s: &State, cx: &Cx, doc: &Doc, w: f32) -> El<App> {
    let filter = ui::segmented(
        "reverse-symbol-kind",
        cx.text("reverse.which_symbols"),
        SymFilter::ALL.iter().map(|k| k.words(cx)),
    )
    .selected(SymFilter::ALL.iter().position(|k| *k == s.sym_filter))
    .on_select(|app: &mut App, _, i| {
        if let Some(&k) = SymFilter::ALL.get(i) {
            set_sym_filter(app, k);
        }
    })
    .build(cx);
    let strip = search_strip(
        cx,
        "reverse-symbol-search",
        cx.text("reverse.search.symbols"),
        cx.text("reverse.search.name_or_library"),
        &s.symbol_query,
        set_symbol_query,
        Some(filter),
    );
    let rows = doc.sym_rows.clone();
    if rows.is_empty() {
        let none = doc.symbols.is_empty();
        let empty = if none {
            ui::empty_state(
                cx,
                "reverse-symbols-none",
                cx.text("reverse.no_symbols"),
                Some(cx.text("reverse.no_symbols_help")),
                None,
            )
        } else {
            ui::empty_state(
                cx,
                "reverse-symbols-none",
                cx.text("reverse.no_symbol_match"),
                Some(cx.text("reverse.search_by_library")),
                Some(
                    ui::button(
                        cx,
                        "reverse-symbols-clear",
                        cx.text("reverse.clear_search"),
                        Kind::Quiet,
                    )
                    .on_press(|app: &mut App, _| {
                        app.reverse.sym_filter = SymFilter::All;
                        set_symbol_query(app, String::new());
                    })
                    .build(cx),
                ),
            )
        };
        return frame(Some(strip), empty, None);
    }
    let ink = grid::Ink::of(cx.theme());
    let table = Rc::new(grid::Table::new(&ink, &SYMBOL_COLS).fit(w));
    let head = head_of(cx, &SYMBOL_COLS, w);
    let row: Row = {
        let (table, rows) = (table.clone(), rows.clone());
        Rc::new(move |app: &App, cx: &Cx, i: usize| {
            let doc = app.reverse.doc.as_ref();
            let sym = doc.and_then(|d| {
                let r = *d.symbols.get(*rows.get(i)? as usize)?;
                sym_view(&d.bin, r)
            });
            let Some(sym) = sym else { return col() };
            let kind = match sym.kind {
                SymKind::Import => "reverse.sym.import",
                SymKind::Export => "reverse.sym.export",
                SymKind::Defined => "reverse.sym.defined",
            };
            let kind = cx.text(kind).to_string();
            let shown = demangle(sym.name);
            let tip = if shown == sym.name {
                sym.name.to_string()
            } else {
                format!("{shown}\n{}", sym.name)
            };
            table
                .row(
                    app.reverse.chosen_symbol == Some(i),
                    [
                        Some(grid::words(&ink, kind, ink.muted)),
                        Some(grid::mono(&ink, shown.into_owned(), ink.strong).tooltip(tip)),
                        Some(grid::words(&ink, sym.library.unwrap_or(""), ink.muted)),
                        Some(grid::mono(
                            &ink,
                            sym.addr.map(|a| format!("0x{a:x}")).unwrap_or_default(),
                            ink.muted,
                        )),
                    ],
                )
                .key(format!("reverse-symbol:{i}"))
                .cursor(weft::Cursor::Pointer)
                .on_press(move |app: &mut App| choose_symbol(app, i))
        })
    };
    let list = vlist(
        cx,
        VList {
            key: "reverse-symbols".into(),
            row_key: "reverse-symbol:",
            label: cx.text("reverse.nav.symbols"),
            count: rows.len(),
            columns: SYMBOL_COLS.len(),
            head,
            row,
            chosen: s.chosen_symbol.filter(|&c| c < rows.len()),
            choose: choose_symbol,
        },
    );
    let words = if rows.len() == doc.symbols.len() {
        cx.plural(
            "reverse.symbol_count",
            rows.len() as f64,
            &[("count", &rows.len())],
        )
    } else {
        cx.format(
            "reverse.symbols_of",
            &[("shown", &rows.len()), ("total", &doc.symbols.len())],
        )
    };
    frame(
        Some(strip),
        list,
        Some(count_line(cx, "reverse-symbols-count", words)),
    )
}

// ---- Strings -------------------------------------------------------------------------------

fn strings(s: &State, cx: &Cx, doc: &Doc, w: f32) -> El<App> {
    let enc = ui::segmented(
        "reverse-string-enc",
        cx.text("reverse.which_strings"),
        StringEnc::ALL.iter().map(|e| e.words(cx)),
    )
    .selected(StringEnc::ALL.iter().position(|e| *e == s.string_enc))
    .on_select(|app: &mut App, _, i| {
        if let Some(&e) = StringEnc::ALL.get(i) {
            set_string_enc(app, e);
        }
    })
    .build(cx);
    let strip = search_strip(
        cx,
        "reverse-string-search",
        cx.text("reverse.search.strings"),
        cx.text("reverse.search.strings"),
        &s.string_query,
        set_string_query,
        Some(enc),
    );
    let rows = doc.string_rows.clone();
    let total = doc.bin.string_table().len();
    if rows.is_empty() {
        let empty = if total == 0 {
            ui::empty_state(
                cx,
                "reverse-strings-none",
                cx.text("reverse.no_strings"),
                Some(cx.text("reverse.no_strings_help")),
                None,
            )
        } else {
            // With no search words the encoding alone left the list empty.
            let searched = !s.string_query.is_empty();
            let title = cx.text(match s.string_enc {
                _ if searched => "reverse.no_string_match",
                StringEnc::Utf16 => "reverse.no_utf16",
                StringEnc::Ascii => "reverse.no_ascii",
                StringEnc::All => "reverse.no_string_match",
            });
            ui::empty_state(
                cx,
                "reverse-strings-none",
                title,
                searched.then(|| cx.text("reverse.search_by_text")),
                Some(
                    ui::button(
                        cx,
                        "reverse-strings-clear",
                        cx.text(if searched {
                            "reverse.clear_search"
                        } else {
                            "reverse.show_encodings"
                        }),
                        Kind::Quiet,
                    )
                    .on_press(|app: &mut App, _| {
                        app.reverse.string_enc = StringEnc::All;
                        set_string_query(app, String::new());
                    })
                    .build(cx),
                ),
            )
        };
        return frame(Some(strip), empty, None);
    }
    let ink = grid::Ink::of(cx.theme());
    let table = Rc::new(grid::Table::new(&ink, &STRING_COLS).fit(w));
    let head = head_of(cx, &STRING_COLS, w);
    let row: Row = {
        let (table, rows) = (table.clone(), rows.clone());
        Rc::new(move |app: &App, _: &Cx, i: usize| {
            let doc = app.reverse.doc.as_ref();
            let st = doc.and_then(|d| Some((d, d.bin.string_table().get(*rows.get(i)? as usize)?)));
            let Some((doc, st)) = st else { return col() };
            let at = doc
                .bin
                .file_offset_of(st.addr)
                .map_or_else(|| format!("0x{:x}", st.addr), |o| format!("0x{o:x}"));
            let uses = doc.bin.reference_count(st.addr);
            table
                .row(
                    app.reverse.chosen_string == Some(i),
                    [
                        Some(grid::mono(&ink, at, ink.muted)),
                        Some(grid::mono(&ink, st.value.clone(), ink.strong)),
                        Some(grid::words(
                            &ink,
                            if st.utf16 { "UTF-16" } else { "ASCII" },
                            ink.muted,
                        )),
                        Some(grid::figure(&ink, uses.to_string())),
                    ],
                )
                .key(format!("reverse-string:{i}"))
                .cursor(weft::Cursor::Pointer)
                .on_press(move |app: &mut App| choose_string(app, i))
        })
    };
    let list = vlist(
        cx,
        VList {
            key: "reverse-strings".into(),
            row_key: "reverse-string:",
            label: cx.text("reverse.nav.strings"),
            count: rows.len(),
            columns: STRING_COLS.len(),
            head,
            row,
            chosen: s.chosen_string.filter(|&c| c < rows.len()),
            choose: choose_string,
        },
    );
    let words = if rows.len() == total {
        cx.plural("reverse.string_count", total as f64, &[("count", &total)])
    } else {
        cx.format(
            "reverse.strings_of",
            &[("shown", &rows.len()), ("total", &total)],
        )
    };
    frame(
        Some(strip),
        list,
        Some(count_line(cx, "reverse-strings-count", words)),
    )
}

/// The head of the table `cols` fitted to `w`, its titles (catalog keys) said in the language
/// in use.
fn head_of(cx: &Cx, cols: &'static [Col<'static>], w: f32) -> Head {
    let ink = grid::Ink::of(cx.theme());
    let titles: Vec<String> = cols.iter().map(|c| cx.text(c.title).to_string()).collect();
    Rc::new(move || {
        let said: Vec<Col> = cols
            .iter()
            .zip(&titles)
            .map(|(c, title)| Col { title, ..*c })
            .collect();
        grid::Table::new(&ink, &said).fit(w).head()
    })
}
