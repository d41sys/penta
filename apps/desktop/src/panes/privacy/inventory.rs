//! Inventory: the record of processing, a line per type of personal data at each host,
//! built from what the scan found, with the purpose, lawful basis, retention and recipient
//! the person adds; and the lineage analyzer for the data surfaces that are not traffic.

use std::cell::RefCell;
use std::rc::Rc;
use ui::form::Width;

use weft::kit::MenuOption;
use weft::{Cursor, Cx, El, col};

use super::model::{Annotation, Basis, InvRow, inventory, label_key, place_key};
use super::table::{Cache, Grid, Listing, grid, stamp};
use super::{lineage, saved_changed};
use crate::App;
use crate::panes::Pane;
use ui::grid::{self as cells, Col, Ink, Table};
use ui::{self, FadeScroll, Held, Kind};

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(super) enum View {
    #[default]
    Records,
    Lineage,
}

/// The records, with what they were made from.
type Memo = (u64, Rc<Held<Vec<InvRow>>>);

#[derive(Default)]
pub(super) struct State {
    pub(super) view: View,
    /// The note key of the chosen record.
    chosen: Option<String>,
    basis_open: bool,
    split: ui::SplitState,
    rows: RefCell<Option<Memo>>,
    cache: Cache,
}

impl State {
    pub(super) fn reset_choice(&mut self) {
        self.chosen = None;
        self.basis_open = false;
    }
}

fn cols<'a>(cx: &'a Cx) -> [Col<'a>; 9] {
    [
        Col::fill(cx.text("ui.host"), 150.0),
        Col::text(cx.text("privacy.inv.data"), 148.0),
        Col::text(cx.text("privacy.inv.seen_in"), 176.0).drops(3),
        Col::num(cx.text("privacy.inv.col_matches"), 72.0),
        Col::text(cx.text("privacy.last_seen"), 148.0).drops(1),
        Col::text(cx.text("privacy.inv.purpose"), 150.0).drops(4),
        Col::text(cx.text("privacy.lawful_basis"), 140.0).drops(2),
        Col::text(cx.text("privacy.inv.retention"), 100.0).drops(5),
        Col::text(cx.text("privacy.inv.recipient"), 120.0).drops(6),
    ]
}

/// Where a record was seen, as words on screen.
fn places(cx: &Cx, r: &InvRow) -> String {
    let words: Vec<&str> = r
        .places
        .iter()
        .map(|&(dir, part)| cx.text(place_key(dir, part)))
        .collect();
    words.join(", ")
}

/// The records, made again only when the scan or the rules change.
pub(super) fn rows(app: &App) -> Rc<Held<Vec<InvRow>>> {
    let st = &app.privacy;
    let at = stamp((st.traffic.results.rev, st.saved_rev));
    if let Some((held, rows)) = &*st.inventory.rows.borrow()
        && *held == at
    {
        return Rc::clone(rows);
    }
    let built = Held::new(inventory(
        st.traffic
            .results
            .groups
            .iter()
            .filter(|g| st.saved.enabled(g.category) && !st.saved.ignored(g)),
    ));
    *st.inventory.rows.borrow_mut() = Some((at, Rc::clone(&built)));
    built
}

fn listing(app: &App, rows: &Held<Vec<InvRow>>) -> Rc<Held<Listing>> {
    let st = &app.privacy;
    let at = stamp((st.traffic.results.rev, st.saved_rev));
    st.inventory.cache.get(at, || Listing {
        rows: (0..rows.len()).collect(),
    })
}

fn choose(app: &mut App, at: usize) {
    let key = rows(app).get(at).map(InvRow::note_key);
    app.privacy.inventory.chosen = key;
    app.privacy.inventory.basis_open = false;
}

fn chosen_at(app: &App, rows: &[InvRow]) -> Option<usize> {
    let key = app.privacy.inventory.chosen.as_deref()?;
    rows.iter().position(|r| r.note_key() == key)
}

fn note_of<'a>(app: &'a App, r: &InvRow) -> Option<&'a Annotation> {
    app.privacy.saved.notes.get(&r.note_key())
}

fn row_of(app: &App, cx: &Cx, width: f32, rows: &[InvRow], at: usize) -> El<App> {
    let ink = Ink::of(cx.theme());
    let Some(r) = rows.get(at) else {
        return col();
    };
    let note = note_of(app, r);
    let text = |s: Option<&str>| {
        let s = s.filter(|s| !s.is_empty());
        cells::words(
            &ink,
            s.unwrap_or_else(|| cx.text("privacy.not_set")),
            if s.is_some() { ink.body } else { ink.muted },
        )
    };
    let basis = note.map(|n| n.basis).filter(|&b| b != Basis::Unset);
    let cell = vec![
        Some(cells::words(&ink, r.host.clone(), ink.strong)),
        Some(cells::words(&ink, cx.text(label_key(r.category)), ink.body)),
        Some(cells::words(&ink, places(cx, r), ink.muted)),
        Some(cells::figure(&ink, r.count.to_string())),
        Some(cells::data(&ink, ui::utc_stamp(r.last_ms), ink.muted)),
        Some(text(note.map(|n| n.purpose.as_str()))),
        Some(text(basis.map(|b| cx.text(b.key())))),
        Some(text(note.map(|n| n.retention.as_str()))),
        Some(text(note.map(|n| n.recipient.as_str()))),
    ];
    Table::new(&ink, &cols(cx))
        .fit(width)
        .row(
            app.privacy.inventory.chosen.as_deref() == Some(&r.note_key()),
            cell,
        )
        .key(format!("privacy-inv-row-{at}"))
        .cursor(Cursor::Pointer)
        .on_press(move |app: &mut App| choose(app, at))
}

fn table(app: &App, cx: &Cx, width: f32, held: &Rc<Held<Vec<InvRow>>>) -> El<App> {
    let list = listing(app, held);
    let (rows_for_row, chosen) = (Rc::clone(held), chosen_at(app, held));
    let hosts = held
        .iter()
        .map(|r| r.host.as_str())
        .collect::<std::collections::BTreeSet<_>>()
        .len();
    let count = cx.format(
        "privacy.inv.records_on_hosts",
        &[
            ("records", &record_count(cx, held.len())),
            (
                "hosts",
                &cx.plural("privacy.hosts", hosts as f64, &[("count", &hosts)]),
            ),
        ],
    );
    let columns = cols(cx);
    let body = grid(
        cx,
        Grid {
            key: "privacy-inv-grid",
            row_key: "privacy-inv-row-",
            label: cx.text("privacy.inv.list"),
            listing: list,
            columns: columns.len(),
            row: Rc::new(move |a, c, r| row_of(a, c, width, &rows_for_row, r)),
            chosen,
            choose,
            note: count,
        },
    );
    let strip = Table::new(&Ink::under_strip(cx.theme(), ui::Surface::Island), &columns)
        .fit(width)
        .strip(cx.theme(), "privacy-inv-strip");
    ui::part("privacy-inv")
        .bar(strip)
        .body([body])
        .build(cx.theme())
}

/// Edits the annotation of the record `key`; an annotation with nothing in it is dropped.
fn edit(app: &mut App, key: &str, f: impl FnOnce(&mut Annotation)) {
    let notes = &mut app.privacy.saved.notes;
    let mut note = notes.get(key).cloned().unwrap_or_default();
    f(&mut note);
    if note.is_empty() {
        notes.remove(key);
    } else {
        notes.insert(key.to_string(), note);
    }
    saved_changed(app);
}

fn annotate(app: &App, cx: &Cx, width: f32, r: &InvRow) -> El<App> {
    let t = cx.theme();
    let note = note_of(app, r).cloned().unwrap_or_default();
    let key = r.note_key();
    let text_field =
        |id: &'static str, label: &str, value: String, set: fn(&mut Annotation, String)| {
            let key = key.clone();
            ui::field(cx, id, label, value)
                .on_change(move |app: &mut App, _, v| edit(app, &key, |n| set(n, v)))
                .build(cx)
                .w_full()
        };
    let bases: Vec<&str> = Basis::ALL.iter().map(|b| cx.text(b.key())).collect();
    let basis_key = key.clone();
    let basis = ui::select("privacy-inv-basis", cx.text("privacy.lawful_basis"))
        .options(bases)
        .selected(Basis::ALL.iter().position(|&b| b == note.basis))
        .open(app.privacy.inventory.basis_open)
        .on_open(|app: &mut App, open| app.privacy.inventory.basis_open = open)
        .on_choose(move |app: &mut App, i| {
            app.privacy.inventory.basis_open = false;
            if let Some(&b) = Basis::ALL.get(i) {
                edit(app, &basis_key, |n| n.basis = b);
            }
        })
        .max_w(260.0)
        .build(cx);
    let facts = col()
        .key("privacy-inv-facts")
        .w_full()
        .gap(ui::space::XS)
        .child(ui::form::fact(t, cx.text("ui.host"), r.host.clone()))
        .child(ui::form::fact(
            t,
            cx.text("privacy.inv.data"),
            cx.text(label_key(r.category)).to_string(),
        ))
        .child(ui::form::fact(
            t,
            cx.text("privacy.inv.seen_in"),
            places(cx, r),
        ))
        .child(ui::form::fact(
            t,
            cx.text("privacy.seen"),
            cx.format(
                "privacy.inv.seen_fact",
                &[
                    ("count", &r.count),
                    (
                        "paths",
                        &cx.plural("privacy.paths", r.paths as f64, &[("count", &r.paths)]),
                    ),
                    ("first", &ui::utc_stamp(r.first_ms)),
                    ("last", &ui::utc_stamp(r.last_ms)),
                ],
            ),
        ));
    let cell = |key: &str, label: &str, help: &str, control: El<App>| {
        ui::form::helped(cx, key, label, help, control)
    };
    let cells = vec![
        (
            Width::Full,
            cell(
                "privacy-inv-purpose-row",
                cx.text("privacy.inv.purpose"),
                cx.text("privacy.inv.purpose_help"),
                text_field(
                    "privacy-inv-purpose",
                    cx.text("privacy.inv.purpose"),
                    note.purpose.clone(),
                    |n, v| n.purpose = v,
                ),
            ),
        ),
        (
            Width::Medium,
            cell(
                "privacy-inv-basis-row",
                cx.text("privacy.lawful_basis"),
                cx.text("privacy.inv.basis_help"),
                basis,
            ),
        ),
        (
            Width::Medium,
            cell(
                "privacy-inv-retention-row",
                cx.text("privacy.inv.retention"),
                cx.text("privacy.inv.retention_help"),
                text_field(
                    "privacy-inv-retention",
                    cx.text("privacy.inv.retention"),
                    note.retention.clone(),
                    |n, v| n.retention = v,
                ),
            ),
        ),
        (
            Width::Full,
            cell(
                "privacy-inv-recipient-row",
                cx.text("privacy.inv.recipient"),
                cx.text("privacy.inv.recipient_help"),
                text_field(
                    "privacy-inv-recipient",
                    cx.text("privacy.inv.recipient"),
                    note.recipient.clone(),
                    |n, v| n.recipient = v,
                ),
            ),
        ),
    ];
    let inset = ui::Tokens::of(t).inset;
    let form = ui::form::group(
        cx,
        "privacy-inv-form",
        cx.text("privacy.inv.form_title"),
        Some(ui::info(
            cx,
            "privacy-inv-form-help",
            cx.text("privacy.inv.form_help"),
        )),
        [ui::form::grid(
            cx,
            (width - 2.0 * inset).min(ui::form::COLUMN_W) - 2.0 * inset,
            cells,
        )],
    );
    let body = col()
        .w_full()
        .grow(1.0)
        .h(0.0)
        .pad_xy(ui::Tokens::of(t).inset, ui::Tokens::of(t).block)
        .fade_scroll_y(cx, "privacy-inv-detail-scroll", ui::Surface::Island)
        .child(ui::form::column(
            "privacy-inv-column",
            ui::form::sections("privacy-inv-sections", [facts, form]),
        ));
    let strip = ui::part::title_strip(
        t,
        "privacy-inv-detail-strip",
        Some(&cx.format(
            "privacy.inv.at",
            &[("what", &cx.text(label_key(r.category))), ("host", &r.host)],
        )),
        None,
        None,
        [],
    );
    ui::part("privacy-inv-detail")
        .bar(strip)
        .body([body])
        .build(t)
}

/// The header's tools: the Records / Lineage switch, then the chosen view's own.
pub(super) fn header_tools(
    app: &App,
    cx: &Cx,
    tools: ui::HeaderTools<App>,
) -> ui::HeaderTools<App> {
    let view = app.privacy.inventory.view;
    let (switch, w) = super::view_switch(
        app,
        cx,
        "privacy-inv-view",
        [cx.text("privacy.records"), cx.text("privacy.inv.lineage")],
        view == View::Lineage,
        |app, lineage| {
            app.privacy.inventory.view = if lineage {
                View::Lineage
            } else {
                View::Records
            };
        },
    );
    let tools = tools.control(switch, w);
    match view {
        View::Records => {
            let n = rows(app).len();
            let tools = tools.more(
                MenuOption::new(cx.text("privacy.inv.scan_more"))
                    .on_press(|app: &mut App, _| app.privacy.tab = super::Tab::Traffic),
            );
            if n > 0 {
                tools.count(record_count(cx, n))
            } else {
                tools
            }
        }
        View::Lineage => lineage::header_tools(app, cx, tools),
    }
}

fn record_count(cx: &Cx, n: usize) -> String {
    cx.plural("privacy.record_count", n as f64, &[("count", &n)])
}

pub(super) fn view(app: &App, cx: &Cx) -> El<App> {
    match app.privacy.inventory.view {
        View::Records => records(app, cx),
        View::Lineage => lineage::view(app, cx),
    }
}

fn records(app: &App, cx: &Cx) -> El<App> {
    let st = &app.privacy;
    let width = app.pane_width(cx, Pane::Privacy);
    let held = rows(app);
    let mut out = col().key("privacy-inv-root").w_full().h_full();
    if st.demo {
        out = out.child(super::demo_line(cx));
    }
    if held.is_empty() {
        let action = ui::button_row("privacy-inv-actions")
            .button(
                "privacy-inv-scan",
                cx.text("privacy.inv.go_to_traffic"),
                Kind::Primary,
                |b| b.on_press(|app: &mut App, _| app.privacy.tab = super::Tab::Traffic),
            )
            .button(
                "privacy-demo-load",
                cx.text("privacy.load_demo"),
                Kind::Ghost,
                |b| b.on_press(|app: &mut App, _| super::load_demo(app)),
            )
            .build(cx);
        return out.child(ui::empty_state(
            cx,
            "privacy-inv-empty",
            cx.text("privacy.inv.empty_title"),
            Some(cx.text("privacy.inv.empty_body")),
            Some(action),
        ));
    }
    let table = table(app, cx, width, &held);
    let chosen = chosen_at(app, &held).and_then(|at| held.get(at));
    let body = match chosen {
        Some(r) => ui::split(
            "privacy-inv-split",
            cx.text("privacy.inv.resize"),
            &st.inventory.split,
            (width, app.body_box(cx, Pane::Privacy).1),
        )
        .over(0.5)
        .build(cx, table, annotate(app, cx, width, r), |s| {
            &mut s.privacy.inventory.split
        })
        .w_full()
        .grow(1.0)
        .h(0.0),
        None => table.w_full().grow(1.0).h(0.0),
    };
    out.child(body)
}
