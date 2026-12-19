//! Inventory: the record of processing, a line per type of personal data at each host,
//! built from what the scan found, with the purpose, lawful basis, retention and recipient
//! the person adds; and the lineage analyzer for the data surfaces that are not traffic.

use std::cell::RefCell;
use std::rc::Rc;

use weft::kit::MenuOption;
use weft::{Cursor, Cx, El, col};

use super::model::{Annotation, Basis, InvRow, inventory, label};
use super::table::{Cache, Grid, Listing, grid, stamp};
use super::{lineage, saved_changed};
use crate::App;
use crate::panes::Pane;
use ui::grid::{self as cells, Col, Ink, Table};
use ui::{self, FadeScroll, Held, Item, Kind};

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

const COLS: [Col<'static>; 9] = [
    Col::fill("Host", 150.0),
    Col::text("Data", 148.0),
    Col::text("Seen in", 176.0).drops(3),
    Col::num("Matches", 72.0),
    Col::text("Last seen", 128.0).drops(1),
    Col::text("Purpose", 150.0).drops(4),
    Col::text("Lawful basis", 140.0).drops(2),
    Col::text("Retention", 100.0).drops(5),
    Col::text("Recipient", 120.0).drops(6),
];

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
            s.unwrap_or("Not set"),
            if s.is_some() { ink.body } else { ink.muted },
        )
    };
    let basis = note.map(|n| n.basis).filter(|&b| b != Basis::Unset);
    let cell = vec![
        Some(cells::words(&ink, r.host.clone(), ink.strong)),
        Some(cells::words(&ink, label(r.category), ink.body)),
        Some(cells::words(&ink, r.places_words(), ink.muted)),
        Some(cells::figure(&ink, r.count.to_string())),
        Some(cells::data(&ink, ui::utc_stamp(r.last_ms), ink.muted)),
        Some(text(note.map(|n| n.purpose.as_str()))),
        Some(text(basis.map(Basis::label))),
        Some(text(note.map(|n| n.retention.as_str()))),
        Some(text(note.map(|n| n.recipient.as_str()))),
    ];
    Table::new(&ink, &COLS)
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
    let head = Rc::new(move |_: &App, cx: &Cx| {
        Table::new(&Ink::under_strip(cx.theme(), ui::Surface::Island), &COLS)
            .fit(width)
            .head()
    });
    let body = grid(
        cx,
        Grid {
            key: "privacy-inv-grid",
            row_key: "privacy-inv-row-",
            label: "Records of processing",
            listing: list,
            columns: COLS.len(),
            head,
            row: Rc::new(move |a, c, r| row_of(a, c, width, &rows_for_row, r)),
            chosen,
            choose,
        },
    );
    let hosts = held
        .iter()
        .map(|r| r.host.as_str())
        .collect::<std::collections::BTreeSet<_>>()
        .len();
    let count = format!(
        "{} on {}",
        ui::count_label(held.len(), "record", "records"),
        ui::count_label(hosts, "host", "hosts"),
    );
    let strip = ui::part::title_strip(
        cx.theme(),
        "privacy-inv-strip",
        Some("Records of processing"),
        Some(&count),
        None,
        [],
    );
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
    let size = ui::Size::of(width);
    let note = note_of(app, r).cloned().unwrap_or_default();
    let key = r.note_key();
    let text_field =
        |id: &'static str, label: &str, value: String, set: fn(&mut Annotation, String)| {
            let key = key.clone();
            ui::field(cx, id, label, value)
                .on_change(move |app: &mut App, _, v| edit(app, &key, |n| set(n, v)))
                .build(cx)
                .w_full()
                .max_w(360.0)
        };
    let bases: Vec<&str> = Basis::ALL.iter().map(|b| b.label()).collect();
    let basis_key = key.clone();
    let basis = ui::select("privacy-inv-basis", "Lawful basis")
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
        .child(ui::form::fact(t, "Host", r.host.clone()))
        .child(ui::form::fact(t, "Data", label(r.category).to_string()))
        .child(ui::form::fact(t, "Seen in", r.places_words()))
        .child(ui::form::fact(
            t,
            "Seen",
            format!(
                "{} matches on {}, {} to {}",
                r.count,
                ui::count_label(r.paths, "path", "paths"),
                ui::utc_stamp(r.first_ms),
                ui::utc_stamp(r.last_ms)
            ),
        ));
    let form = ui::form::section(
        cx,
        "privacy-inv-form",
        "Record of processing",
        Some("What the scan cannot know. It goes into the records export."),
        [
            ui::form::row(
                cx,
                "privacy-inv-purpose-row",
                size,
                "Purpose",
                "Why this data is processed.",
                text_field(
                    "privacy-inv-purpose",
                    "Purpose",
                    note.purpose.clone(),
                    |n, v| n.purpose = v,
                ),
            ),
            ui::form::inline(
                cx,
                "privacy-inv-basis-row",
                "Lawful basis",
                "GDPR Article 6.",
                basis,
            ),
            ui::form::row(
                cx,
                "privacy-inv-retention-row",
                size,
                "Retention",
                "How long it is kept.",
                text_field(
                    "privacy-inv-retention",
                    "Retention",
                    note.retention.clone(),
                    |n, v| n.retention = v,
                ),
            ),
            ui::form::row(
                cx,
                "privacy-inv-recipient-row",
                size,
                "Recipient",
                "Who receives it.",
                text_field(
                    "privacy-inv-recipient",
                    "Recipient",
                    note.recipient.clone(),
                    |n, v| n.recipient = v,
                ),
            ),
        ],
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
        Some(&format!("{} at {}", label(r.category), r.host)),
        None,
        None,
        [],
    );
    ui::part("privacy-inv-detail")
        .bar(strip)
        .body([body])
        .build(t)
}

/// The Records / Lineage switch.
fn switch(cx: &Cx, current: View) -> Item<App> {
    let labels = ["Records", "Lineage"];
    let w =
        ui::control_w(cx.theme(), labels[0], false) + ui::control_w(cx.theme(), labels[1], false);
    let seg = ui::segmented("privacy-inv-view", "What to show", labels)
        .selected(Some(usize::from(current == View::Lineage)))
        .on_select(|app: &mut App, _, i| {
            app.privacy.inventory.view = if i == 1 { View::Lineage } else { View::Records };
        })
        .build(cx);
    Item::new(seg, w + 8.0)
}

pub(super) fn view(app: &App, cx: &Cx) -> El<App> {
    match app.privacy.inventory.view {
        View::Records => records(app, cx),
        View::Lineage => lineage::view(app, cx, switch(cx, View::Lineage)),
    }
}

fn records(app: &App, cx: &Cx) -> El<App> {
    let st = &app.privacy;
    let width = app.pane_width(cx, Pane::Privacy);
    let held = rows(app);
    let mut bar = ui::toolbar("privacy-inv-bar", width).start(switch(cx, View::Records));
    bar = bar.more(
        MenuOption::new("Scan traffic for more")
            .on_press(|app: &mut App, _| app.privacy.tab = super::Tab::Traffic),
    );
    let mut out = col()
        .key("privacy-inv-root")
        .w_full()
        .h_full()
        .child(bar.build(app, cx));
    if st.demo {
        out = out.child(super::demo_banner(cx));
    }
    if held.is_empty() {
        let action = ui::button_row("privacy-inv-actions")
            .button(
                "privacy-inv-scan",
                "Go to PII in traffic",
                Kind::Primary,
                |b| b.on_press(|app: &mut App, _| app.privacy.tab = super::Tab::Traffic),
            )
            .button("privacy-demo-load", "Load demo data", Kind::Ghost, |b| {
                b.on_press(|app: &mut App, _| super::load_demo(app))
            })
            .build(cx);
        return out.child(ui::empty_state(
            cx,
            "privacy-inv-empty",
            "No personal data recorded yet",
            Some("The records of processing are built from what a scan of your traffic finds: one line per type of personal data at each host. Scan first, then add the purpose and lawful basis here."),
            Some(action),
        ));
    }
    let table = table(app, cx, width, &held);
    let chosen = chosen_at(app, &held).and_then(|at| held.get(at));
    let body = match chosen {
        Some(r) => ui::split(
            "privacy-inv-split",
            "Resize the records and the form",
            &st.inventory.split,
            (width, app.below_toolbar(cx, Pane::Privacy)),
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
