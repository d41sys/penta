//! Inventory: the cryptography this workspace has seen, one row per algorithm, protocol,
//! certificate or cookie at each source, with a flag where it is weak, and the CycloneDX 1.6
//! CBOM that lists it.
//!
//! Sources: the newest TLS assessment of each target, the algorithms and cookie flags in
//! captured traffic (the newest [`MAX_EXCHANGES`] exchanges; bodies of the newest
//! [`MAX_BODY_EXCHANGES`]), and code review findings about cryptography. The rows are built
//! off the UI thread each time the tab is opened or refreshed.

use std::rc::Rc;

use proxy::TlsAssessment;
use weft::kit::{MenuOption, Tone};
use weft::{Cursor, Cx, El, col, row};
use workflow::crypto_inventory::{
    AssetSource, Collected, CryptoAsset, build_cbom, collect, validate_cbom,
};

use super::table::{Grid, grid};
use crate::App;
use crate::panes::Pane;
use ui::grid::{Col, Ink, Table};
use ui::tool::tone_ink;
use ui::{self, FadeScroll, Held, Kind, grid as cells, space};

/// Newest exchanges read for their headers.
pub(super) const MAX_EXCHANGES: usize = 5_000;
/// Newest exchanges read for their bodies too.
pub(super) const MAX_BODY_EXCHANGES: usize = 1_000;

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(super) enum Show {
    #[default]
    All,
    Weak,
}

/// One row: an asset and how often the same fact was seen from the same source.
pub(super) type Row = (CryptoAsset, u32);

pub(super) type Built = Collected;

#[derive(Default)]
pub(super) struct State {
    /// The rows are demo data: not from this workspace, not exported.
    pub(super) demo: bool,
    pub(super) built: Option<Rc<Held<Built>>>,
    /// Rows of the current listing, as places in `built`.
    pub(super) shown: Option<Rc<Held<Vec<usize>>>>,
    pub(super) show: Show,
    pub(super) busy: bool,
    /// Counts builds so a result older than the newest is dropped.
    pub(super) generation: u64,
    pub(super) error: Option<String>,
    pub(super) chosen: Option<usize>,
    pub(super) split: ui::SplitState,
}

impl State {
    pub(super) fn rows(&self) -> &[Row] {
        self.built.as_ref().map_or(&[], |b| b.rows.as_slice())
    }
}

/// The sources changed: make the rows again when the tab is on show.
pub(super) fn stale(app: &mut App) {
    if app.blue_crypto.tab == super::Tab::Inventory {
        refresh(app);
    }
}

/// Makes the rows again, off the UI thread.
pub(super) fn refresh(app: &mut App) {
    let Some(host) = app.host.clone() else {
        return;
    };
    let tls_all: Vec<TlsAssessment> = app.blue_crypto.tls.stored_assessments().to_vec();
    let st = &mut app.blue_crypto.inventory;
    st.busy = true;
    st.error = None;
    st.generation += 1;
    let generation = st.generation;
    app.spawn(
        async move {
            tokio::task::spawn_blocking(move || {
                collect(
                    &host.store,
                    &host.blobs,
                    &tls_all,
                    MAX_EXCHANGES,
                    MAX_BODY_EXCHANGES,
                )
            })
            .await
            .map_err(|e| e.to_string())?
        },
        move |app, _, result| {
            let st = &mut app.blue_crypto.inventory;
            if st.generation != generation {
                return;
            }
            st.busy = false;
            match result {
                Ok(built) => {
                    st.demo = false;
                    st.built = Some(Held::new(built));
                    st.relist();
                    st.chosen = None;
                }
                Err(e) => st.error = Some(e),
            }
        },
    );
}

impl State {
    /// Lists the rows the filter lets through; called when the rows or the filter change.
    fn relist(&mut self) {
        self.shown = self.built.as_ref().map(|b| {
            Held::new(
                b.rows
                    .iter()
                    .enumerate()
                    .filter(|(_, r)| self.show == Show::All || r.0.weak.is_some())
                    .map(|(i, _)| i)
                    .collect(),
            )
        });
    }
}

/// Lists the cryptography of a made-up TLS assessment so the table can be seen before the
/// workspace has any. Held in memory; the CBOM cannot be saved from it.
fn load_demo(app: &mut App) {
    let demo = super::samples::demo_tls_assessment(crate::host::now_ms());
    let rows =
        workflow::crypto_inventory::dedupe(workflow::crypto_inventory::assets_from_tls(&demo));
    let st = &mut app.blue_crypto.inventory;
    st.demo = true;
    st.generation += 1;
    st.busy = false;
    st.error = None;
    st.built = Some(Held::new(Built { rows, exchanges: 0 }));
    st.relist();
    st.chosen = None;
}

/// Chooses the row at place `at` of the listing.
fn choose_at(app: &mut App, at: usize) {
    let place = app
        .blue_crypto
        .inventory
        .shown
        .as_ref()
        .and_then(|s| s.get(at))
        .copied();
    app.blue_crypto.inventory.chosen = place.or(app.blue_crypto.inventory.chosen);
}

const COLS: [Col<'static>; 6] = [
    Col::text("Kind", 88.0),
    Col::fill("Name", 120.0),
    Col::fill("Source", 150.0).drops(1),
    Col::fill("Where", 180.0).drops(3),
    Col::num("Seen", 52.0).drops(2),
    Col::fill("Weak", 110.0),
];

fn row_of(app: &App, cx: &Cx, width: f32, at: usize) -> El<App> {
    let ink = Ink::of(cx.theme());
    let st = &app.blue_crypto.inventory;
    let Some(place) = st.shown.as_ref().and_then(|s| s.get(at)).copied() else {
        return col();
    };
    let Some((a, n)) = st.rows().get(place) else {
        return col();
    };
    let weak = a.weak.as_deref().map_or_else(
        || cells::words(&ink, "", ink.muted),
        |w| cells::words(&ink, w, tone_ink(cx.theme(), Tone::Danger)),
    );
    Table::new(&ink, &COLS)
        .fit(width)
        .row(
            st.chosen == Some(place),
            [
                Some(cells::words(&ink, a.kind.label(), ink.muted)),
                Some(cells::words(&ink, a.name.clone(), ink.strong)),
                Some(cells::words(&ink, a.source.label(), ink.body)),
                Some(cells::words(&ink, a.detail.clone(), ink.muted)),
                Some(cells::figure(&ink, n.to_string())),
                Some(weak),
            ],
        )
        .key(format!("blue-crypto-inv-row-{at}"))
        .cursor(Cursor::Pointer)
        .on_press(move |app: &mut App| choose_at(app, at))
}

fn table(app: &App, cx: &Cx, width: f32, built: &Rc<Held<Built>>) -> El<App> {
    let t = cx.theme();
    let st = &app.blue_crypto.inventory;
    let count = st.shown.as_ref().map_or(0, |s| s.len());
    let strip = Table::new(&Ink::of(t), &COLS)
        .fit(width)
        .strip(t, "blue-crypto-inv-strip");
    let chosen = st.chosen.and_then(|c| {
        st.shown
            .as_ref()
            .and_then(|s| s.iter().position(|&p| p == c))
    });
    let body = grid(
        cx,
        Grid {
            key: "blue-crypto-inv-grid",
            row_key: "blue-crypto-inv-row-",
            label: "Cryptographic assets",
            count,
            columns: COLS.len(),
            head: None,
            row: Rc::new(move |a, c, r| row_of(a, c, width, r)),
            chosen,
            choose: Some(choose_at),
        },
    );
    let weak = built.rows.iter().filter(|r| r.0.weak.is_some()).count();
    let words = format!(
        "{}, {} weak, from {}",
        ui::count_label(built.rows.len(), "asset", "assets"),
        weak,
        ui::count_label(built.exchanges, "exchange", "exchanges"),
    );
    ui::part("blue-crypto-inv")
        .bar(strip)
        .body([
            if count == 0 {
                ui::empty_state(
                    cx,
                    "blue-crypto-inv-none",
                    "No weak assets",
                    Some("Show all to see what was found."),
                    None,
                )
            } else {
                body
            },
            ui::grid::note(cx, words),
        ])
        .build(t)
}

fn detail_part(app: &App, cx: &Cx, built: &Built) -> El<App> {
    let t = cx.theme();
    let st = &app.blue_crypto.inventory;
    let Some((a, n)) = st.chosen.and_then(|c| built.rows.get(c)) else {
        return ui::part("blue-crypto-inv-detail")
            .title("Detail")
            .body([ui::empty_state(
                cx,
                "blue-crypto-inv-detail-empty",
                "Choose a row",
                None,
                None,
            )])
            .build(t);
    };
    // The asset's name leads, with its kind and whether it is weak; the facts follow it.
    let mut lead = vec![
        ui::tag(cx, a.kind.label().to_string(), Tone::Neutral),
        ui::text::body_strong(t, a.name.clone())
            .max_lines(1)
            .min_w(0.0)
            .tooltip(a.name.clone()),
    ];
    if a.weak.is_some() {
        lead.push(ui::tag(cx, "Weak", Tone::Danger));
    }
    let actions = match a.source {
        AssetSource::Traffic { traffic_id, .. } => vec![
            ui::button(cx, "blue-crypto-inv-open", "Open exchange", Kind::Quiet)
                .on_press(move |app: &mut App, act| open_exchange(app, act, traffic_id))
                .build(cx),
        ],
        _ => Vec::new(),
    };
    let mut facts = col()
        .key("blue-crypto-inv-facts")
        .w_full()
        .gap(space::XS)
        .child(ui::form::fact(t, "Source", a.source.label()))
        .child(ui::form::fact(t, "Where", a.detail.clone()))
        .child(ui::form::fact(
            t,
            "Seen",
            ui::count_label(*n as usize, "time", "times"),
        ));
    for (k, v) in &a.props {
        facts = facts.child(ui::form::fact(t, k, v.clone()));
    }
    if let Some(w) = &a.weak {
        facts = facts.child(ui::form::fact(t, "Weak", w.clone()));
    }
    let body = col()
        .w_full()
        .grow(1.0)
        .h(0.0)
        .fade_scroll_y(cx, "blue-crypto-inv-detail-scroll", ui::Surface::Island)
        .child(
            ui::strip(cx, "blue-crypto-inv-chosen")
                .gap(space::SM)
                .child(ui::strip_head(cx, lead, actions))
                .child(facts),
        );
    ui::part("blue-crypto-inv-detail")
        .title("Detail")
        .body([body])
        .build(t)
}

/// Opens exchange `id` in History.
pub(super) fn open_exchange(app: &mut App, act: &mut weft::Act, id: i64) {
    app.open_pane(act, Pane::History);
    crate::panes::history::apply_expression(app, &format!("id = {id}"));
}

// ---- CBOM ---------------------------------------------------------------------------------

/// The CBOM of every row, as pretty JSON, and whether it passes [`validate_cbom`].
pub(super) fn cbom_json(rows: &[Row]) -> Result<String, String> {
    let assets: Vec<CryptoAsset> = rows.iter().map(|r| r.0.clone()).collect();
    let cbom = build_cbom(&assets, crate::host::now_ms() / 1000);
    validate_cbom(&cbom).map_err(|e| format!("The CBOM did not validate: {}", e.join("; ")))?;
    serde_json::to_string_pretty(&cbom).map_err(|e| e.to_string())
}

fn copy_cbom(app: &mut App, act: &mut weft::Act) {
    match cbom_json(app.blue_crypto.inventory.rows()) {
        Ok(json) => {
            act.copy(json);
            app.toast(Tone::Success, "Copied the CycloneDX 1.6 CBOM.");
        }
        Err(e) => app.toast(Tone::Danger, e),
    }
}

fn save_cbom(app: &mut App) {
    let Some(host) = app.host.clone() else {
        return;
    };
    let json = match cbom_json(app.blue_crypto.inventory.rows()) {
        Ok(j) => j,
        Err(e) => {
            app.toast(Tone::Danger, e);
            return;
        }
    };
    let name = format!("cbom-{}.json", crate::host::now_ms());
    app.spawn(
        host.findings_save_report(name, json),
        |app, _, result| match result {
            Ok(path) => app.toast(Tone::Success, format!("Saved the CBOM to {path}")),
            Err(e) => app.toast(Tone::Danger, format!("Save failed: {e}")),
        },
    );
}

// ---- View ---------------------------------------------------------------------------------

/// Which assets to list, and the CBOM's actions.
pub(super) fn header_tools(
    app: &App,
    cx: &Cx,
    mut tools: ui::HeaderTools<App>,
) -> ui::HeaderTools<App> {
    let t = cx.theme();
    let st = &app.blue_crypto.inventory;
    tools = tools.more(MenuOption::new("Refresh").on_press(|app: &mut App, _| refresh(app)));
    if st.rows().is_empty() {
        return tools;
    }
    let labels = ["All", "Weak only"];
    let seg = ui::segmented("blue-crypto-inv-show", "Which assets to list", labels)
        .selected(Some(usize::from(st.show == Show::Weak)))
        .on_select(|app: &mut App, _, i| {
            let st = &mut app.blue_crypto.inventory;
            st.show = if i == 1 { Show::Weak } else { Show::All };
            st.relist();
            st.chosen = None;
        })
        .chrome()
        .build(cx);
    let seg_w = ui::control_w(t, labels[0], false) + ui::control_w(t, labels[1], false) + 8.0;
    tools
        .control(seg, seg_w)
        .more(MenuOption::new("Copy CBOM").on_press(|app: &mut App, act| copy_cbom(app, act)))
        .primary(
            "blue-crypto-inv-save",
            if st.busy { "Reading" } else { "Save CBOM" },
            None,
            st.busy || st.demo,
            |app, _| save_cbom(app),
        )
}

pub(super) fn view(app: &App, cx: &Cx) -> El<App> {
    let st = &app.blue_crypto.inventory;
    let width = app.pane_width(cx, Pane::BlueCrypto);
    let mut out = col().key("blue-crypto-inv-root").w_full().h_full();
    if let Some(e) = &st.error {
        out = out.child(ui::error_line(
            cx,
            "blue-crypto-inv-error",
            e.clone(),
            |s: &mut App, _| refresh(s),
        ));
    }
    let Some(built) = st.built.clone() else {
        return out.child(if st.busy {
            ui::loading_state(cx, "blue-crypto-inv-loading", "Reading the workspace")
        } else {
            ui::empty_state(
                cx,
                "blue-crypto-inv-empty",
                "No cryptography seen yet",
                Some("The inventory is built from TLS assessments, captured traffic and code review findings. Assess a server in the TLS tab or capture some traffic."),
                Some(
                    row()
                        .gap(space::SM)
                        .child(
                            ui::button(cx, "blue-crypto-inv-read", "Read the workspace", Kind::Primary)
                                .on_press(|app: &mut App, _| refresh(app))
                                .build(cx),
                        )
                        .child(
                            ui::button(cx, "blue-crypto-inv-demo", "Load demo data", Kind::Quiet)
                                .on_press(|app: &mut App, _| load_demo(app))
                                .build(cx),
                        ),
                ),
            )
        });
    };
    if built.rows.is_empty() {
        return out.child(ui::empty_state(
            cx,
            "blue-crypto-inv-none",
            "No cryptography seen yet",
            Some("Nothing in the TLS assessments, the newest captured exchanges or the code review findings names an algorithm, certificate or cookie. Assess a server in the TLS tab, or capture traffic."),
            Some(
                ui::button(cx, "blue-crypto-inv-demo", "Load demo data", Kind::Quiet)
                    .on_press(|app: &mut App, _| load_demo(app))
                    .build(cx),
            ),
        ));
    }
    out.child(inventory_body(app, cx, width, &built))
}

fn inventory_body(app: &App, cx: &Cx, width: f32, built: &Rc<Held<Built>>) -> El<App> {
    let st = &app.blue_crypto.inventory;
    let span = (width, app.body_box(cx, Pane::BlueCrypto).1);
    let split = ui::split(
        "blue-crypto-inv-split",
        "Resize the assets and the detail",
        &st.split,
        span,
    )
    .master(ui::Size::of(width));
    let lay = split.layout();
    let table = table(app, cx, lay.first.0, built);
    let detail = detail_part(app, cx, built);
    split
        .build(cx, table, detail, |s| &mut s.blue_crypto.inventory.split)
        .w_full()
        .grow(1.0)
        .h(0.0)
}
