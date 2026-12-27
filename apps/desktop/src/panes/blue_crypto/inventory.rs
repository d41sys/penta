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
use weft::{Cx, El, col, row};
use workflow::crypto_inventory::{
    AssetKind, AssetSource, Collected, CryptoAsset, build_cbom, collect, validate_cbom,
};

use super::table::{Grid, grid};
use crate::App;
use crate::panes::Pane;
use ui::{self, FadeScroll, Held, Kind, space};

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
                }
                Err(e) => st.error = Some(e),
            }
        },
    );
}

impl State {
    /// Lists the rows the filter lets through and chooses the first; called when the rows or
    /// the filter change.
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
        self.chosen = self.shown.as_ref().and_then(|s| s.first().copied());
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
}

fn kind_key(kind: AssetKind) -> &'static str {
    match kind {
        AssetKind::Protocol => "blue_crypto.inv.kind_protocol",
        AssetKind::Algorithm => "blue_crypto.inv.kind_algorithm",
        AssetKind::Certificate => "blue_crypto.inv.kind_certificate",
        AssetKind::Cookie => "blue_crypto.inv.kind_cookie",
    }
}

fn source_word(cx: &Cx, source: &AssetSource) -> String {
    match source {
        AssetSource::Tls { target } => format!("TLS {target}"),
        AssetSource::Traffic { host, traffic_id } => cx.format(
            "blue_crypto.inv.source_traffic",
            &[("id", traffic_id), ("host", host)],
        ),
        AssetSource::Code { finding_id } => {
            cx.format("blue_crypto.inv.source_finding", &[("id", finding_id)])
        }
    }
}

/// The name of a fact the CBOM carries, as the detail says it.
fn prop_name(cx: &Cx, key: &str) -> String {
    let said = match key {
        "suites" => "blue_crypto.inv.prop_suites",
        "subject" => "blue_crypto.inv.prop_subject",
        "issuer" => "blue_crypto.inv.prop_issuer",
        "not_before" => "blue_crypto.inv.prop_not_before",
        "not_after" => "blue_crypto.inv.prop_not_after",
        "version" => "blue_crypto.inv.prop_version",
        "signature_algorithm" => "blue_crypto.inv.prop_signature_algorithm",
        "key_algorithm" => "blue_crypto.inv.prop_key_algorithm",
        other => return ui::text::capitalize(other),
    };
    cx.text(said).to_string()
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

/// The row at place `at` of the listing: the name, then its kind and whether it is weak.
fn row_of(app: &App, cx: &Cx, at: usize) -> El<App> {
    let st = &app.blue_crypto.inventory;
    let Some(place) = st.shown.as_ref().and_then(|s| s.get(at)).copied() else {
        return col();
    };
    let Some((a, _)) = st.rows().get(place) else {
        return col();
    };
    let weak = cx.text(if a.weak.is_some() {
        "blue_crypto.inv.weak_word"
    } else {
        "blue_crypto.inv.not_weak"
    });
    ui::rail_row(format!("blue-crypto-inv-row-{at}"), a.name.clone())
        .detail(format!("{}, {weak}", cx.text(kind_key(a.kind))))
        .selected(st.chosen == Some(place))
        .on_press(move |app: &mut App, _| choose_at(app, at))
        .build(cx)
}

fn list_part(app: &App, cx: &Cx, built: &Built) -> El<App> {
    let st = &app.blue_crypto.inventory;
    let count = st.shown.as_ref().map_or(0, |s| s.len());
    let chosen = st.chosen.and_then(|c| {
        st.shown
            .as_ref()
            .and_then(|s| s.iter().position(|&p| p == c))
    });
    let body = if count == 0 {
        ui::empty_state(
            cx,
            "blue-crypto-inv-none",
            cx.text("blue_crypto.inv.no_weak"),
            Some(cx.text("blue_crypto.inv.show_all")),
            None,
        )
    } else {
        grid(
            cx,
            Grid {
                key: "blue-crypto-inv-grid",
                row_key: "blue-crypto-inv-row-",
                label: cx.text("blue_crypto.inv.assets"),
                on: ui::Surface::Rail,
                count,
                columns: 1,
                head: None,
                row: Rc::new(row_of),
                chosen,
                choose: Some(choose_at),
            },
        )
    };
    let weak = built.rows.iter().filter(|r| r.0.weak.is_some()).count();
    let assets = cx.plural(
        "blue_crypto.inv.asset_count",
        built.rows.len() as f64,
        &[("count", &built.rows.len())],
    );
    let exchanges = cx.plural(
        "blue_crypto.inv.exchange_count",
        built.exchanges as f64,
        &[("count", &built.exchanges)],
    );
    let mut words = cx.format(
        "blue_crypto.inv.summary",
        &[
            ("assets", &assets),
            ("weak", &weak),
            ("exchanges", &exchanges),
        ],
    );
    if st.demo {
        words.push_str(cx.text("blue_crypto.inv.demo_not_saved"));
    }
    col()
        .key("blue-crypto-inv")
        .w_full()
        .h_full()
        .child(
            col()
                .w_full()
                .grow(1.0)
                .h(0.0)
                .pad_xy(space::SM, space::XS)
                .child(body),
        )
        .child(ui::grid::note(cx, words))
}

fn detail_part(app: &App, cx: &Cx, built: &Built) -> El<App> {
    let t = cx.theme();
    let st = &app.blue_crypto.inventory;
    let Some((a, n)) = st.chosen.and_then(|c| built.rows.get(c)) else {
        return ui::part("blue-crypto-inv-detail")
            .title(cx.text("blue_crypto.detail"))
            .body([ui::empty_state(
                cx,
                "blue-crypto-inv-detail-empty",
                cx.text("blue_crypto.inv.choose_row"),
                None,
                None,
            )])
            .build(t);
    };
    // The asset's name leads, with its kind and whether it is weak; the facts follow it.
    let mut lead = vec![
        ui::tag(cx, cx.text(kind_key(a.kind)).to_string(), Tone::Neutral),
        ui::text::body_strong(t, a.name.clone())
            .max_lines(1)
            .min_w(0.0)
            .tooltip(a.name.clone()),
    ];
    if a.weak.is_some() {
        lead.push(ui::tag(cx, cx.text("blue_crypto.inv.weak"), Tone::Danger));
    }
    let actions = match a.source {
        AssetSource::Traffic { traffic_id, .. } => vec![
            ui::button(
                cx,
                "blue-crypto-inv-open",
                cx.text("blue_crypto.inv.open_exchange"),
                Kind::Quiet,
            )
            .on_press(move |app: &mut App, act| open_exchange(app, act, traffic_id))
            .build(cx),
        ],
        _ => Vec::new(),
    };
    let mut facts = col()
        .key("blue-crypto-inv-facts")
        .w_full()
        .gap(space::XS)
        .child(ui::form::fact(
            t,
            cx.text("blue_crypto.inv.source"),
            source_word(cx, &a.source),
        ))
        .child(ui::form::fact(
            t,
            cx.text("blue_crypto.inv.where"),
            a.detail.clone(),
        ))
        .child(ui::form::fact(
            t,
            cx.text("blue_crypto.inv.seen"),
            cx.plural("blue_crypto.inv.times", f64::from(*n), &[("count", n)]),
        ));
    for (k, v) in &a.props {
        facts = facts.child(ui::form::fact(t, &prop_name(cx, k), v.clone()));
    }
    if let Some(w) = &a.weak {
        facts = facts.child(ui::form::fact(
            t,
            cx.text("blue_crypto.inv.weak"),
            w.clone(),
        ));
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
        .title(cx.text("blue_crypto.detail"))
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
/// `invalid` says a CBOM that did not validate; it takes `{error}`.
pub(super) fn cbom_json(rows: &[Row], invalid: &str) -> Result<String, String> {
    let assets: Vec<CryptoAsset> = rows.iter().map(|r| r.0.clone()).collect();
    let cbom = build_cbom(&assets, crate::host::now_ms() / 1000);
    validate_cbom(&cbom).map_err(|e| invalid.replace("{error}", &e.join("; ")))?;
    serde_json::to_string_pretty(&cbom).map_err(|e| e.to_string())
}

fn copy_cbom(app: &mut App, act: &mut weft::Act) {
    let invalid = app.text("blue_crypto.inv.invalid");
    match cbom_json(app.blue_crypto.inventory.rows(), &invalid) {
        Ok(json) => {
            act.copy(json);
            app.toast(Tone::Success, app.text("blue_crypto.inv.copied"));
        }
        Err(e) => app.toast(Tone::Danger, e),
    }
}

fn save_cbom(app: &mut App) {
    let Some(host) = app.host.clone() else {
        return;
    };
    let invalid = app.text("blue_crypto.inv.invalid");
    let json = match cbom_json(app.blue_crypto.inventory.rows(), &invalid) {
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
            Ok(path) => app.toast(
                Tone::Success,
                app.format("blue_crypto.inv.saved", &[("path", &path)]),
            ),
            Err(e) => app.toast(
                Tone::Danger,
                app.format("blue_crypto.save_failed", &[("error", &e)]),
            ),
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
    tools = tools
        .more(MenuOption::new(cx.text("ui.refresh")).on_press(|app: &mut App, _| refresh(app)));
    if st.rows().is_empty() {
        return tools;
    }
    let labels = [cx.text("ui.all"), cx.text("blue_crypto.inv.weak_only")];
    let seg = ui::segmented(
        "blue-crypto-inv-show",
        cx.text("blue_crypto.inv.which"),
        labels,
    )
    .selected(Some(usize::from(st.show == Show::Weak)))
    .on_select(|app: &mut App, _, i| {
        let st = &mut app.blue_crypto.inventory;
        st.show = if i == 1 { Show::Weak } else { Show::All };
        st.relist();
    })
    .chrome()
    .build(cx);
    let seg_w = ui::control_w(t, labels[0], false) + ui::control_w(t, labels[1], false) + 8.0;
    tools
        .control(seg, seg_w)
        .more(
            MenuOption::new(cx.text("blue_crypto.inv.copy_cbom"))
                .on_press(|app: &mut App, act| copy_cbom(app, act)),
        )
        .primary(
            "blue-crypto-inv-save",
            cx.text(if st.busy {
                "blue_crypto.inv.reading"
            } else {
                "blue_crypto.inv.save_cbom"
            }),
            None,
            st.busy || st.demo,
            |app, _| save_cbom(app),
        )
}

pub(super) fn view(app: &App, cx: &Cx) -> El<App> {
    let st = &app.blue_crypto.inventory;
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
            ui::loading_state(
                cx,
                "blue-crypto-inv-loading",
                cx.text("blue_crypto.inv.reading_workspace"),
            )
        } else {
            ui::empty_state(
                cx,
                "blue-crypto-inv-empty",
                cx.text("blue_crypto.inv.empty_title"),
                Some(cx.text("blue_crypto.inv.empty_help")),
                Some(
                    row()
                        .gap(space::SM)
                        .child(
                            ui::button(
                                cx,
                                "blue-crypto-inv-read",
                                cx.text("blue_crypto.inv.read"),
                                Kind::Primary,
                            )
                            .on_press(|app: &mut App, _| refresh(app))
                            .build(cx),
                        )
                        .child(
                            ui::button(
                                cx,
                                "blue-crypto-inv-demo",
                                cx.text("blue_crypto.load_demo"),
                                Kind::Quiet,
                            )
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
            cx.text("blue_crypto.inv.empty_title"),
            Some(cx.text("blue_crypto.inv.nothing_named")),
            Some(
                ui::button(
                    cx,
                    "blue-crypto-inv-demo",
                    cx.text("blue_crypto.load_demo"),
                    Kind::Quiet,
                )
                .on_press(|app: &mut App, _| load_demo(app))
                .build(cx),
            ),
        ));
    }
    out.child(inventory_body(app, cx, &built))
}

fn inventory_body(app: &App, cx: &Cx, built: &Built) -> El<App> {
    let split = ui::master_detail(
        "blue-crypto-inv-split",
        cx.text("blue_crypto.inv.resize"),
        &app.blue_crypto.inventory.split,
        app.body_box(cx, Pane::BlueCrypto),
    );
    let list = list_part(app, cx, built);
    let detail = detail_part(app, cx, built).grow(1.0).h(0.0);
    split
        .build(cx, list, detail, |s| &mut s.blue_crypto.inventory.split)
        .w_full()
        .grow(1.0)
        .h(0.0)
}
