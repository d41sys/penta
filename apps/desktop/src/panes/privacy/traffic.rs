//! PII in traffic: a scan of the exchanges the workspace holds, its progress and what it
//! found as a table of groups (a type of personal data at a place of a host), and the chosen
//! group's exchange in the shared message pair with the matches marked.
//!
//! The scan runs off the UI thread ([`super::scan`]); this module starts it, stops it, and
//! merges the pages it sends back. Values are never kept: the table, the saved scan and the
//! exports hold a masked sample. Reveal finds the value again in the message on screen and
//! shows it until the choice moves.

use std::cell::RefCell;
use std::collections::{BTreeSet, HashMap};
use std::rc::Rc;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

use weft::kit::{MenuOption, ProgressBar, Tone};
use weft::{Act, Align, Builtin, Cursor, Cx, El, col, row};

use super::model::{
    CATEGORIES, Confidence, Dir, Group, GroupKey, IgnoreRule, MAX_GROUPS, SavedScan, Window,
    label_key, place_key,
};
use super::scan::{End, Event, Job};
use super::store::{SCAN_KEY, Writer};
use super::table::{Cache, Grid, Listing, grid, stamp};
use super::{lineage, saved_changed};
use crate::App;
use crate::host::now_ms;
use crate::panes::Pane;
use crate::panes::editor::pair::{self, Half, Pair, Which};
use crate::panes::editor::view::Mode;
use crate::panes::history::host::HistoryDetail;
use ui::grid::{self as cells, Col, Ink, Table};
use ui::{self, FadeScroll, Item, Kind, Size, Tokens};

/// What the tab shows.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(super) enum View {
    #[default]
    Matches,
    PreConsent,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(super) enum Phase {
    #[default]
    Idle,
    Running,
    Stopping,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
enum Panel {
    #[default]
    None,
    Filter,
}

/// What a scan found, and how far it got.
#[derive(Clone, Default)]
pub(super) struct Results {
    pub(super) groups: Vec<Group>,
    index: HashMap<GroupKey, usize>,
    /// What the results were made with: a scan resumes only under the same one.
    pub(super) key: String,
    /// The last exchange read.
    pub(super) cursor: i64,
    pub(super) scanned: u64,
    /// The scan reached the end of the exchanges there were.
    pub(super) finished: bool,
    /// Rows past [`MAX_GROUPS`] were not kept.
    pub(super) cut: bool,
    /// Moves with every change, for the table's listing.
    pub(super) rev: u64,
}

impl Results {
    pub(super) fn from_saved(saved: SavedScan) -> Results {
        let index = saved
            .groups
            .iter()
            .enumerate()
            .map(|(i, g)| (g.key(), i))
            .collect();
        Results {
            groups: saved.groups,
            index,
            key: saved.key,
            cursor: saved.cursor,
            scanned: saved.scanned,
            finished: saved.finished,
            cut: saved.cut,
            rev: 1,
        }
    }

    /// Demo rows: no scan is behind them, so nothing resumes from them.
    pub(super) fn demo(groups: Vec<Group>) -> Results {
        let mut results = Results::default();
        results.merge(groups);
        results
    }

    pub(super) fn to_saved(&self) -> SavedScan {
        SavedScan {
            key: self.key.clone(),
            cursor: self.cursor,
            scanned: self.scanned,
            finished: self.finished,
            cut: self.cut,
            groups: self.groups.clone(),
        }
    }

    /// Takes a page of groups in: the same place adds up, a new one is a new row, up to the
    /// cap.
    fn merge(&mut self, groups: Vec<Group>) {
        for g in groups {
            match self.index.get(&g.key()) {
                Some(&at) => self.groups[at].merge(&g),
                None if self.groups.len() >= MAX_GROUPS => self.cut = true,
                None => {
                    self.index.insert(g.key(), self.groups.len());
                    self.groups.push(g);
                }
            }
        }
        self.rev += 1;
    }
}

/// An exchange, a group, a side and a mode: what a set of marks was found for.
type MarkKey = (u64, usize, bool, u8);

#[derive(Default)]
pub(super) struct State {
    pub(super) view: View,
    pub(super) results: Results,
    pub(super) phase: Phase,
    total: u64,
    run_scanned: u64,
    run: u64,
    cancel: Option<Arc<AtomicBool>>,
    error: Option<String>,
    pub(super) writer: Writer,
    panel: Panel,
    window_open: bool,
    /// The place of the chosen group in `results.groups`.
    pub(super) chosen: Option<usize>,
    /// The chosen group's value, shown on request; never kept past the choice.
    pub(super) revealed: Option<String>,
    pub(super) detail: Option<HistoryDetail>,
    want: Option<i64>,
    detail_error: Option<(i64, String)>,
    detail_rev: u64,
    pub(super) pair: crate::panes::editor::pair::State,
    marks: RefCell<HashMap<MarkKey, Option<ui::Marks>>>,
    split: ui::SplitState,
    cache: Cache,
}

impl State {
    pub(super) fn phase(&self) -> Phase {
        self.phase
    }

    /// Nothing is chosen, and no exchange is held for it.
    pub(super) fn reset_choice(&mut self) {
        self.chosen = None;
        self.revealed = None;
        self.detail = None;
        self.want = None;
        self.detail_error = None;
    }
}

/// What a scan is made with: its filters and the types looked for.
fn scan_key(app: &App) -> String {
    let s = &app.privacy.saved;
    format!("{:?}|{:?}", s.filter, s.types_off)
}

fn job(app: &App, after: i64) -> Job {
    let s = &app.privacy.saved;
    Job {
        filter: s.filter.clone(),
        off: s.types_off.clone(),
        since: s.filter.window.since(now_ms()),
        after,
    }
}

// ---- Running a scan -----------------------------------------------------------------------

/// Starts a scan: from where the last one stopped when its filters are the same, from the
/// start when they are not or `fresh` is set.
pub(super) fn start(app: &mut App, fresh: bool) {
    let (Some(host), Some(ui)) = (app.host.clone(), app.ui.clone()) else {
        return;
    };
    if app.privacy.traffic.phase != Phase::Idle {
        return;
    }
    // Demo rows are not a scan to go on with.
    super::clear_demo(app);
    let key = scan_key(app);
    let tr = &mut app.privacy.traffic;
    if fresh || tr.results.key != key {
        tr.results = Results {
            rev: tr.results.rev + 1,
            ..Results::default()
        };
        tr.reset_choice();
    }
    tr.results.key = key;
    tr.error = None;
    tr.phase = Phase::Running;
    tr.total = 0;
    tr.run_scanned = 0;
    tr.run += 1;
    let (run, epoch) = (tr.run, app.workspace_epoch);
    let cancel = Arc::new(AtomicBool::new(false));
    tr.cancel = Some(Arc::clone(&cancel));
    let after = tr.results.cursor;
    let job = job(app, after);
    let sink = move |event: Event| {
        ui.send(move |app: &mut App, _| {
            if app.workspace_epoch == epoch && app.privacy.traffic.run == run {
                apply(app, event);
            }
        });
    };
    app.spawn(host.privacy_scan(job, cancel, sink), move |app, _, end| {
        finish(app, run, end);
    });
}

/// Stops the scan after the exchange it is reading.
pub(super) fn stop(app: &mut App) {
    let tr = &mut app.privacy.traffic;
    if tr.phase == Phase::Running {
        tr.phase = Phase::Stopping;
        if let Some(cancel) = &tr.cancel {
            cancel.store(true, Ordering::Relaxed);
        }
    }
}

fn apply(app: &mut App, event: Event) {
    let tr = &mut app.privacy.traffic;
    match event {
        Event::Total(n) => tr.total = n,
        Event::Page(page) => {
            tr.results.scanned += page.scanned.saturating_sub(tr.run_scanned);
            tr.run_scanned = page.scanned;
            tr.results.cursor = tr.results.cursor.max(page.last_id);
            tr.results.merge(page.groups);
        }
    }
}

/// What the toast at a scan's end says.
enum Words {
    Scanned(u64),
    Key(&'static str),
    Failed(String),
}

fn finish(app: &mut App, run: u64, end: End) {
    let tr = &mut app.privacy.traffic;
    if tr.run != run {
        return;
    }
    tr.phase = Phase::Idle;
    tr.cancel = None;
    let (tone, words) = match end {
        End::Finished => {
            tr.results.finished = true;
            (Tone::Success, Words::Scanned(tr.results.scanned))
        }
        End::Capped => (Tone::Warning, Words::Key("privacy.scan.capped")),
        End::Cancelled => (Tone::Neutral, Words::Key("privacy.scan.stopped")),
        End::Failed(e) => {
            tr.error = Some(e.clone());
            (Tone::Danger, Words::Failed(e))
        }
    };
    let words = match words {
        Words::Scanned(count) => app.format("privacy.scan.done", &[("count", &count)]),
        Words::Key(key) => app.text(key),
        Words::Failed(e) => app.format("privacy.scan.failed", &[("e", &e)]),
    };
    app.toast(tone, words);
    save_scan(app);
}

pub(super) fn save_scan(app: &App) {
    if !app.privacy.demo {
        let saved = app.privacy.traffic.results.to_saved();
        app.privacy.traffic.writer.write(app, SCAN_KEY, &saved);
    }
}

/// Forgets what the scan found (the rules and the requests stay).
pub(super) fn clear_results(app: &mut App) {
    let tr = &mut app.privacy.traffic;
    if tr.phase != Phase::Idle {
        return;
    }
    tr.results = Results {
        rev: tr.results.rev + 1,
        ..Results::default()
    };
    tr.reset_choice();
    save_scan(app);
}

// ---- The chosen group ---------------------------------------------------------------------

fn choose(app: &mut App, at: usize) {
    let tr = &mut app.privacy.traffic;
    tr.chosen = Some(at);
    tr.revealed = None;
    let exchange = tr.results.groups.get(at).and_then(|g| g.exchange);
    load_exchange(app, exchange);
}

/// Reads the exchange the chosen group opens, unless it is the one held.
fn load_exchange(app: &mut App, id: Option<i64>) {
    let tr = &mut app.privacy.traffic;
    if tr.want == id && tr.detail_error.is_none() {
        return;
    }
    tr.want = id;
    tr.detail_error = None;
    let Some(id) = id else {
        tr.detail = None;
        return;
    };
    if tr.detail.as_ref().is_some_and(|d| d.detail.record.id == id) {
        return;
    }
    let Some(host) = app.host.clone() else {
        return;
    };
    app.spawn(host.history_detail(id), move |app, _, result| {
        let tr = &mut app.privacy.traffic;
        if tr.want != Some(id) {
            return;
        }
        match result {
            Ok(d) => {
                tr.detail = Some(d);
                tr.detail_rev = tr.detail_rev.wrapping_add(1);
            }
            Err(e) => {
                tr.detail = None;
                tr.detail_error = Some((id, e));
            }
        }
    });
}

fn side_dir(d: &HistoryDetail, dir: Dir) -> &crate::panes::editor::view::SideView {
    match dir {
        Dir::Request => &d.view.request,
        Dir::Response => &d.view.response,
    }
}

/// Finds the chosen group's value in the message on screen and shows it.
fn reveal(app: &mut App) {
    let tr = &app.privacy.traffic;
    let found = tr
        .chosen
        .and_then(|at| tr.results.groups.get(at))
        .and_then(|g| {
            let d = tr.detail.as_ref()?;
            super::scan::reveal(&side_dir(d, g.dir).find_text(Mode::Raw), g)
        });
    match found {
        Some(value) => app.privacy.traffic.revealed = Some(value),
        None => app.toast(Tone::Warning, app.text("privacy.traffic.value_missing")),
    }
}

/// Hides what the chosen group's rows would list, from now on, by a rule.
fn ignore(app: &mut App, whole_host: bool) {
    let tr = &app.privacy.traffic;
    let Some(g) = tr.chosen.and_then(|at| tr.results.groups.get(at)) else {
        return;
    };
    let rule = IgnoreRule {
        host: g.host.clone(),
        path: if whole_host {
            String::new()
        } else {
            g.path.clone()
        },
        category: Some(g.category),
    };
    add_rule(app, rule);
}

pub(super) fn add_rule(app: &mut App, rule: IgnoreRule) {
    if !app.privacy.saved.ignores.contains(&rule) {
        app.privacy.saved.ignores.push(rule);
        saved_changed(app);
    }
}

pub(super) fn marks_for(app: &App, which: Which, g: &Group, at: usize) -> Option<ui::Marks> {
    let tr = &app.privacy.traffic;
    let d = tr.detail.as_ref()?;
    let dir = match which {
        Which::Request => Dir::Request,
        Which::Response => Dir::Response,
    };
    let mode = tr.pair.mode(which);
    if g.dir != dir
        || matches!(mode, Mode::Headers | Mode::Hex)
        || tr.pair.extra_view(which).is_some()
    {
        return None;
    }
    let key = (tr.detail_rev, at, which == Which::Request, mode as u8);
    if let Some(found) = tr.marks.borrow().get(&key) {
        return found.clone();
    }
    let ranges = super::scan::locate(&side_dir(d, dir).find_text(mode), g);
    let marks = (!ranges.is_empty()).then(|| ui::Marks {
        ranges: ranges.into(),
        current: Some(0),
    });
    let mut cache = tr.marks.borrow_mut();
    if cache.len() > 32 {
        cache.clear();
    }
    cache.insert(key, marks.clone());
    marks
}

// ---- The table ----------------------------------------------------------------------------

fn cols<'a>(cx: &'a Cx) -> [Col<'a>; 9] {
    [
        Col::text(cx.text("ui.type"), 128.0),
        Col::text(cx.text("ui.host"), 148.0).drops(5),
        Col::fill(cx.text("ui.path"), 140.0),
        Col::text(cx.text("privacy.traffic.where"), 132.0).drops(3),
        Col::num(cx.text("privacy.traffic.count"), 60.0),
        Col::text(cx.text("privacy.traffic.confidence"), 92.0).drops(2),
        Col::text(cx.text("privacy.traffic.first_seen"), 148.0).drops(4),
        Col::text(cx.text("privacy.last_seen"), 148.0).drops(1),
        Col::text(cx.text("ui.value"), 132.0),
    ]
}

/// A rule in words: "Email address on shop.example under /api".
fn rule_words(cx: &Cx, rule: &IgnoreRule) -> String {
    let what = cx.text(rule.category.map_or("privacy.traffic.any_type", label_key));
    let host = if rule.host.is_empty() {
        cx.text("privacy.traffic.any_host")
    } else {
        &rule.host
    };
    if rule.path.is_empty() {
        cx.format("privacy.traffic.rule", &[("what", &what), ("host", &host)])
    } else {
        cx.format(
            "privacy.traffic.rule_under",
            &[("what", &what), ("host", &host), ("path", &rule.path)],
        )
    }
}

/// The groups shown, best-supported first: high confidence, then the most matches.
fn listing(app: &App) -> Rc<ui::Held<Listing>> {
    let tr = &app.privacy.traffic;
    let st = stamp((tr.results.rev, app.privacy.saved_rev));
    tr.cache.get(st, || {
        let saved = &app.privacy.saved;
        let mut rows: Vec<usize> = tr
            .results
            .groups
            .iter()
            .enumerate()
            .filter(|(_, g)| saved.enabled(g.category) && !saved.ignored(g))
            .map(|(i, _)| i)
            .collect();
        let groups = &tr.results.groups;
        rows.sort_by(|&a, &b| {
            let (ga, gb) = (&groups[a], &groups[b]);
            gb.validated
                .cmp(&ga.validated)
                .then(gb.count.cmp(&ga.count))
                .then_with(|| ga.host.cmp(&gb.host))
                .then_with(|| ga.path.cmp(&gb.path))
        });
        Listing { rows }
    })
}

fn row_of(app: &App, cx: &Cx, width: f32, listing: &Listing, row: usize) -> El<App> {
    let ink = Ink::of(cx.theme());
    let Some(&at) = listing.rows.get(row) else {
        return col();
    };
    let tr = &app.privacy.traffic;
    let Some(g) = tr.results.groups.get(at) else {
        return col();
    };
    let cols = cols(cx);
    let table = Table::new(&ink, &cols).fit(width);
    let conf = match g.confidence() {
        Confidence::High => ink.body,
        Confidence::Medium => ink.muted,
    };
    let cells = vec![
        Some(cells::words(
            &ink,
            cx.text(label_key(g.category)),
            ink.strong,
        )),
        Some(cells::words(&ink, g.host.clone(), ink.body)),
        Some(cells::mono(&ink, g.path.clone(), ink.body)),
        Some(cells::words(
            &ink,
            cx.text(place_key(g.dir, g.part)),
            ink.muted,
        )),
        Some(cells::figure(&ink, g.count.to_string())),
        Some(cells::words(&ink, cx.text(g.confidence().key()), conf)),
        Some(cells::data(&ink, ui::utc_stamp(g.first_ms), ink.muted)),
        Some(cells::data(&ink, ui::utc_stamp(g.last_ms), ink.muted)),
        Some(cells::mono(&ink, g.sample.clone(), ink.body)),
    ];
    table
        .row(tr.chosen == Some(at), cells)
        .key(format!("privacy-pii-row-{at}"))
        .cursor(Cursor::Pointer)
        .on_press(move |app: &mut App| choose(app, at))
}

fn table(app: &App, cx: &Cx, width: f32) -> El<App> {
    let listing = listing(app);
    let shown = listing.len();
    let columns = cols(cx);
    let body = if shown == 0 {
        ui::empty_state(
            cx,
            "privacy-pii-none",
            cx.text("privacy.traffic.all_hidden"),
            Some(cx.text("privacy.traffic.all_hidden_body")),
            None,
        )
    } else {
        let held = Rc::clone(&listing);
        grid(
            cx,
            Grid {
                key: "privacy-pii-grid",
                row_key: "privacy-pii-row-",
                label: cx.text("privacy.traffic.list"),
                listing,
                columns: columns.len(),
                row: Rc::new(move |a, c, r| row_of(a, c, width, &held, r)),
                chosen: app.privacy.traffic.chosen,
                choose,
                note: cx.plural("privacy.rows", shown as f64, &[("count", &shown)]),
            },
        )
    };
    let strip = Table::new(&Ink::under_strip(cx.theme(), ui::Surface::Island), &columns)
        .fit(width)
        .strip(cx.theme(), "privacy-pii-strip");
    ui::part("privacy-pii")
        .bar(strip)
        .body([body])
        .build(cx.theme())
}

// ---- The chosen group's exchange ----------------------------------------------------------

fn detail(app: &App, cx: &Cx, width: f32, at: usize) -> Option<El<App>> {
    let t = cx.theme();
    let tr = &app.privacy.traffic;
    let g = tr.results.groups.get(at)?;
    let shown = tr
        .detail
        .as_ref()
        .filter(|d| tr.want == Some(d.detail.record.id));
    let failed = tr
        .detail_error
        .as_ref()
        .filter(|(id, _)| tr.want == Some(*id))
        .map(|(_, e)| cx.format("privacy.traffic.unreadable", &[("e", e)]));
    let half = |which: Which| {
        let reading = match which {
            Which::Request => "privacy.traffic.reading_request",
            Which::Response => "privacy.traffic.reading_response",
        };
        let words = if g.exchange.is_none() {
            cx.text("privacy.traffic.demo_exchange")
        } else if let Some(e) = &failed {
            e.as_str()
        } else if shown.is_some() {
            cx.text("privacy.traffic.no_response")
        } else {
            cx.text(reading)
        };
        match shown {
            Some(d) => Half::read(&d.view, which, tr.detail_rev, words)
                .status(crate::panes::history::detail::status_of(
                    cx,
                    &d.detail.record,
                    d.detail.request_body.len(),
                    &crate::panes::history::detail::Timing::default(),
                    which,
                ))
                .marks(marks_for(app, which, g, at)),
            None => Half::empty(words),
        }
    };
    let pair = Pair::new("privacy", &tr.pair, |s| &mut s.privacy.traffic.pair)
        .width(width)
        .request(half(Which::Request))
        .response(half(Which::Response))
        .build(app, cx)
        .grow(1.0)
        .h(0.0)
        .min_h(pair::MIN_H);

    let value = tr.revealed.clone().unwrap_or_else(|| g.sample.clone());
    let reveal_button = if tr.revealed.is_some() {
        ui::button(
            cx,
            "privacy-hide",
            cx.text("privacy.traffic.hide_value"),
            Kind::Quiet,
        )
        .icon(Builtin::EyeOff)
        .on_press(|app: &mut App, _| app.privacy.traffic.revealed = None)
        .build(cx)
    } else {
        ui::button(
            cx,
            "privacy-reveal",
            cx.text("privacy.traffic.reveal_value"),
            Kind::Quiet,
        )
        .icon(Builtin::Eye)
        .disabled(shown.is_none())
        .on_press(|app: &mut App, _| reveal(app))
        .build(cx)
    };
    let ignore_path = |app: &mut App, _: &mut Act| ignore(app, false);
    let ignore_host = |app: &mut App, _: &mut Act| ignore(app, true);
    let ignore_path_btn = ui::button(
        cx,
        "privacy-ignore-path",
        cx.text("privacy.traffic.ignore_path"),
        Kind::Quiet,
    )
    .on_press(ignore_path)
    .build(cx);
    let ignore_host_btn = ui::button(
        cx,
        "privacy-ignore-host",
        cx.text("privacy.traffic.ignore_host"),
        Kind::Quiet,
    )
    .on_press(ignore_host)
    .build(cx);
    let narrow = Size::of(width) != Size::Wide;
    let (actions, action_bar) = if narrow {
        let bar = ui::toolbar("privacy-detail-bar", width)
            .start(Item::new(
                reveal_button,
                ui::control_w(t, cx.text("privacy.traffic.reveal_value"), true),
            ))
            .start(
                Item::new(
                    ignore_path_btn,
                    ui::control_w(t, cx.text("privacy.traffic.ignore_path"), false),
                )
                .fold(
                    1,
                    MenuOption::new(cx.text("privacy.traffic.ignore_path")).on_press(ignore_path),
                ),
            )
            .start(
                Item::new(
                    ignore_host_btn,
                    ui::control_w(t, cx.text("privacy.traffic.ignore_host"), false),
                )
                .fold(
                    2,
                    MenuOption::new(cx.text("privacy.traffic.ignore_host")).on_press(ignore_host),
                ),
            )
            .build(app, cx);
        (Vec::new(), Some(bar))
    } else {
        (vec![reveal_button, ignore_path_btn, ignore_host_btn], None)
    };
    let strip = ui::part::title_strip(
        t,
        "privacy-detail-strip",
        Some(cx.text(label_key(g.category))),
        Some(&format!(
            "{} · {}",
            cx.text(g.confidence().key()),
            cx.text(place_key(g.dir, g.part))
        )),
        None,
        actions,
    );
    let facts = ui::strip(cx, "privacy-detail-facts")
        .child(ui::form::fact(t, cx.text("ui.value"), value))
        .child(ui::form::fact(
            t,
            cx.text("privacy.seen"),
            cx.format(
                "privacy.traffic.seen_fact",
                &[
                    (
                        "times",
                        &cx.plural("privacy.times", f64::from(g.count), &[("count", &g.count)]),
                    ),
                    ("host", &g.host),
                    ("path", &g.path),
                    ("first", &ui::utc_stamp(g.first_ms)),
                    ("last", &ui::utc_stamp(g.last_ms)),
                ],
            ),
        ));
    Some(
        ui::part("privacy-detail")
            .bar(strip)
            .body([col()
                .w_full()
                .grow(1.0)
                .h(0.0)
                .fade_scroll_y(cx, "privacy-detail-scroll", ui::Surface::Island)
                .children(action_bar)
                .child(facts)
                .child(pair)])
            .build(t),
    )
}

// ---- The tab ------------------------------------------------------------------------------

/// The header's tools: the Matches / Pre-consent switch, then for the matches the host
/// search, the filter (types, rules, time and scope) and Scan or Stop.
pub(super) fn header_tools(
    app: &App,
    cx: &Cx,
    tools: ui::HeaderTools<App>,
) -> ui::HeaderTools<App> {
    let st = &app.privacy;
    let tr = &st.traffic;
    let (switch, w) = super::view_switch(
        app,
        cx,
        "privacy-traffic-view",
        [
            cx.text("privacy.matches"),
            cx.text("privacy.traffic.preconsent"),
        ],
        tr.view == View::PreConsent,
        |app, second| {
            app.privacy.traffic.view = if second {
                View::PreConsent
            } else {
                View::Matches
            };
        },
    );
    let mut tools = tools.control(switch, w);
    if tr.view == View::PreConsent {
        return lineage::preconsent_tools(app, cx, tools);
    }
    let busy = tr.phase != Phase::Idle;
    let filter = &st.saved.filter;
    let groups = tr.results.groups.len();
    tools = tools
        .search(
            "privacy-host",
            cx.text("privacy.traffic.host_contains"),
            &filter.host,
            |app: &mut App, v| {
                app.privacy.saved.filter.host = v;
                saved_changed(app);
            },
        )
        .filter(
            "privacy-filter",
            st.saved.types_off.len()
                + st.saved.ignores.len()
                + usize::from(filter.window != Window::default())
                + usize::from(filter.in_scope_only),
            |app: &mut App, on| {
                app.privacy.traffic.panel = if on { Panel::Filter } else { Panel::None };
                app.privacy.traffic.window_open = false;
            },
            (tr.panel == Panel::Filter).then(|| filter_panel(app, cx)),
        )
        .more(
            MenuOption::new(cx.text("privacy.traffic.scan_all"))
                .disabled(busy)
                .on_press(|app: &mut App, _| start(app, true)),
        )
        .more(
            MenuOption::new(cx.text("privacy.traffic.clear_results"))
                .icon(Builtin::Trash)
                .disabled(busy || groups == 0)
                .on_press(|app: &mut App, _| clear_results(app)),
        );
    if groups > 0 {
        tools = tools.count(cx.plural("privacy.match_count", groups as f64, &[("count", &groups)]));
    }
    // With nothing found yet the empty state holds Scan traffic.
    if busy {
        tools = tools.primary(
            "privacy-scan",
            cx.text("privacy.traffic.stop_scan"),
            None,
            tr.phase == Phase::Stopping,
            |app: &mut App, _| stop(app),
        );
    } else if groups > 0 {
        tools = tools.primary(
            "privacy-scan",
            cx.text(scan_label(app)),
            None,
            false,
            |app, _| {
                start(app, false);
            },
        );
    }
    tools
}

pub(super) fn view(app: &App, cx: &Cx) -> El<App> {
    match app.privacy.traffic.view {
        View::Matches => matches(app, cx),
        View::PreConsent => lineage::preconsent(app, cx),
    }
}

/// The key of what the scan's primary button says.
fn scan_label(app: &App) -> &'static str {
    let r = &app.privacy.traffic.results;
    if r.key != scan_key(app) || r.cursor == 0 {
        "privacy.traffic.scan"
    } else if r.finished {
        "privacy.traffic.scan_new"
    } else {
        "privacy.traffic.resume"
    }
}

fn matches(app: &App, cx: &Cx) -> El<App> {
    let st = &app.privacy;
    let tr = &st.traffic;
    let width = app.pane_width(cx, Pane::Privacy);
    let busy = tr.phase != Phase::Idle;
    let below = app.body_box(cx, Pane::Privacy).1;

    let mut out = col().key("privacy-pii").w_full().h_full();
    if st.demo {
        out = out.child(super::demo_line(cx));
    }
    if busy {
        out = out.child(progress(app, cx));
    } else if !st.demo && (!tr.results.groups.is_empty() || tr.error.is_some()) {
        out = out.child(status(app, cx));
    }
    if tr.results.groups.is_empty() && !busy {
        return out.child(empty(app, cx));
    }
    let table = table(app, cx, width);
    let chosen = tr
        .chosen
        .filter(|&at| listing(app).position(at).is_some())
        .and_then(|at| detail(app, cx, width, at));
    let body = match chosen {
        Some(detail) => ui::split(
            "privacy-pii-split",
            cx.text("privacy.traffic.resize"),
            &tr.split,
            (width, below),
        )
        .over(0.45)
        .build(cx, table, detail, |s| &mut s.privacy.traffic.split)
        .w_full()
        .grow(1.0)
        .h(0.0),
        None => table.w_full().grow(1.0).h(0.0),
    };
    out.child(body)
}

fn empty(app: &App, cx: &Cx) -> El<App> {
    let has_traffic = app.privacy.traffic.results.scanned > 0;
    let (title, words) = if has_traffic {
        ("privacy.traffic.none_title", "privacy.traffic.none_body")
    } else {
        (
            "privacy.traffic.unscanned_title",
            "privacy.traffic.unscanned_body",
        )
    };
    let action = col()
        .gap(ui::space::SM)
        .align(Align::Center)
        .child(
            ui::button(
                cx,
                "privacy-scan-empty",
                cx.text("privacy.traffic.scan"),
                Kind::Primary,
            )
            .on_press(|app: &mut App, _| start(app, false))
            .build(cx),
        )
        .child(
            ui::button(
                cx,
                "privacy-demo-load",
                cx.text("privacy.load_demo"),
                Kind::Ghost,
            )
            .on_press(|app: &mut App, _| super::load_demo(app))
            .build(cx),
        );
    ui::empty_state(
        cx,
        "privacy-pii-empty",
        cx.text(title),
        Some(cx.text(words)),
        Some(action),
    )
}

fn progress(app: &App, cx: &Cx) -> El<App> {
    let t = cx.theme();
    let tk = Tokens::of(t);
    let tr = &app.privacy.traffic;
    let frac = (tr.total > 0).then(|| (tr.run_scanned as f64 / tr.total as f64).clamp(0.0, 1.0));
    let words = if tr.phase == Phase::Stopping {
        cx.text("privacy.scan.stopping").to_string()
    } else if tr.total > 0 {
        cx.format(
            "privacy.scan.progress",
            &[("read", &tr.run_scanned), ("total", &tr.total)],
        )
    } else {
        cx.text("privacy.scan.reading").to_string()
    };
    row()
        .key("privacy-progress")
        .w_full()
        .shrink(0.0)
        .h(tk.control_h)
        .pad_xy(tk.inset, 0.0)
        .gap(tk.block)
        .align(Align::Center)
        .child(
            ProgressBar::new("privacy-progress-bar", cx.text("privacy.scan.bar"))
                .value(frac)
                .value_text(frac.map_or(String::new(), |f| {
                    format!("{}%", (f * 100.0).round() as u32)
                }))
                .tone(Tone::Neutral)
                .build(cx)
                .w(0.0)
                .grow(1.0),
        )
        .child(
            ui::text::label(t, words)
                .color(t.colors.text_muted)
                .shrink(0.0),
        )
}

fn status(app: &App, cx: &Cx) -> El<App> {
    let tr = &app.privacy.traffic;
    if let Some(e) = &tr.error {
        return ui::tool::failed(
            cx,
            "privacy-scan-error",
            &cx.format("privacy.scan.failed", &[("e", e)]),
            |app: &mut App, _| {
                start(app, false);
            },
        );
    }
    let r = &tr.results;
    let mut words = if r.key != scan_key(app) {
        cx.text("privacy.scan.filters_changed").to_string()
    } else if r.finished {
        cx.format("privacy.scan.read_all", &[("count", &r.scanned)])
    } else {
        cx.format("privacy.scan.read_part", &[("count", &r.scanned)])
    };
    if r.cut {
        words.push(' ');
        words.push_str(&cx.format("privacy.scan.cut", &[("count", &MAX_GROUPS)]));
    }
    ui::tool::note(cx, "privacy-scan-note", &words, None)
}

// ---- Filter: types and rules --------------------------------------------------------------

fn filter_panel(app: &App, cx: &Cx) -> El<App> {
    let t = cx.theme();
    let saved = &app.privacy.saved;
    let windows: Vec<&str> = Window::ALL.iter().map(|w| cx.text(w.key())).collect();
    let window = ui::select("privacy-window", cx.text("ui.time"))
        .options(windows)
        .selected(Window::ALL.iter().position(|&w| w == saved.filter.window))
        .open(app.privacy.traffic.window_open)
        .on_open(|app: &mut App, open| app.privacy.traffic.window_open = open)
        .on_choose(|app: &mut App, i| {
            app.privacy.traffic.window_open = false;
            if let Some(&w) = Window::ALL.get(i) {
                app.privacy.saved.filter.window = w;
                saved_changed(app);
            }
        })
        .build(cx);
    let scope = ui::chip_toggle(
        cx,
        "privacy-scope",
        cx.text("privacy.traffic.in_scope"),
        saved.filter.in_scope_only,
    )
    .on_change(|app: &mut App, _, on| {
        app.privacy.saved.filter.in_scope_only = on;
        saved_changed(app);
    })
    .build(cx);
    let exchanges = col()
        .key("privacy-exchanges")
        .w_full()
        .gap(ui::space::XS)
        .child(ui::text::body_strong(t, cx.text("privacy.exchanges")))
        .child(
            row()
                .w_full()
                .gap(ui::space::SM)
                .align(Align::Center)
                .child(window.w(0.0).grow(1.0))
                .child(scope),
        );
    let mut types = ui::option_list("privacy-types", cx.text("privacy.traffic.look_for"));
    for &c in &CATEGORIES {
        types = types.option(
            format!("privacy-type-{}", super::model::code(c)),
            cx.text(label_key(c)),
            cx.text(if matches!(c, protect::PiiCategory::Ssn) {
                "privacy.traffic.by_range"
            } else if super::model::checksummed(c) {
                "privacy.traffic.by_checksum"
            } else {
                "privacy.traffic.by_shape"
            }),
            saved.enabled(c),
        );
    }
    let types = types
        .on_toggle(|app: &mut App, _, i, on| {
            if let Some(&c) = CATEGORIES.get(i) {
                let set: &mut BTreeSet<_> = &mut app.privacy.saved.types_off;
                if on {
                    set.remove(&c);
                } else {
                    set.insert(c);
                }
                saved_changed(app);
            }
        })
        .build(cx);
    let mut rules = col()
        .key("privacy-rules")
        .w_full()
        .gap(ui::space::XS)
        .child(ui::text::body_strong(
            t,
            cx.text("privacy.traffic.ignore_rules"),
        ));
    if saved.ignores.is_empty() {
        rules = rules.child(ui::text::label(t, cx.text("privacy.traffic.no_rules")).max_lines(3));
    }
    for (i, rule) in saved.ignores.iter().enumerate() {
        rules = rules.child(
            row()
                .key(format!("privacy-rule-{i}"))
                .w_full()
                .gap(ui::space::SM)
                .align(Align::Center)
                .child(
                    ui::text::body(t, rule_words(cx, rule))
                        .max_lines(2)
                        .min_w(0.0)
                        .grow(1.0),
                )
                .child(
                    ui::icon_button(
                        cx,
                        &format!("privacy-rule-remove-{i}"),
                        cx.text("privacy.traffic.remove_rule"),
                        Builtin::Trash,
                    )
                    .on_press(move |app: &mut App, _| {
                        if i < app.privacy.saved.ignores.len() {
                            app.privacy.saved.ignores.remove(i);
                            saved_changed(app);
                        }
                    })
                    .build(cx),
                ),
        );
    }
    ui::popover_panel(
        "privacy-filter-panel",
        "privacy-filter",
        cx.text("ui.filter"),
    )
    .width(360.0)
    .child(exchanges)
    .child(types)
    .child(rules)
    .on_reset(
        !saved.types_off.is_empty()
            || !saved.ignores.is_empty()
            || saved.filter.window != Window::default()
            || saved.filter.in_scope_only,
        |app: &mut App, _| {
            app.privacy.saved.filter.window = Window::default();
            app.privacy.saved.filter.in_scope_only = false;
            app.privacy.saved.types_off.clear();
            app.privacy.saved.ignores.clear();
            saved_changed(app);
        },
    )
    .on_close(|app: &mut App, _| app.privacy.traffic.panel = Panel::None)
    .build(cx)
}
