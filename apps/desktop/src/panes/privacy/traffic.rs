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
    CATEGORIES, Confidence, Dir, Group, GroupKey, IgnoreRule, MAX_GROUPS, SavedScan, Window, label,
    place_label,
};
use super::scan::{End, Event, Job};
use super::store::{SCAN_KEY, Writer};
use super::table::{Cache, Grid, Listing, grid, stamp};
use super::{lineage, saved_changed};
use crate::App;
use crate::host::now_ms;
use crate::panes::Pane;
use crate::panes::editor::pair::{Half, Pair, Which};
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
            (
                Tone::Success,
                format!("Scanned {} exchanges.", tr.results.scanned),
            )
        }
        End::Capped => (
            Tone::Warning,
            "Stopped at the limit for one scan; scan again to go on.".to_string(),
        ),
        End::Cancelled => (Tone::Neutral, "Scan stopped.".to_string()),
        End::Failed(e) => {
            tr.error = Some(e.clone());
            (Tone::Danger, format!("The scan failed: {e}"))
        }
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
        None => app.toast(
            Tone::Warning,
            "The value is not in the exchange on screen; it may still be loading.",
        ),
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
    if g.dir != dir || matches!(mode, Mode::Headers | Mode::Hex) {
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

const COLS: [Col<'static>; 9] = [
    Col::text("Type", 128.0),
    Col::text("Host", 148.0).drops(5),
    Col::fill("Path", 140.0),
    Col::text("Where", 132.0).drops(3),
    Col::num("Count", 60.0),
    Col::text("Confidence", 92.0).drops(2),
    Col::text("First seen", 128.0).drops(4),
    Col::text("Last seen", 128.0).drops(1),
    Col::text("Value", 132.0),
];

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
    let table = Table::new(&ink, &COLS).fit(width);
    let conf = match g.confidence() {
        Confidence::High => ink.body,
        Confidence::Medium => ink.muted,
    };
    let cells = vec![
        Some(cells::words(&ink, label(g.category), ink.strong)),
        Some(cells::words(&ink, g.host.clone(), ink.body)),
        Some(cells::mono(&ink, g.path.clone(), ink.body)),
        Some(cells::words(&ink, place_label(g.dir, g.part), ink.muted)),
        Some(cells::figure(&ink, g.count.to_string())),
        Some(cells::words(&ink, g.confidence().label(), conf)),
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
    let body = if shown == 0 {
        ui::empty_state(
            cx,
            "privacy-pii-none",
            "Everything found is hidden",
            Some("Turn a type back on or remove an ignore rule in Filter to list it again."),
            None,
        )
    } else {
        let held = Rc::clone(&listing);
        grid(
            cx,
            Grid {
                key: "privacy-pii-grid",
                row_key: "privacy-pii-row-",
                label: "Personal data found in traffic",
                listing,
                columns: COLS.len(),
                row: Rc::new(move |a, c, r| row_of(a, c, width, &held, r)),
                chosen: app.privacy.traffic.chosen,
                choose,
                note: ui::count_label(shown, "row", "rows"),
            },
        )
    };
    let strip = Table::new(&Ink::under_strip(cx.theme(), ui::Surface::Island), &COLS)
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
        .map(|(_, e)| format!("The exchange could not be read: {e}"));
    let half = |which: Which| {
        let reading = match which {
            Which::Request => "Reading the request…",
            Which::Response => "Reading the response…",
        };
        let words = if g.exchange.is_none() {
            "This is demo data. It has no exchange to open."
        } else if let Some(e) = &failed {
            e.as_str()
        } else if shown.is_some() {
            "This exchange has no response."
        } else {
            reading
        };
        match shown {
            Some(d) => Half::read(&d.view, which, tr.detail_rev, words)
                .status(crate::panes::history::detail::status_of(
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
        .build(cx)
        .grow(1.0)
        .h(0.0)
        .min_h(PAIR_MIN_H);

    let value = tr.revealed.clone().unwrap_or_else(|| g.sample.clone());
    let reveal_button = if tr.revealed.is_some() {
        ui::button(cx, "privacy-hide", "Hide value", Kind::Quiet)
            .icon(Builtin::EyeOff)
            .on_press(|app: &mut App, _| app.privacy.traffic.revealed = None)
            .build(cx)
    } else {
        ui::button(cx, "privacy-reveal", "Reveal value", Kind::Quiet)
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
        "Ignore on this path",
        Kind::Quiet,
    )
    .on_press(ignore_path)
    .build(cx);
    let ignore_host_btn = ui::button(
        cx,
        "privacy-ignore-host",
        "Ignore on this host",
        Kind::Quiet,
    )
    .on_press(ignore_host)
    .build(cx);
    let narrow = Size::of(width) != Size::Wide;
    let (actions, action_bar) = if narrow {
        let bar = ui::toolbar("privacy-detail-bar", width)
            .start(Item::new(
                reveal_button,
                ui::control_w(t, "Reveal value", true),
            ))
            .start(
                Item::new(
                    ignore_path_btn,
                    ui::control_w(t, "Ignore on this path", false),
                )
                .fold(
                    1,
                    MenuOption::new("Ignore on this path").on_press(ignore_path),
                ),
            )
            .start(
                Item::new(
                    ignore_host_btn,
                    ui::control_w(t, "Ignore on this host", false),
                )
                .fold(
                    2,
                    MenuOption::new("Ignore on this host").on_press(ignore_host),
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
        Some(label(g.category)),
        Some(&format!(
            "{} · {}",
            g.confidence().label(),
            place_label(g.dir, g.part)
        )),
        None,
        actions,
    );
    let facts = ui::strip(cx, "privacy-detail-facts")
        .child(ui::form::fact(t, "Value", value))
        .child(ui::form::fact(
            t,
            "Seen",
            format!(
                "{} on {}{} · {} to {}",
                ui::count_label(g.count as usize, "time", "times"),
                g.host,
                g.path,
                ui::utc_stamp(g.first_ms),
                ui::utc_stamp(g.last_ms)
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

/// The least the messages keep under the facts: in a low window the detail scrolls to them.
const PAIR_MIN_H: f32 = 200.0;

// ---- The tab ------------------------------------------------------------------------------

/// The segmented switch between what the tab shows.
pub(super) fn switch(cx: &Cx, current: View) -> Item<App> {
    let labels = ["Matches", "Pre-consent audit"];
    let w =
        ui::control_w(cx.theme(), labels[1], false) + ui::control_w(cx.theme(), labels[0], false);
    let seg = ui::segmented("privacy-traffic-view", "What to show", labels)
        .selected(Some(usize::from(current == View::PreConsent)))
        .on_select(|app: &mut App, _, i| {
            app.privacy.traffic.view = if i == 1 {
                View::PreConsent
            } else {
                View::Matches
            };
        })
        .build(cx);
    Item::new(seg, w + 8.0)
}

pub(super) fn view(app: &App, cx: &Cx) -> El<App> {
    match app.privacy.traffic.view {
        View::Matches => matches(app, cx),
        View::PreConsent => lineage::preconsent(app, cx),
    }
}

fn scan_label(app: &App) -> &'static str {
    let r = &app.privacy.traffic.results;
    if r.key != scan_key(app) || r.cursor == 0 {
        "Scan traffic"
    } else if r.finished {
        "Scan new traffic"
    } else {
        "Resume scan"
    }
}

fn matches(app: &App, cx: &Cx) -> El<App> {
    let t = cx.theme();
    let st = &app.privacy;
    let tr = &st.traffic;
    let width = app.pane_width(cx, Pane::Privacy);
    let busy = tr.phase != Phase::Idle;

    let scan_words = if busy { "Stop scan" } else { scan_label(app) };
    let scan = if busy {
        ui::button(cx, "privacy-scan", scan_words, Kind::Quiet)
            .disabled(tr.phase == Phase::Stopping)
            .on_press(|app: &mut App, _| stop(app))
            .build(cx)
    } else {
        ui::button(cx, "privacy-scan", scan_words, Kind::Primary)
            .on_press(|app: &mut App, _| start(app, false))
            .build(cx)
    };
    let windows: Vec<&str> = Window::ALL.iter().map(|w| w.label()).collect();
    let window_w = ui::tool::select_w(t, &windows, 180.0);
    let window = ui::select("privacy-window", "Time")
        .options(windows)
        .selected(
            Window::ALL
                .iter()
                .position(|&w| w == st.saved.filter.window),
        )
        .open(tr.window_open)
        .on_open(|app: &mut App, open| app.privacy.traffic.window_open = open)
        .on_choose(|app: &mut App, i| {
            app.privacy.traffic.window_open = false;
            if let Some(&w) = Window::ALL.get(i) {
                app.privacy.saved.filter.window = w;
                saved_changed(app);
            }
        })
        .max_w(window_w)
        .build(cx);
    let host = ui::field(
        cx,
        "privacy-host",
        "Host contains",
        st.saved.filter.host.clone(),
    )
    .placeholder("Host contains")
    .on_change(|app: &mut App, _, v| {
        app.privacy.saved.filter.host = v;
        saved_changed(app);
    })
    .build(cx);
    let scope = ui::chip_toggle(
        cx,
        "privacy-scope",
        "In scope only",
        st.saved.filter.in_scope_only,
    )
    .on_change(|app: &mut App, _, on| {
        app.privacy.saved.filter.in_scope_only = on;
        saved_changed(app);
    })
    .build(cx);
    let scope_w = ui::control_w(t, "In scope only", false);
    let active = st.saved.types_off.len() + st.saved.ignores.len();
    let more_clear = MenuOption::new("Clear results")
        .icon(Builtin::Trash)
        .disabled(busy || tr.results.groups.is_empty())
        .on_press(|app: &mut App, _| clear_results(app));
    let more_rescan = MenuOption::new("Scan all traffic again")
        .disabled(busy)
        .on_press(|app: &mut App, _| start(app, true));
    let on_scope = st.saved.filter.in_scope_only;
    let scope = Item::new(scope, scope_w).fold(
        1,
        MenuOption::new("In scope only")
            .checked(on_scope)
            .on_press(move |app: &mut App, _| {
                app.privacy.saved.filter.in_scope_only = !on_scope;
                saved_changed(app);
            }),
    );
    let scan = Item::new(scan, ui::control_w(t, "Scan new traffic", false)).fold(
        3,
        MenuOption::new(scan_words)
            .disabled(busy && tr.phase == Phase::Stopping)
            .on_press(move |app: &mut App, _| if busy { stop(app) } else { start(app, false) }),
    );
    let filter_panel = (tr.panel == Panel::Filter).then(|| filter_panel(app, cx));
    let set_panel = |app: &mut App, on: bool| {
        app.privacy.traffic.panel = if on { Panel::Filter } else { Panel::None }
    };
    let two_rows = Size::of(width) != Size::Wide;
    let bar = if two_rows {
        let top = ui::toolbar("privacy-pii-bar", width)
            .start(switch(cx, View::Matches))
            .start(scan)
            .filter(cx, "privacy-filter", active, set_panel, filter_panel)
            .more(more_rescan)
            .more(more_clear)
            .build(app, cx);
        let find = ui::toolbar("privacy-pii-find-bar", width)
            .start(Item::fill(host, 120.0))
            .start(Item::new(window, window_w))
            .start(scope)
            .build(app, cx);
        col().w_full().child(top).child(find)
    } else {
        ui::toolbar("privacy-pii-bar", width)
            .start(switch(cx, View::Matches))
            .start(scan)
            .start(Item::fill(host, 120.0))
            .start(Item::new(window, window_w))
            .start(scope)
            .filter(cx, "privacy-filter", active, set_panel, filter_panel)
            .more(more_rescan)
            .more(more_clear)
            .build(app, cx)
    };
    let below = app.below_toolbar(cx, Pane::Privacy) - if two_rows { bar_h(t) } else { 0.0 };

    let mut out = col().key("privacy-pii").w_full().h_full().child(bar);
    if st.demo {
        out = out.child(super::demo_banner(cx));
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
            "Resize the table and the exchange",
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

/// One toolbar row's height.
fn bar_h(t: &weft::Theme) -> f32 {
    ui::Tokens::of(t).control_h + 2.0 * ui::space::SM
}

fn empty(app: &App, cx: &Cx) -> El<App> {
    let has_traffic = app.privacy.traffic.results.scanned > 0;
    let (title, words) = if has_traffic {
        (
            "No personal data found",
            "The scan read the exchanges and found nothing the detectors recognise. Detection covers cards, IBANs, social security numbers, emails, phone numbers, IP addresses, dates of birth and medical or biometric context.",
        )
    } else {
        (
            "Nothing scanned yet",
            "Scan traffic reads the exchanges in this workspace for card numbers, IBANs, emails and other personal data, and lists where each sits. Values are masked.",
        )
    };
    let action = col()
        .gap(ui::space::SM)
        .align(Align::Center)
        .child(
            ui::button(cx, "privacy-scan-empty", "Scan traffic", Kind::Primary)
                .on_press(|app: &mut App, _| start(app, false))
                .build(cx),
        )
        .child(
            ui::button(cx, "privacy-demo-load", "Load demo data", Kind::Ghost)
                .on_press(|app: &mut App, _| super::load_demo(app))
                .build(cx),
        );
    ui::empty_state(cx, "privacy-pii-empty", title, Some(words), Some(action))
}

fn progress(app: &App, cx: &Cx) -> El<App> {
    let t = cx.theme();
    let tk = Tokens::of(t);
    let tr = &app.privacy.traffic;
    let frac = (tr.total > 0).then(|| (tr.run_scanned as f64 / tr.total as f64).clamp(0.0, 1.0));
    let words = if tr.phase == Phase::Stopping {
        "Stopping after this exchange…".to_string()
    } else if tr.total > 0 {
        format!("Read {} of {} exchanges", tr.run_scanned, tr.total)
    } else {
        "Reading exchanges…".to_string()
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
            ProgressBar::new("privacy-progress-bar", "Scan progress")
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
            &format!("The scan failed: {e}"),
            |app: &mut App, _| {
                start(app, false);
            },
        );
    }
    let r = &tr.results;
    let mut words = if r.key != scan_key(app) {
        "The filters changed since this scan. Scan traffic starts over with them.".to_string()
    } else if r.finished {
        format!(
            "Read {} exchanges. Scan new traffic reads only what arrived since.",
            r.scanned
        )
    } else {
        format!(
            "Read {} exchanges so far. Resume scan goes on where it stopped.",
            r.scanned
        )
    };
    if r.cut {
        words.push_str(&format!(" Only the first {MAX_GROUPS} rows are kept."));
    }
    ui::tool::note(cx, "privacy-scan-note", &words, None)
}

// ---- Filter: types and rules --------------------------------------------------------------

fn filter_panel(app: &App, cx: &Cx) -> El<App> {
    let t = cx.theme();
    let saved = &app.privacy.saved;
    let mut types = ui::option_list("privacy-types", "Look for");
    for &c in &CATEGORIES {
        types = types.option(
            format!("privacy-type-{}", super::model::code(c)),
            label(c),
            if super::model::checksummed(c) {
                "Checked by its checksum: high confidence"
            } else {
                "Matched by its shape: medium confidence"
            },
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
        .child(ui::text::body_strong(t, "Ignore rules"));
    if saved.ignores.is_empty() {
        rules = rules.child(
            ui::text::label(t, "None. Choose a row and use Ignore on this path or host.")
                .max_lines(3),
        );
    }
    for (i, rule) in saved.ignores.iter().enumerate() {
        rules = rules.child(
            row()
                .key(format!("privacy-rule-{i}"))
                .w_full()
                .gap(ui::space::SM)
                .align(Align::Center)
                .child(
                    ui::text::body(t, rule.words())
                        .max_lines(2)
                        .min_w(0.0)
                        .grow(1.0),
                )
                .child(
                    ui::icon_button(
                        cx,
                        &format!("privacy-rule-remove-{i}"),
                        "Remove rule",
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
    ui::popover_panel("privacy-filter-panel", "privacy-filter", "Filter")
        .width(360.0)
        .child(types)
        .child(rules)
        .on_reset(
            !saved.types_off.is_empty() || !saved.ignores.is_empty(),
            |app: &mut App, _| {
                app.privacy.saved.types_off.clear();
                app.privacy.saved.ignores.clear();
                saved_changed(app);
            },
        )
        .on_close(|app: &mut App, _| app.privacy.traffic.panel = Panel::None)
        .build(cx)
}
