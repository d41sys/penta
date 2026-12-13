//! HTTP History, laid out as React's `HistoryPane`: search and chips, the HTTPQL bar with saved
//! filters, the filter and column panels, the action row, the host purge row and the count,
//! the grid, and the selected exchange's request and response side by side under it.
//!
//! Rows load a page of [`PAGE`] at a time as the grid scrolls near its end. Live updates follow
//! `apps/desktop/src/components/traffic/historyLive.ts`: a started exchange tails new rows by
//! id, a captured or failed one re-reads its row in place.

mod actions;
mod detail;
mod filter;
mod grid;
mod host;
mod snippet;
mod toolbar;

use std::collections::{BTreeSet, HashMap, HashSet};
use std::rc::Rc;

use penta_core::store::{
    TrafficPage, TrafficQueryFilter, TrafficQueryResult, TrafficQueryRow, TrafficSort,
    TrafficSortColumn,
};
use penta_core::{EventKind, WorkspaceEvent};
use weft::kit::{ContextMenuModel, Tone};
use weft::{Act, Cx, El, KeyEvent, col, row};

pub use actions::open_message_menu;
use detail::Mode;
use filter::{FilterPreset, HistoryFilter, SavedExpression};
use grid::{GridRow, Rows};
use host::HistoryDetail;

use crate::App;
use crate::panes::Pane;
use crate::ui;

/// Rows fetched per page, and the first page.
pub const PAGE: usize = 200;
/// Rows fetched per round when tailing new captures.
const TAIL_LIMIT: usize = 500;
/// Most rows a re-read of a non-id-sorted window fetches.
const WINDOW_CAP: usize = 5000;
/// The store rejects a bad HTTPQL expression with a message carrying this prefix.
const FILTER_ERROR_PREFIX: &str = "filter: ";

pub(crate) fn now_ms() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_millis() as i64)
}

/// The panel under the chips: none, the advanced filter, or the column chooser.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum Panel {
    #[default]
    None,
    Filter,
    Columns,
}

/// A note or tag list being typed in the row's Note cell.
pub struct NoteEdit {
    pub id: i64,
    pub tags: bool,
    pub text: String,
}

/// A select or folded view menu of the pane that is open.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Open {
    Expressions,
    Presets,
    Lang,
    RequestMode,
    ResponseMode,
}

pub struct State {
    /// Loaded rows in the grid's order.
    pub rows: Rows,
    /// Rows matching the query on the server, across all pages.
    pub total: u64,
    /// The chosen rows and the row the keys are on.
    pub grid: grid::Selection,
    /// The columns the grid shows.
    pub shown: grid::Shown,
    pub sort: TrafficSort,
    pub filter: HistoryFilter,
    pub panel: Panel,
    /// The selected exchange, once read.
    detail: Option<HistoryDetail>,
    /// Bumped each time `detail` changes; the detail lines' memos key on it.
    detail_rev: u64,
    /// The exchange being read for the detail, and the one wanted after it.
    detail_loading: Option<i64>,
    detail_wanted: Option<i64>,
    /// Bumped by each move of the selection by key; a wait that ends behind it reads nothing.
    detail_settle: u64,
    request_mode: Mode,
    response_mode: Mode,
    pub menu: ContextMenuModel,
    /// The row a context menu was opened on.
    pub menu_row: Option<i64>,
    note_edit: Option<NoteEdit>,
    /// What the HTTPQL field holds; applied on Enter.
    httpql_draft: String,
    /// The store's rejection of the applied expression.
    httpql_error: Option<String>,
    httpql_help: bool,
    expressions: Vec<SavedExpression>,
    expression_name: String,
    presets: Vec<FilterPreset>,
    preset_name: String,
    open: Option<Open>,
    snippet_lang: usize,
    purge_host: String,
    confirm_purge_all: bool,
    /// The "Filters and actions" panel of a compact pane is open.
    tools_open: bool,
    settings_loaded: bool,
    next_rev: u64,
    loaded: bool,
    paging: bool,
    /// Bumped by every reload; answers of an older query are dropped.
    generation: u64,
    live_busy: bool,
    want_tail: bool,
    want_settle: BTreeSet<i64>,
}

impl Default for State {
    fn default() -> Self {
        let mut shown = [false; grid::COLS.len()];
        grid::apply_columns(&mut shown, &grid::default_columns());
        State {
            rows: Vec::new(),
            total: 0,
            grid: grid::Selection::default(),
            shown,
            sort: TrafficSort::default(),
            filter: HistoryFilter::default(),
            panel: Panel::None,
            detail: None,
            detail_rev: 0,
            detail_loading: None,
            detail_wanted: None,
            detail_settle: 0,
            request_mode: Mode::Pretty,
            response_mode: Mode::Pretty,
            menu: ContextMenuModel::new(),
            menu_row: None,
            note_edit: None,
            httpql_draft: String::new(),
            httpql_error: None,
            httpql_help: false,
            expressions: Vec::new(),
            expression_name: String::new(),
            presets: Vec::new(),
            preset_name: String::new(),
            open: None,
            snippet_lang: 0,
            purge_host: String::new(),
            confirm_purge_all: false,
            tools_open: false,
            settings_loaded: false,
            next_rev: 0,
            loaded: false,
            paging: false,
            generation: 0,
            live_busy: false,
            want_tail: false,
            want_settle: BTreeSet::new(),
        }
    }
}

impl State {
    /// The exchange the detail shows: the row the keys are on when it is chosen, else the
    /// first chosen.
    pub fn selected(&self) -> Option<i64> {
        self.grid.current()
    }

    /// Every chosen exchange, in the grid's order.
    pub fn chosen(&self) -> Vec<i64> {
        self.rows
            .iter()
            .map(|r| r.data.record.id)
            .filter(|id| self.grid.contains(*id))
            .collect()
    }

    pub fn row(&self, id: i64) -> Option<&TrafficQueryRow> {
        self.rows
            .iter()
            .find(|r| r.data.record.id == id)
            .map(|r| &r.data)
    }

    pub fn selected_row(&self) -> Option<&TrafficQueryRow> {
        self.selected().and_then(|id| self.row(id))
    }

    fn wrap(&mut self, data: TrafficQueryRow) -> Rc<GridRow> {
        self.next_rev += 1;
        Rc::new(GridRow {
            data,
            rev: self.next_rev,
        })
    }

    /// Wraps `rows`, keeping the shown `GridRow` (and so its cached cells) of every row
    /// that did not change: a sort or a filter then lays out only what is new.
    fn wrap_all(&mut self, rows: Vec<TrafficQueryRow>) -> Rows {
        let shown: HashMap<i64, Rc<GridRow>> = self
            .rows
            .iter()
            .map(|r| (r.data.record.id, Rc::clone(r)))
            .collect();
        rows.into_iter()
            .map(|r| match shown.get(&r.record.id) {
                Some(old) if old.data == r => Rc::clone(old),
                _ => self.wrap(r),
            })
            .collect()
    }

    fn query(&self) -> TrafficQueryFilter {
        self.filter.to_native()
    }

    fn newest_loaded_id(&self) -> i64 {
        self.rows
            .iter()
            .map(|r| r.data.record.id)
            .max()
            .unwrap_or(0)
    }
}

pub fn opened(app: &mut App, act: &mut Act) {
    if !app.history.settings_loaded {
        actions::load_settings(app);
    }
    if !app.history.loaded {
        reload(app);
    }
    act.focus("history-grid");
}

/// Cmd+F: the search field takes the focus with its text selected.
pub fn focus_search(app: &mut App, act: &mut Act) {
    act.focus("history-search:input");
    act.set_selection(
        "history-search:input",
        0,
        app.history.filter.search.encode_utf16().count(),
    );
}

/// A query answer that failed: an HTTPQL rejection stays under the bar, the rest is a toast.
fn query_failed(app: &mut App, e: &str) {
    // The store says "invalid input: filter: <why>".
    match e.split_once(FILTER_ERROR_PREFIX) {
        Some((_, msg)) => app.history.httpql_error = Some(msg.to_string()),
        None => app.toast(Tone::Danger, format!("Traffic query failed: {e}")),
    }
}

/// Query from the first page again (the filter or the sort changed, or a purge).
pub fn reload(app: &mut App) {
    let Some(host) = app.host.clone() else { return };
    let h = &mut app.history;
    h.generation += 1;
    h.paging = true;
    h.want_tail = false;
    h.want_settle.clear();
    let generation = h.generation;
    let fut = host.query_traffic(
        h.query(),
        h.filter.in_scope_only,
        h.sort,
        TrafficPage {
            offset: 0,
            limit: PAGE,
        },
    );
    app.spawn(fut, move |app, _, result| {
        if app.history.generation != generation {
            return;
        }
        app.history.paging = false;
        match result {
            Ok(res) => {
                let h = &mut app.history;
                h.loaded = true;
                h.httpql_error = None;
                h.total = res.total;
                h.rows = h.wrap_all(res.rows);
                let loaded: HashSet<i64> = h.rows.iter().map(|r| r.data.record.id).collect();
                h.grid.keep(|id| loaded.contains(&id));
            }
            Err(e) => {
                app.history.loaded = true;
                query_failed(app, &e);
            }
        }
    });
}

/// Fetch the next page when there is one and nothing is loading.
/// Reads the next page; false when there is none to read or one is being read.
fn load_more(app: &mut App) -> bool {
    let Some(host) = app.host.clone() else {
        return false;
    };
    let h = &mut app.history;
    if h.paging || !h.loaded || h.rows.len() as u64 >= h.total {
        return false;
    }
    h.paging = true;
    let generation = h.generation;
    let fut = host.query_traffic(
        h.query(),
        h.filter.in_scope_only,
        h.sort,
        TrafficPage {
            offset: h.rows.len() as u64,
            limit: PAGE,
        },
    );
    app.spawn(fut, move |app, _, result| {
        if app.history.generation != generation {
            return;
        }
        app.history.paging = false;
        match result {
            Ok(res) => {
                let h = &mut app.history;
                let seen: HashSet<i64> = h.rows.iter().map(|r| r.data.record.id).collect();
                let fresh: Vec<TrafficQueryRow> = res
                    .rows
                    .into_iter()
                    .filter(|r| !seen.contains(&r.record.id))
                    .collect();
                // An empty page means rows vanished (purge) since the count; stop paging there.
                let empty = fresh.is_empty();
                let fresh = h.wrap_all(fresh);
                h.rows.extend(fresh);
                h.total = if empty {
                    h.rows.len() as u64
                } else {
                    res.total.max(h.rows.len() as u64)
                };
            }
            Err(e) => query_failed(app, &e),
        }
    });
    true
}

/// Bus events: a started exchange tails new rows, a finished one is re-read in place.
pub fn on_event(app: &mut App, _act: &mut Act, ev: &WorkspaceEvent) {
    let h = &mut app.history;
    match ev.kind {
        EventKind::TrafficExchangeStarted => h.want_tail = true,
        EventKind::TrafficExchangeCaptured | EventKind::TrafficExchangeFailed => {
            match ev
                .payload
                .get("traffic_id")
                .and_then(serde_json::Value::as_i64)
            {
                Some(id) => {
                    h.want_settle.insert(id);
                }
                None => h.want_tail = true,
            }
        }
        _ => return,
    }
    pump(app);
}

/// Run the next live update when none is in flight; one at a time, like the React grid's queue.
fn pump(app: &mut App) {
    let h = &mut app.history;
    if h.live_busy || !h.loaded {
        return;
    }
    if !h.want_settle.is_empty() {
        let ids: Vec<i64> = std::mem::take(&mut h.want_settle).into_iter().collect();
        settle(app, ids);
    } else if h.want_tail {
        h.want_tail = false;
        tail(app);
    }
}

fn tail(app: &mut App) {
    let Some(host) = app.host.clone() else { return };
    let h = &mut app.history;
    h.live_busy = true;
    let generation = h.generation;
    let descending = h.sort.descending;
    if h.sort.column != TrafficSortColumn::Id {
        // New rows can land anywhere in a non-id order: re-read the loaded window.
        let want = h.rows.len().clamp(PAGE, WINDOW_CAP);
        let fut = host.query_traffic(
            h.query(),
            h.filter.in_scope_only,
            h.sort,
            TrafficPage {
                offset: 0,
                limit: want,
            },
        );
        app.spawn(fut, move |app, _, result| {
            app.history.live_busy = false;
            if app.history.generation == generation
                && let Ok(res) = result
            {
                let h = &mut app.history;
                h.rows = h.wrap_all(res.rows);
                h.total = res.total;
            }
            pump(app);
        });
        return;
    }
    let filter = TrafficQueryFilter {
        after_id: Some(h.newest_loaded_id()),
        ..h.query()
    };
    let fut = host.query_traffic(
        filter,
        h.filter.in_scope_only,
        TrafficSort {
            column: TrafficSortColumn::Id,
            descending: false,
        },
        TrafficPage {
            offset: 0,
            limit: TAIL_LIMIT,
        },
    );
    app.spawn(fut, move |app, _, result| {
        app.history.live_busy = false;
        if app.history.generation == generation
            && let Ok(batch) = result
            && merge_tail(&mut app.history, batch, descending)
        {
            app.history.want_tail = true;
        }
        pump(app);
    });
}

/// Merge a tail batch (rows newer than the newest loaded, id ascending) into an id-sorted
/// window. True when the server holds more new rows than the batch carried.
fn merge_tail(h: &mut State, batch: TrafficQueryResult, descending: bool) -> bool {
    if !descending && (h.rows.len() as u64) < h.total {
        // An ascending window that is not fully loaded receives new rows through paging.
        h.total = h.rows.len() as u64 + batch.total;
        return false;
    }
    let more = batch.total > batch.rows.len() as u64 && !batch.rows.is_empty();
    let seen: HashSet<i64> = h.rows.iter().map(|r| r.data.record.id).collect();
    let fresh: Vec<TrafficQueryRow> = batch
        .rows
        .into_iter()
        .filter(|r| !seen.contains(&r.record.id))
        .collect();
    h.total += fresh.len() as u64;
    let fresh = h.wrap_all(fresh);
    if descending {
        let old = std::mem::take(&mut h.rows);
        h.rows = fresh.into_iter().rev().chain(old).collect();
    } else {
        h.rows.extend(fresh);
    }
    more
}

/// Re-read rows `ids` (an exchange finished, an annotation changed).
fn settle(app: &mut App, ids: Vec<i64>) {
    let Some(host) = app.host.clone() else { return };
    let h = &mut app.history;
    h.live_busy = true;
    let generation = h.generation;
    let filter = TrafficQueryFilter {
        ids: Some(ids.clone()),
        ..h.query()
    };
    let page = TrafficPage {
        offset: 0,
        limit: ids.len(),
    };
    let fut = host.query_traffic(filter, h.filter.in_scope_only, h.sort, page);
    app.spawn(fut, move |app, _, result| {
        app.history.live_busy = false;
        if app.history.generation == generation
            && let Ok(res) = result
        {
            let h = &mut app.history;
            let newest = h.newest_loaded_id();
            if res.rows.iter().any(|r| r.record.id > newest) {
                // A finish whose start this grid never saw is a new row: page it in by id.
                h.want_tail = true;
            }
            upsert_rows(h, &ids, res.rows);
            if let Some(id) = h.selected().filter(|id| ids.contains(id)) {
                actions::load_detail(app, id);
            }
        }
        pump(app);
    });
}

/// Re-read rows `ids` into the window: a loaded row is replaced in place or leaves when the
/// query no longer returns it; a returned row that is not loaded joins an id-sorted window when
/// its id falls inside the loaded range.
fn upsert_rows(h: &mut State, ids: &[i64], fetched: Vec<TrafficQueryRow>) {
    let asked: HashSet<i64> = ids.iter().copied().collect();
    let mut unplaced: HashMap<i64, TrafficQueryRow> =
        fetched.into_iter().map(|r| (r.record.id, r)).collect();
    let newest = h.newest_loaded_id();
    let oldest = h
        .rows
        .iter()
        .map(|r| r.data.record.id)
        .min()
        .unwrap_or(newest);
    let loaded_to_the_end = h.rows.len() as u64 >= h.total;
    let before = h.rows.len();
    let old = std::mem::take(&mut h.rows);
    for r in old {
        if !asked.contains(&r.data.record.id) {
            h.rows.push(r);
        } else if let Some(next) = unplaced.remove(&r.data.record.id) {
            let next = h.wrap(next);
            h.rows.push(next);
        }
    }
    h.total = h.total.saturating_sub((before - h.rows.len()) as u64);
    if h.sort.column != TrafficSortColumn::Id || unplaced.is_empty() || before == 0 {
        return;
    }
    let descending = h.sort.descending;
    let joins: Vec<TrafficQueryRow> = unplaced
        .into_values()
        .filter(|r| {
            r.record.id < newest && (!descending || loaded_to_the_end || r.record.id > oldest)
        })
        .collect();
    if joins.is_empty() {
        return;
    }
    h.total += joins.len() as u64;
    let joins = h.wrap_all(joins);
    h.rows.extend(joins);
    h.rows.sort_by(|a, b| {
        let (a, b) = (a.data.record.id, b.data.record.id);
        if descending { b.cmp(&a) } else { a.cmp(&b) }
    });
}

/// Cmd+F focuses the search, Escape clears it (React's `resolveHistoryFilterShortcut`), for
/// keys that reach the pane unhandled.
fn on_key(app: &mut App, act: &mut Act, ev: &KeyEvent) -> bool {
    if ev.mods.cmd && !ev.mods.alt && ev.key.eq_ignore_ascii_case("f") {
        focus_search(app, act);
        return true;
    }
    act.view_unchanged();
    false
}

pub fn view(app: &App, cx: &Cx) -> El<App> {
    let t = cx.theme();
    let tk = ui::Tokens::of(t);
    let h = &app.history;
    let width = app.pane_width(cx, Pane::History);
    let compact = app.pane_size(cx, Pane::History) == ui::Size::Compact;
    let nothing_captured =
        h.loaded && h.total == 0 && h.rows.is_empty() && h.filter.describe().is_empty();
    // The grid keeps its header and four rows, the request and response a header and a few
    // lines; what is left is shared 44 to 56 (React's `wb-split-v`), neither resizable.
    let grid_min = 5.0 * tk.row_h;
    let detail_min = 4.0 * tk.row_h + tk.block;
    let body = if nothing_captured {
        grid::region(app, cx).grow(1.0).h(0.0)
    } else {
        let side_size = ui::Size::of(if compact { width } else { width / 2.0 });
        let request = detail::side(app, cx, true, side_size);
        let response = detail::side(app, cx, false, side_size);
        // Side by side, or in a compact pane the request over the response in a scroll, each
        // as high as the least the detail gets.
        let exchange = if compact {
            col()
                .scroll_y()
                .child(request.h(detail_min).shrink(0.0))
                .child(ui::divider(t))
                .child(response.h(detail_min).shrink(0.0))
        } else {
            row()
                .child(request.w(0.0).grow(1.0))
                .child(ui::vdivider(t))
                .child(response.w(0.0).grow(1.0))
        };
        col()
            .grow(1.0)
            .h(0.0)
            .w_full()
            .child(
                grid::region(app, cx)
                    .w_full()
                    .grow(44.0)
                    .h(0.0)
                    .min_h(grid_min),
            )
            .child(ui::divider(t))
            .child(
                exchange
                    .key("history-exchange")
                    .w_full()
                    .grow(56.0)
                    .h(0.0)
                    .min_h(detail_min),
            )
    };
    let mut pane = col()
        .key("history-pane")
        .w_full()
        .h_full()
        .on_key_with(on_key)
        .child(toolbar::view(app, cx));
    if let Some(panel) = toolbar::tools_panel(app, cx) {
        // It gives up height first: it scrolls rather than squeeze the grid or the detail
        // under their least (the row above, three hairlines).
        let pane_h = crate::shell::pane_body_size(app, cx, Pane::History).map_or(0.0, |(_, h)| h);
        let room = pane_h - tk.control_h - 2.0 * ui::space::SM - grid_min - detail_min - 3.0;
        pane = pane
            .child(ui::divider(t))
            .child(panel.max_h(room.max(0.0)).shrink(0.0).scroll_y());
    }
    pane = pane.child(ui::divider(t)).child(body);
    for overlay in toolbar::overlays(app, cx) {
        pane = pane.child(overlay);
    }
    pane
}
