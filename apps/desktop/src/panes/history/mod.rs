//! HTTP History: one toolbar row (search, the count, Filter, Table settings, More), the grid,
//! and the selected exchange's request and response side by side under it.
//!
//! Rows load a page of [`PAGE`] at a time as the grid scrolls near its end. A started exchange
//! tails new rows by id, and a captured or failed one re-reads its row in place.

pub(crate) mod actions;
pub mod detail;
mod filter;
mod filter_panel;
mod grid;
mod host;
mod toolbar;

use std::collections::{BTreeSet, HashMap, HashSet};
use std::rc::Rc;

use penta_core::store::{
    TrafficPage, TrafficQueryFilter, TrafficQueryResult, TrafficQueryRow, TrafficSort,
    TrafficSortColumn,
};
use penta_core::{EventKind, WorkspaceEvent};
use weft::kit::{ContextMenuModel, Tone};
use weft::{Act, Cx, El, col};

pub use actions::apply_expression;
use detail::Mode;
pub use filter::expression_error;
use filter::{FilterPreset, HistoryFilter, SavedExpression};
use grid::{GridRow, Rows};
pub use host::HistoryDetail;

use crate::App;
use crate::panes::Pane;
use crate::ui::{self, FadeScroll};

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

/// The toolbar's open panel: none, Filter, Table settings, or Purge host.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum Panel {
    #[default]
    None,
    Filter,
    Columns,
    Purge,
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
    /// The request's and the response's message menus.
    pub request_menu: ContextMenuModel,
    pub response_menu: ContextMenuModel,
    /// The grid's share of the body's height, and the request's of the detail's width.
    split_ratio: ui::SplitState,
    side_ratio: ui::SplitState,
    purge_host: String,
    confirm_purge_all: bool,
    /// The exchanges a Delete of more than one waits on confirmation for.
    confirm_delete: Vec<i64>,
    /// The filter as it was when the Filter panel opened, for Revert changes.
    filter_opened: Option<HistoryFilter>,
    settings_loaded: bool,
    /// Why the last query failed (not an HTTPQL rejection, which shows under its field).
    error: Option<String>,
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
            request_menu: ContextMenuModel::new(),
            response_menu: ContextMenuModel::new(),
            split_ratio: ui::SplitState::new(0.44),
            side_ratio: ui::SplitState::new(0.5),
            purge_host: String::new(),
            confirm_purge_all: false,
            confirm_delete: Vec::new(),
            filter_opened: None,
            settings_loaded: false,
            error: None,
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

    /// A row that left the window (a new query, a re-read it no longer matches) is no longer
    /// chosen: the detail and the actions follow only rows the grid shows.
    fn keep_loaded_choice(&mut self) {
        let loaded: HashSet<i64> = self.rows.iter().map(|r| r.data.record.id).collect();
        self.grid.keep(|id| loaded.contains(&id));
    }

    /// The first page of a new query. The query ran with the expression in force, so the
    /// reason under the field stays while the field holds a different one that does not parse.
    fn reloaded(&mut self, res: TrafficQueryResult) {
        self.loaded = true;
        let draft = self.httpql_draft.trim();
        self.httpql_error = if draft == self.filter.expression {
            None
        } else {
            filter::expression_error(draft)
        };
        self.total = res.total;
        self.rows = self.wrap_all(res.rows);
        self.keep_loaded_choice();
    }

    /// The loaded window read again in a non-id order. A chosen row missing from it is gone
    /// when the window holds every matching row; otherwise new rows may only have pushed it
    /// past the edge, so it stays chosen and is returned for the store to confirm.
    fn reread_window(&mut self, res: TrafficQueryResult) -> Vec<i64> {
        self.rows = self.wrap_all(res.rows);
        self.total = res.total;
        let loaded: HashSet<i64> = self.rows.iter().map(|r| r.data.record.id).collect();
        let beyond: Vec<i64> = if self.total > self.rows.len() as u64 {
            self.grid.ids().filter(|id| !loaded.contains(id)).collect()
        } else {
            Vec::new()
        };
        self.grid
            .keep(|id| loaded.contains(&id) || beyond.contains(&id));
        beyond
    }

    /// The store's answer for rows `asked` (re-read, or left past the window's edge): the
    /// chosen ones it no longer returns (gone, or no longer matching) stop being chosen.
    fn confirm_beyond_edge(&mut self, asked: &[i64], found: &[i64]) {
        self.grid
            .keep(|id| !asked.contains(&id) || found.contains(&id));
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
    } else {
        pump(app);
    }
    act.focus("history-grid");
}

/// A query answer that failed: an HTTPQL rejection stays under the bar, the rest is a toast.
fn query_failed(app: &mut App, e: &str) {
    // The store says "invalid input: filter: <why>".
    match e.split_once(FILTER_ERROR_PREFIX) {
        Some((_, msg)) => app.history.httpql_error = Some(msg.to_string()),
        // Without rows the grid's place says what failed, beside Retry.
        None if app.history.rows.is_empty() => app.history.error = Some(e.to_string()),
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
                app.history.error = None;
                app.history.reloaded(res);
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

/// The bus dropped events: read the new rows and every loaded row that still waits for its
/// answer, through the same queue, so the selection and the loaded pages stay.
pub fn on_lag(app: &mut App) {
    let h = &mut app.history;
    h.want_tail = true;
    let pending = h
        .rows
        .iter()
        .filter(|r| r.data.record.state == penta_core::TrafficState::Pending)
        .map(|r| r.data.record.id);
    h.want_settle.extend(pending);
    pump(app);
}

/// The annotations of exchanges `ids` changed (the message menu's Highlight): re-read the
/// loaded ones.
pub fn annotated(app: &mut App, ids: &[i64]) {
    let h = &mut app.history;
    let loaded: HashSet<i64> = h.rows.iter().map(|r| r.data.record.id).collect();
    h.want_settle
        .extend(ids.iter().copied().filter(|id| loaded.contains(id)));
    pump(app);
}

/// Run the next live update when none is in flight; one at a time, like the React grid's queue.
fn pump(app: &mut App) {
    // A grid nobody sees is brought up to date when it comes back, not row by row meanwhile.
    if !app.pane_visible(Pane::History) {
        return;
    }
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
                let beyond = app.history.reread_window(res);
                if !beyond.is_empty() {
                    confirm_beyond_edge(app, beyond);
                }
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

/// Ask the store whether chosen rows `ids`, which a window re-read left past its edge, still
/// match the query; those it no longer returns stop being chosen.
fn confirm_beyond_edge(app: &mut App, ids: Vec<i64>) {
    let Some(host) = app.host.clone() else { return };
    let h = &app.history;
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
        if app.history.generation == generation
            && let Ok(res) = result
        {
            let found: Vec<i64> = res.rows.iter().map(|r| r.record.id).collect();
            app.history.confirm_beyond_edge(&ids, &found);
        }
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
            let found: Vec<i64> = res.rows.iter().map(|r| r.record.id).collect();
            upsert_rows(h, &ids, res.rows);
            h.confirm_beyond_edge(&ids, &found);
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

/// The island header's action: send the selected exchange to Repeater.
pub fn header_actions(app: &App, cx: &Cx) -> Vec<El<App>> {
    let selected = app.history.selected();
    vec![
        ui::chrome_button(
            "history-to-repeater",
            "Send to Repeater",
            weft::Builtin::Send,
        )
        .disabled(selected.is_none())
        .on_press(move |s: &mut App, act| actions::send_to_repeater(s, act, selected))
        .build(cx)
        .tooltip("Send to Repeater"),
    ]
}

pub fn view(app: &App, cx: &Cx) -> El<App> {
    let t = cx.theme();
    let tk = ui::Tokens::of(t);
    let h = &app.history;
    let width = app.pane_width(cx, Pane::History);
    let compact = app.pane_size(cx, Pane::History) == ui::Size::Compact;
    // The grid over the exchange, shared 44 to 56 (React's `wb-split-v`) until the divider is
    // dragged; in a compact pane the request over the response in a scroll, each as high as
    // the least the detail gets.
    let detail_min = 4.0 * tk.row_h + tk.block;
    // Without rows the grid's place (loading, error, empty) takes the whole body.
    let body = if h.rows.is_empty() {
        grid::region(app, cx).w_full().grow(1.0).h(0.0)
    } else {
        let split = ui::split(
            "history-split",
            "Resize traffic and detail",
            &h.split_ratio,
            (width, app.below_toolbar(cx, Pane::History)),
        )
        .axis(ui::Axis::Vertical)
        .bounds(0.2, 0.8);
        let sides = ui::split(
            "history-sides",
            "Resize request and response",
            &h.side_ratio,
            split.layout().second,
        )
        .bounds(0.25, 0.75);
        let l = sides.layout();
        let size_of = |w: f32| ui::Size::of(if compact { width } else { w });
        let request = detail::side(app, cx, true, size_of(l.first.0));
        let response = detail::side(app, cx, false, size_of(l.second.0));
        let exchange = if compact {
            col()
                .fade_scroll_y(cx, "history-exchange", ui::Surface::Island)
                .child(request.h(detail_min).shrink(0.0))
                .child(ui::divider(t))
                .child(response.h(detail_min).shrink(0.0))
        } else {
            sides.build(cx, request, response, |s| &mut s.history.side_ratio)
        };
        split
            .build(
                cx,
                grid::region(app, cx),
                exchange.key("history-exchange"),
                |s| &mut s.history.split_ratio,
            )
            .w_full()
            .grow(1.0)
            .h(0.0)
    };
    let mut pane = col()
        .key("history-pane")
        .w_full()
        .h_full()
        .child(toolbar::view(app, cx))
        .child(body);
    for overlay in toolbar::overlays(app, cx) {
        pane = pane.child(overlay);
    }
    pane
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::actions::apply_expression;
    use crate::App;
    use crate::backend::workspace_catalog::create_workspace_dir;
    use penta_core::store::TrafficQueryResult;

    fn page(total: u64) -> TrafficQueryResult {
        TrafficQueryResult {
            rows: Vec::new(),
            total,
        }
    }

    #[test]
    fn a_preset_saved_before_text_left_other_keeps_matching_text() {
        use super::filter::{FilterPreset, HistoryFilter, parse_presets};
        use penta_core::store::MimeClass;
        let old = r#"[{"name":"Other","filter":{"mimeClasses":["other"]}}]"#;
        assert_eq!(
            parse_presets(old)[0].filter.mime_classes,
            vec![MimeClass::Other, MimeClass::Text]
        );
        // Saved again (or saved new), "other" means other alone.
        let saved = serde_json::to_string(&vec![FilterPreset {
            name: "Other".to_string(),
            filter: HistoryFilter {
                mime_classes: vec![MimeClass::Other],
                ..HistoryFilter::default()
            },
        }])
        .unwrap();
        assert_eq!(
            parse_presets(&saved)[0].filter.mime_classes,
            vec![MimeClass::Other]
        );
    }

    #[test]
    fn a_reload_keeps_the_reason_of_a_rejected_expression() {
        let temp = tempfile::tempdir().unwrap();
        let dir = create_workspace_dir(&temp.path().join("w"), "W").unwrap();
        let mut app = App::new(&dir, true);
        apply_expression(&mut app, "status >= 500");
        apply_expression(&mut app, "stauts >= 500");
        // A chip, a sort or a search reloads with the expression in force: the typo in the
        // field keeps its reason.
        app.history.reloaded(page(3));
        assert!(app.history.httpql_error.is_some());

        // The field back on the expression in force: nothing to flag.
        app.history.httpql_draft = "status >= 500".to_string();
        app.history.reloaded(page(3));
        assert_eq!(app.history.httpql_error, None);
    }

    #[test]
    fn a_selected_row_pushed_past_the_window_edge_stays_selected() {
        let temp = tempfile::tempdir().unwrap();
        let dir = create_workspace_dir(&temp.path().join("w"), "W").unwrap();
        let mut app = App::new(&dir, true);
        app.history.grid.select_only(7);

        // The store holds more matching rows than the window: row 7 may sit just past the
        // edge, so it stays chosen until the store says whether it still matches.
        let beyond = app.history.reread_window(page(5));
        assert_eq!(beyond, vec![7]);
        assert_eq!(app.history.selected(), Some(7));
        app.history.confirm_beyond_edge(&beyond, &[7]);
        assert_eq!(app.history.selected(), Some(7));
        app.history.confirm_beyond_edge(&beyond, &[]);
        assert_eq!(app.history.selected(), None);

        // A window that holds every matching row: a missing row is really gone.
        app.history.grid.select_only(7);
        assert!(app.history.reread_window(page(0)).is_empty());
        assert_eq!(app.history.selected(), None);
    }

    #[test]
    fn a_rejected_expression_keeps_the_filter_in_force() {
        let temp = tempfile::tempdir().unwrap();
        let dir = create_workspace_dir(&temp.path().join("w"), "W").unwrap();
        let mut app = App::new(&dir, true);
        apply_expression(&mut app, "status >= 500");
        assert_eq!(app.history.filter.expression, "status >= 500");

        // The typo stays in the field with its reason; rows, summary and the live updates keep
        // querying with the last good expression.
        apply_expression(&mut app, "stauts >= 500");
        assert_eq!(app.history.httpql_draft, "stauts >= 500");
        assert!(
            app.history
                .httpql_error
                .as_deref()
                .is_some_and(|e| e.starts_with("unknown field 'stauts' at column 1"))
        );
        assert_eq!(app.history.filter.expression, "status >= 500");
        assert_eq!(app.history.filter.describe(), vec!["code: status >= 500"]);

        // Clearing takes the reason away as well as the expression.
        apply_expression(&mut app, "");
        assert_eq!(app.history.httpql_error, None);
        assert_eq!(app.history.filter.expression, "");
    }
}
