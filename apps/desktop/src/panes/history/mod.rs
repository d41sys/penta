//! HTTP History: one toolbar row (search, the count, Filter, Table settings, More), the grid,
//! and the selected exchange's request and response side by side under it.
//!
//! The same table, filter panel, column choice and message pair are the Logger of Analytics &
//! Logs: a second [`State`] named by [`Log::Logger`], which adds only the Live and Paused
//! switch. Everything here takes the [`Log`] it works on.
//!
//! Rows load a page of [`PAGE`] at a time as the grid scrolls near its end. A started exchange
//! tails new rows by id, and a captured or failed one re-reads its row in place.

pub(crate) mod actions;
pub mod detail;
mod filter;
mod filter_panel;
mod grid;
mod har_export;
pub(crate) mod host;
mod import;
mod own;
mod refused;
mod toolbar;
mod values;

use std::collections::{BTreeSet, HashMap, HashSet};
use std::rc::Rc;

use domain::store::{
    TrafficPage, TrafficQueryFilter, TrafficQueryResult, TrafficQueryRow, TrafficSort,
    TrafficSortColumn,
};
use domain::{EventKind, WorkspaceEvent};
use weft::kit::{ContextMenuModel, Tone};
use weft::{Act, Cx, El, col};

pub use filter::tool_name;
use filter::{FilterPreset, HistoryFilter, SavedExpression};
use grid::{GridRow, Rows};
use har_export::HarRows;
pub use host::HistoryDetail;
pub use import::on_file_choice;

use crate::App;
use crate::panes::Pane;
use crate::panes::editor::pair;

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

/// Which of the two tables a function works on: HTTP History, or the Logger sub-tab of
/// Analytics & Logs. Each has its own [`State`], keys (`history-…`, `dashboard-logger-…`),
/// saved columns and saved filters.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Log {
    History,
    Logger,
}

impl Log {
    pub const ALL: [Log; 2] = [Log::History, Log::Logger];

    pub fn of(self, app: &App) -> &State {
        match self {
            Log::History => &app.history,
            Log::Logger => &app.logger,
        }
    }

    pub fn of_mut(self, app: &mut App) -> &mut State {
        match self {
            Log::History => &mut app.history,
            Log::Logger => &mut app.logger,
        }
    }

    /// The start of every key of this table.
    pub const fn prefix(self) -> &'static str {
        match self {
            Log::History => "history",
            Log::Logger => "dashboard-logger",
        }
    }

    /// `<prefix>-<tail>`.
    pub fn key(self, tail: &str) -> String {
        format!("{}-{tail}", self.prefix())
    }

    /// The name of the saved settings (`penta.<name>.columns`).
    pub const fn setting(self) -> &'static str {
        match self {
            Log::History => "history",
            Log::Logger => "logger",
        }
    }

    /// The pane whose island shows it.
    pub const fn pane(self) -> Pane {
        match self {
            Log::History => Pane::History,
            Log::Logger => Pane::Dashboard,
        }
    }

    /// The tool the messages sent from it name as their source.
    pub const fn source(self) -> &'static str {
        match self {
            Log::History => "Proxy",
            Log::Logger => "Logger",
        }
    }

    /// Whether it is on screen: the pane is, and for the Logger its sub-tab is the chosen one.
    pub fn visible(self, app: &App) -> bool {
        match self {
            Log::History => app.pane_visible(Pane::History),
            Log::Logger => {
                app.pane_visible(Pane::Dashboard) && crate::panes::dashboard::logger_chosen(app)
            }
        }
    }

    pub fn pair_get(self) -> fn(&mut App) -> &mut pair::State {
        match self {
            Log::History => |s| &mut s.history.pair,
            Log::Logger => |s| &mut s.logger.pair,
        }
    }

    pub fn menu_get(self) -> fn(&mut App) -> &mut ContextMenuModel {
        match self {
            Log::History => |s| &mut s.history.menu,
            Log::Logger => |s| &mut s.logger.menu,
        }
    }

    pub fn request_menu_get(self) -> fn(&mut App) -> &mut ContextMenuModel {
        match self {
            Log::History => |s| &mut s.history.request_menu,
            Log::Logger => |s| &mut s.logger.request_menu,
        }
    }

    pub fn response_menu_get(self) -> fn(&mut App) -> &mut ContextMenuModel {
        match self {
            Log::History => |s| &mut s.history.response_menu,
            Log::Logger => |s| &mut s.logger.response_menu,
        }
    }

    pub fn split_get(self) -> fn(&mut App) -> &mut ui::SplitState {
        match self {
            Log::History => |s| &mut s.history.split_ratio,
            Log::Logger => |s| &mut s.logger.split_ratio,
        }
    }
}

/// A paused log: the newest exchange stored when it was paused, and how many exchanges the
/// filter keeps were stored since.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Paused {
    pub up_to: i64,
    pub new: u64,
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
    /// The kind of a rule, in the column editor or Values.
    RuleKind,
}

/// The exchanges a chosen value was found in: only they are shown.
pub struct Picked {
    pub value: String,
    /// In id order.
    pub ids: Vec<i64>,
}

pub struct State {
    pub log: Log,
    /// Loaded rows in the grid's order.
    pub rows: Rows,
    /// Rows matching the query on the server, across all pages.
    pub total: u64,
    /// Rows the search or filter could not decide, because a body could not be read.
    pub unread: u64,
    /// Rows a sort by an own column did not reach.
    unsorted: u64,
    /// Columns of the person's own, and the one the rows are sorted by.
    own: Vec<own::OwnColumn>,
    sort_by: Option<usize>,
    /// Bumped when the own columns change; older values are dropped.
    own_generation: u64,
    own_busy: bool,
    column_editor: Option<own::Editor>,
    values: values::State,
    picked: Option<Picked>,
    /// The chosen rows and the row the keys are on.
    pub grid: grid::Selection,
    /// The columns the grid shows.
    pub shown: grid::Shown,
    pub sort: TrafficSort,
    pub filter: HistoryFilter,
    /// The accounts whose browsers the log has exchanges from.
    pub accounts: BTreeSet<String>,
    /// The paired devices it has exchanges from.
    pub devices: BTreeSet<String>,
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
    /// The request's and response's views, wrap and Inspectors.
    pub pair: crate::panes::editor::pair::State,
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
    /// The grid's share of the body's height while an exchange is shown.
    split_ratio: ui::SplitState,
    purge_host: String,
    confirm_purge_all: bool,
    /// A file is being imported.
    importing: bool,
    /// The last import that did not take everything, shown until closed.
    import_report: Option<import::Imported>,
    /// The exchanges a Delete of more than one waits on confirmation for.
    confirm_delete: Vec<i64>,
    /// The filter as it was when the Filter panel opened, for Revert changes.
    filter_opened: Option<HistoryFilter>,
    settings_loaded: bool,
    /// Why the last query failed (not an HTTPQL rejection, which shows under its field).
    error: Option<String>,
    /// Clients that would not take the proxy's certificate.
    refused: Vec<proxy::TlsRefusal>,
    next_rev: u64,
    loaded: bool,
    paging: bool,
    /// Bumped by every reload; answers of an older query are dropped.
    generation: u64,
    live_busy: bool,
    want_tail: bool,
    want_settle: BTreeSet<i64>,
    /// The Logger's Live switch: `None` while live. History is always live.
    pub paused: Option<Paused>,
    /// Paused, and exchanges may have been stored since the last count.
    want_count: bool,
}

impl Default for State {
    fn default() -> Self {
        State::new(Log::History)
    }
}

impl State {
    pub fn new(log: Log) -> Self {
        let mut shown = [false; grid::COLS.len()];
        grid::apply_columns(&mut shown, &grid::default_columns());
        State {
            log,
            rows: Vec::new(),
            total: 0,
            unread: 0,
            unsorted: 0,
            own: Vec::new(),
            sort_by: None,
            own_generation: 0,
            own_busy: false,
            column_editor: None,
            values: values::State::default(),
            picked: None,
            grid: grid::Selection::default(),
            shown,
            sort: TrafficSort::default(),
            filter: HistoryFilter::default(),
            accounts: BTreeSet::new(),
            devices: BTreeSet::new(),
            panel: Panel::None,
            detail: None,
            detail_rev: 0,
            detail_loading: None,
            detail_wanted: None,
            detail_settle: 0,
            pair: crate::panes::editor::pair::State::default(),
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
            purge_host: String::new(),
            confirm_purge_all: false,
            importing: false,
            import_report: None,
            confirm_delete: Vec::new(),
            filter_opened: None,
            settings_loaded: false,
            error: None,
            refused: Vec::new(),
            next_rev: 0,
            loaded: false,
            paging: false,
            generation: 0,
            live_busy: false,
            want_tail: false,
            want_settle: BTreeSet::new(),
            paused: None,
            want_count: false,
        }
    }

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
        if !data.account.is_empty() && !self.accounts.contains(&data.account) {
            self.accounts.insert(data.account.clone());
        }
        if !data.device.is_empty() && !self.devices.contains(&data.device) {
            self.devices.insert(data.device.clone());
        }
        self.next_rev += 1;
        Rc::new(GridRow {
            data,
            rev: self.next_rev,
            own: None,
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

    /// The filter in force; while paused, only what was stored up to the pause.
    fn query(&self) -> TrafficQueryFilter {
        TrafficQueryFilter {
            ids: self.picked.as_ref().map(|p| p.ids.clone()),
            ..self.unpicked_query()
        }
    }

    /// [`Self::query`] before a chosen value narrows it.
    fn unpicked_query(&self) -> TrafficQueryFilter {
        TrafficQueryFilter {
            up_to_id: self.paused.map(|p| p.up_to),
            ..self.filter.to_native()
        }
    }

    /// [`Self::query`] for rows `asked` only.
    fn query_for(&self, asked: &[i64]) -> TrafficQueryFilter {
        let ids = match &self.picked {
            Some(p) => asked
                .iter()
                .copied()
                .filter(|id| p.ids.binary_search(id).is_ok())
                .collect(),
            None => asked.to_vec(),
        };
        TrafficQueryFilter {
            ids: Some(ids),
            ..self.query()
        }
    }

    /// While paused, the filter in force over what was stored since the pause.
    fn since_pause(&self) -> Option<TrafficQueryFilter> {
        let up_to = self.paused?.up_to;
        Some(TrafficQueryFilter {
            after_id: Some(up_to),
            up_to_id: None,
            ..self.query()
        })
    }

    /// A traffic event or a bus lag: the tail fetches what it names, or, paused, the count is
    /// taken again.
    fn traffic_stored(&mut self) {
        if self.paused.is_some() {
            self.want_count = true;
        } else {
            self.want_tail = true;
        }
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
        self.unread = res.unread;
        self.unsorted = res.unsorted;
        self.rows = self.wrap_all(res.rows);
        self.keep_loaded_choice();
    }

    /// The loaded window read again in a non-id order. A chosen row missing from it is gone
    /// when the window holds every matching row; otherwise new rows may only have pushed it
    /// past the edge, so it stays chosen and is returned for the store to confirm.
    fn reread_window(&mut self, res: TrafficQueryResult) -> Vec<i64> {
        self.rows = self.wrap_all(res.rows);
        self.total = res.total;
        self.unread = res.unread;
        self.unsorted = res.unsorted;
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

/// The table comes into view: the saved settings are read once, the rows are read, or caught
/// up with what arrived meanwhile.
pub fn show(app: &mut App, log: Log) {
    if !log.of(app).settings_loaded {
        actions::load_settings(app, log);
    }
    if !log.of(app).loaded {
        reload(app, log);
    } else {
        pump(app, log);
    }
}

pub fn opened(app: &mut App, act: &mut Act, log: Log) {
    show(app, log);
    act.focus(log.key("grid"));
}

/// A query answer that failed: an HTTPQL rejection stays under the bar, the rest is a toast.
fn query_failed(app: &mut App, log: Log, e: &str) {
    // The store says "invalid input: filter: <why>".
    let h = log.of_mut(app);
    match e.split_once(FILTER_ERROR_PREFIX) {
        Some((_, msg)) => h.httpql_error = Some(msg.to_string()),
        // Without rows the grid's place says what failed, beside Retry.
        None if h.rows.is_empty() => h.error = Some(e.to_string()),
        None => app.toast(
            Tone::Danger,
            app.format("history.query_failed", &[("error", &e)]),
        ),
    }
}

/// Query from the first page again (the filter or the sort changed, or a purge).
pub fn reload(app: &mut App, log: Log) {
    let Some(host) = app.host.clone() else { return };
    let h = log.of_mut(app);
    h.generation += 1;
    h.paging = true;
    h.want_tail = false;
    h.want_settle.clear();
    let generation = h.generation;
    let fut = host.query_traffic_sorted(
        h.query(),
        h.filter.in_scope_only,
        h.sort,
        h.sorted_rule(),
        TrafficPage {
            offset: 0,
            limit: PAGE,
        },
    );
    app.spawn(fut, move |app, _, result| {
        if log.of(app).generation != generation {
            return;
        }
        log.of_mut(app).paging = false;
        match result {
            Ok(res) => {
                let h = log.of_mut(app);
                h.error = None;
                h.reloaded(res);
                own::compute(app, log);
            }
            Err(e) => {
                log.of_mut(app).loaded = true;
                query_failed(app, log, &e);
            }
        }
    });
}

/// Fetch the next page when there is one and nothing is loading.
/// Reads the next page; false when there is none to read or one is being read.
fn load_more(app: &mut App, log: Log) -> bool {
    let Some(host) = app.host.clone() else {
        return false;
    };
    let h = log.of_mut(app);
    if h.paging || !h.loaded || h.rows.len() as u64 >= h.total {
        return false;
    }
    h.paging = true;
    let generation = h.generation;
    let fut = host.query_traffic_sorted(
        h.query(),
        h.filter.in_scope_only,
        h.sort,
        h.sorted_rule(),
        TrafficPage {
            offset: h.rows.len() as u64,
            limit: PAGE,
        },
    );
    app.spawn(fut, move |app, _, result| {
        if log.of(app).generation != generation {
            return;
        }
        log.of_mut(app).paging = false;
        match result {
            Ok(res) => {
                let h = log.of_mut(app);
                let seen: HashSet<i64> = h.rows.iter().map(|r| r.data.record.id).collect();
                let fresh: Vec<TrafficQueryRow> = res
                    .rows
                    .into_iter()
                    .filter(|r| !seen.contains(&r.record.id))
                    .collect();
                // An empty page means rows vanished (purge) since the count; stop paging there.
                let empty = fresh.is_empty();
                h.unread = res.unread;
                let fresh = h.wrap_all(fresh);
                h.rows.extend(fresh);
                h.total = if empty {
                    h.rows.len() as u64
                } else {
                    res.total.max(h.rows.len() as u64)
                };
                own::compute(app, log);
            }
            Err(e) => query_failed(app, log, &e),
        }
    });
    true
}

/// Bus events: a started exchange tails new rows, a finished one is re-read in place. A paused
/// log counts what is stored instead.
pub fn on_event(app: &mut App, _act: &mut Act, ev: &WorkspaceEvent) {
    // A refusal, or traffic that may mean one is past.
    if ev.payload.get("tls_refused").is_some()
        || (ev.kind == EventKind::TrafficExchangeStarted && !app.history.refused.is_empty())
    {
        refused::refresh(app);
    }
    for log in Log::ALL {
        let h = log.of_mut(app);
        if h.paused.is_some() {
            if matches!(
                ev.kind,
                EventKind::TrafficExchangeStarted
                    | EventKind::TrafficExchangeCaptured
                    | EventKind::TrafficExchangeFailed
            ) {
                h.traffic_stored();
                pump(app, log);
            }
            continue;
        }
        match ev.kind {
            // Said again when a long response shows what has come so far.
            EventKind::TrafficExchangeStarted if ev.payload.get("arriving").is_none() => {
                h.want_tail = true;
            }
            EventKind::TrafficExchangeStarted => h.want_settle.extend(
                ev.payload
                    .get("traffic_id")
                    .and_then(serde_json::Value::as_i64),
            ),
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
            _ => continue,
        }
        pump(app, log);
    }
}

/// The bus dropped events: read the new rows and every loaded row that still waits for its
/// answer, through the same queue, so the selection and the loaded pages stay. A paused log
/// keeps its rows and counts again.
pub fn on_lag(app: &mut App) {
    for log in Log::ALL {
        let h = log.of_mut(app);
        h.traffic_stored();
        if h.paused.is_none() {
            let pending = h
                .rows
                .iter()
                .filter(|r| r.data.record.state == domain::TrafficState::Pending)
                .map(|r| r.data.record.id);
            h.want_settle.extend(pending);
        }
        pump(app, log);
    }
}

/// The annotations of exchanges `ids` changed (the message menu's Highlight): re-read the
/// loaded ones.
pub fn annotated(app: &mut App, ids: &[i64]) {
    for log in Log::ALL {
        let h = log.of_mut(app);
        let loaded: HashSet<i64> = h.rows.iter().map(|r| r.data.record.id).collect();
        h.want_settle
            .extend(ids.iter().copied().filter(|id| loaded.contains(id)));
        pump(app, log);
    }
}

/// The live loop's next query.
#[derive(Debug, PartialEq, Eq)]
enum Step {
    Idle,
    /// Re-read rows already shown (an annotation changed), paused or not.
    Settle,
    /// Fetch rows newer than the window: only while live.
    Tail,
    /// Count the exchanges stored since the pause: only while paused.
    Count,
}

fn next_step(h: &State) -> Step {
    if h.live_busy || !h.loaded {
        Step::Idle
    } else if !h.want_settle.is_empty() {
        Step::Settle
    } else if h.paused.is_some() {
        if h.want_count {
            Step::Count
        } else {
            Step::Idle
        }
    } else if h.want_tail {
        Step::Tail
    } else {
        Step::Idle
    }
}

/// Run the next live update when none is in flight; one at a time, like the React grid's queue.
fn pump(app: &mut App, log: Log) {
    // A grid nobody sees is brought up to date when it comes back, not row by row meanwhile.
    if !log.visible(app) {
        return;
    }
    own::compute(app, log);
    match next_step(log.of(app)) {
        Step::Idle => {}
        Step::Count => {
            log.of_mut(app).want_count = false;
            count_new(app, log);
        }
        Step::Settle => {
            let ids: Vec<i64> = std::mem::take(&mut log.of_mut(app).want_settle)
                .into_iter()
                .collect();
            settle(app, log, ids);
        }
        Step::Tail => {
            log.of_mut(app).want_tail = false;
            tail(app, log);
        }
    }
}

fn tail(app: &mut App, log: Log) {
    let Some(host) = app.host.clone() else { return };
    let h = log.of_mut(app);
    h.live_busy = true;
    let generation = h.generation;
    let descending = h.sort.descending;
    if h.sort.column != TrafficSortColumn::Id {
        // New rows can land anywhere in a non-id order: re-read the loaded window.
        let want = h.rows.len().clamp(PAGE, WINDOW_CAP);
        let fut = host.query_traffic_sorted(
            h.query(),
            h.filter.in_scope_only,
            h.sort,
            h.sorted_rule(),
            TrafficPage {
                offset: 0,
                limit: want,
            },
        );
        app.spawn(fut, move |app, _, result| {
            log.of_mut(app).live_busy = false;
            if log.of(app).generation == generation
                && let Ok(res) = result
            {
                let beyond = log.of_mut(app).reread_window(res);
                if !beyond.is_empty() {
                    confirm_beyond_edge(app, log, beyond);
                }
            }
            pump(app, log);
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
        log.of_mut(app).live_busy = false;
        if log.of(app).generation == generation
            && let Ok(batch) = result
            && merge_tail(log.of_mut(app), batch, descending)
        {
            log.of_mut(app).want_tail = true;
        }
        pump(app, log);
    });
}

/// How many exchanges the filter keeps were stored since the pause.
fn count_new(app: &mut App, log: Log) {
    let Some(host) = app.host.clone() else { return };
    let h = log.of_mut(app);
    let Some(filter) = h.since_pause() else {
        return;
    };
    h.live_busy = true;
    let generation = h.generation;
    let fut = host.query_traffic(
        filter,
        h.filter.in_scope_only,
        TrafficSort::default(),
        TrafficPage {
            offset: 0,
            limit: 1,
        },
    );
    app.spawn(fut, move |app, _, result| {
        let h = log.of_mut(app);
        h.live_busy = false;
        if h.generation == generation
            && let Ok(res) = result
            && let Some(p) = &mut h.paused
        {
            p.new = res.total;
        }
        pump(app, log);
    });
}

/// Pause or resume the Logger. Paused, the table keeps its rows at the newest exchange shown;
/// the store is then asked for the newest exchange it holds (a filter may hide newer ones stored
/// before the pause), which becomes the line. Resume reads the log again with what came since.
pub fn toggle_live(app: &mut App, log: Log) {
    let h = log.of_mut(app);
    if h.paused.is_some() {
        h.paused = None;
        h.want_count = false;
        reload(app, log);
        return;
    }
    h.paused = Some(Paused {
        up_to: h.newest_loaded_id(),
        new: 0,
    });
    h.want_tail = false;
    h.want_count = true;
    let Some(host) = app.host.clone() else { return };
    let newest = host.query_traffic(
        TrafficQueryFilter::default(),
        false,
        TrafficSort::default(),
        TrafficPage {
            offset: 0,
            limit: 1,
        },
    );
    app.spawn(newest, move |app, _, result| {
        let h = log.of_mut(app);
        if let Some(p) = &mut h.paused
            && let Ok(res) = result
            && let Some(row) = res.rows.first()
        {
            p.up_to = p.up_to.max(row.record.id);
            h.want_count = true;
        }
        pump(app, log);
    });
}

/// Ask the store whether chosen rows `ids`, which a window re-read left past its edge, still
/// match the query; those it no longer returns stop being chosen.
fn confirm_beyond_edge(app: &mut App, log: Log, ids: Vec<i64>) {
    let Some(host) = app.host.clone() else { return };
    let h = log.of(app);
    let generation = h.generation;
    let filter = h.query_for(&ids);
    let page = TrafficPage {
        offset: 0,
        limit: ids.len(),
    };
    let fut = host.query_traffic(filter, h.filter.in_scope_only, h.sort, page);
    app.spawn(fut, move |app, _, result| {
        if log.of(app).generation == generation
            && let Ok(res) = result
        {
            let found: Vec<i64> = res.rows.iter().map(|r| r.record.id).collect();
            log.of_mut(app).confirm_beyond_edge(&ids, &found);
        }
    });
}

/// Merge a tail batch (rows newer than the newest loaded, id ascending) into an id-sorted
/// window. True when the server holds more new rows than the batch carried.
fn merge_tail(h: &mut State, batch: TrafficQueryResult, descending: bool) -> bool {
    // A tail reads only the newest rows, so it can add to what is known to be unread.
    h.unread = h.unread.max(batch.unread);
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
fn settle(app: &mut App, log: Log, ids: Vec<i64>) {
    let Some(host) = app.host.clone() else { return };
    let h = log.of_mut(app);
    h.live_busy = true;
    let generation = h.generation;
    let filter = h.query_for(&ids);
    let page = TrafficPage {
        offset: 0,
        limit: ids.len(),
    };
    let fut = host.query_traffic(filter, h.filter.in_scope_only, h.sort, page);
    app.spawn(fut, move |app, _, result| {
        log.of_mut(app).live_busy = false;
        if log.of(app).generation == generation
            && let Ok(res) = result
        {
            let h = log.of_mut(app);
            let newest = h.newest_loaded_id();
            if res.rows.iter().any(|r| r.record.id > newest) {
                // A finish whose start this grid never saw is a new row: page it in by id.
                h.want_tail = true;
            }
            let found: Vec<i64> = res.rows.iter().map(|r| r.record.id).collect();
            upsert_rows(h, &ids, res.rows);
            h.confirm_beyond_edge(&ids, &found);
            if let Some(id) = h.selected().filter(|id| ids.contains(id)) {
                actions::load_detail(app, log, id);
            }
        }
        pump(app, log);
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

/// The island header's tools (`toolbar::header_tools`).
pub fn header_actions(app: &App, cx: &Cx, log: Log) -> ui::HeaderTools<App> {
    toolbar::header_tools(app, cx, log)
}

/// Apply an HTTPQL expression to HTTP History's filter (the Site map's Open in History).
pub fn apply_expression(app: &mut App, expression: &str) {
    actions::apply_expression(app, Log::History, expression);
}

pub fn view(app: &App, cx: &Cx, log: Log) -> El<App> {
    let h = log.of(app);
    let pane = log.pane();
    // The grid takes the whole body until a row is chosen. Then the exchange shows under it, the
    // grid's share 44 to 56 (React's `wb-split-v`) until the divider is dragged.
    // Without rows the grid's place (loading, error, empty) takes the whole body.
    let body = if h.rows.is_empty() || h.selected().is_none() {
        grid::region(app, cx, log).w_full().grow(1.0).h(0.0)
    } else {
        let split = ui::split(
            log.key("split"),
            cx.text("history.split"),
            &h.split_ratio,
            app.body_box(cx, pane),
        )
        .axis(ui::Axis::Vertical)
        .bounds(0.2, 0.8);
        let pair_w = split.layout().second.0;
        split
            .build(
                cx,
                ui::part(log.key("traffic"))
                    .body([grid::region(app, cx, log).w_full().grow(1.0).h(0.0)])
                    .build(cx.theme()),
                detail::pair(app, cx, pair_w, log),
                log.split_get(),
            )
            .w_full()
            .grow(1.0)
            .h(0.0)
    };
    let mut pane = col()
        .key(log.key("pane"))
        .w_full()
        .h_full()
        .child(toolbar::view(app, cx, log))
        .children(match log {
            Log::History => refused::view(app, cx),
            Log::Logger => Vec::new(),
        })
        .child(body);
    for overlay in toolbar::overlays(app, cx, log) {
        pane = pane.child(overlay);
    }
    pane
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::apply_expression;
    use crate::App;
    use crate::backend::workspace_catalog::create_workspace_dir;
    use domain::store::TrafficQueryResult;

    fn page(total: u64) -> TrafficQueryResult {
        TrafficQueryResult {
            rows: Vec::new(),
            total,
            unread: 0,
            unsorted: 0,
        }
    }

    #[test]
    fn a_preset_saved_before_text_left_other_keeps_matching_text() {
        use super::filter::{FilterPreset, HistoryFilter, parse_presets};
        use domain::store::MimeClass;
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
    fn the_account_column_and_filter_are_kept_as_chosen() {
        use super::filter::{FilterPreset, HistoryFilter, parse_presets};
        use super::grid::{self, ACCOUNT, COLS};
        let preset = FilterPreset {
            name: "Alice".to_string(),
            filter: HistoryFilter {
                accounts: vec!["alice".to_string()],
                ..HistoryFilter::default()
            },
        };
        let saved = serde_json::to_string(&vec![preset]).unwrap();
        let read = &parse_presets(&saved)[0].filter;
        assert_eq!(read.accounts, ["alice"]);
        assert_eq!(read.to_native().accounts, ["alice"]);

        // A column list saved before there was an account column shows it; turned off, it
        // stays off.
        let mut shown = [false; COLS.len()];
        grid::apply_columns(&mut shown, &["id".to_string(), "url".to_string()]);
        assert!(shown[ACCOUNT]);
        assert_eq!(grid::shown_columns(&shown), ["id", "account", "url"]);
        shown[ACCOUNT] = false;
        let off = grid::shown_columns(&shown);
        let mut again = [false; COLS.len()];
        grid::apply_columns(&mut again, &off);
        assert_eq!(again, shown);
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

    #[test]
    fn a_chosen_value_narrows_every_later_read_of_the_rows() {
        use super::{Log, Picked, State};
        let mut log = State::new(Log::History);
        assert_eq!(log.query_for(&[1, 2, 3]).ids, Some(vec![1, 2, 3]));
        log.picked = Some(Picked {
            value: "7".into(),
            ids: vec![2, 9],
        });
        assert_eq!(log.query().ids, Some(vec![2, 9]));
        // A changed row, or a window's edge, is asked about: never outside the chosen value.
        assert_eq!(log.query_for(&[1, 2, 3]).ids, Some(vec![2]));
    }

    #[test]
    fn own_columns_and_a_saved_filter_survive_reopening_the_workspace() {
        use super::Log;
        use std::time::{Duration, Instant};
        fn until(rt: &mut weft::Runtime<App>, what: &str, done: impl Fn(&App) -> bool) {
            let deadline = Instant::now() + Duration::from_secs(10);
            while !done(rt.state()) {
                assert!(Instant::now() < deadline, "timed out waiting for {what}");
                rt.run_proxied();
                std::thread::sleep(Duration::from_millis(5));
            }
        }
        fn open(dir: &std::path::Path) -> weft::Runtime<App> {
            let mut rt = weft::Runtime::new(
                App::new(dir, true),
                crate::view,
                (1280.0, 800.0),
                1.0,
                false,
            );
            crate::setup(&mut rt, true);
            rt.update(|app, act| app.open_in_new_tab(act, crate::panes::Pane::History));
            rt.run_proxied();
            rt
        }
        let temp = tempfile::tempdir().unwrap();
        let dir = create_workspace_dir(&temp.path().join("w"), "W").unwrap();
        let saved = |app: &App| {
            let h = &app.history;
            (h.own_columns(), h.presets.len())
        };

        let mut rt = open(&dir);
        until(&mut rt, "the first load", |a| a.history.loaded);
        rt.update(|app, _| {
            super::own::add(app, Log::History, "Role", "resp.json.user.role");
            super::own::add(app, Log::History, "Tenant", "req.header.x-tenant");
            app.history.filter.expression = "resp.cookie_without:secure".to_string();
            app.history.preset_name = "Weak cookies".to_string();
            super::actions::save_preset(app, Log::History);
        });
        for _ in 0..20 {
            rt.run_proxied();
            std::thread::sleep(Duration::from_millis(5));
        }
        drop(rt);

        let mut rt = open(&dir);
        until(&mut rt, "the saved columns and filter", |a| {
            saved(a)
                == (
                    vec![
                        "Role resp.json.user.role".to_string(),
                        "Tenant req.header.x-tenant".to_string(),
                    ],
                    1,
                )
        });
        assert_eq!(
            rt.state().history.presets[0].filter.expression,
            "resp.cookie_without:secure"
        );
    }

    mod pause {
        use super::super::{Log, Paused, State, Step, next_step};
        use domain::store::{TrafficPage, TrafficQueryFilter, TrafficSort};
        use domain::{TrafficRecord, WorkspaceStore};

        fn store_one(store: &WorkspaceStore, status: u16) -> i64 {
            store
                .record_traffic(&TrafficRecord {
                    method: "GET".into(),
                    host: "a.test".into(),
                    path: "/".into(),
                    status_code: status,
                    ..TrafficRecord::default()
                })
                .unwrap()
        }

        fn total(store: &WorkspaceStore, f: &TrafficQueryFilter) -> u64 {
            store
                .query_traffic(
                    f,
                    TrafficSort::default(),
                    TrafficPage {
                        offset: 0,
                        limit: 0,
                    },
                )
                .unwrap()
                .total
        }

        #[test]
        fn a_pause_freezes_the_rows_while_the_store_grows_and_resume_shows_them() {
            let store = WorkspaceStore::open_in_memory().unwrap();
            let ids: Vec<i64> = (0..3).map(|_| store_one(&store, 200)).collect();
            let newest = ids[2];
            let mut log = State::new(Log::Logger);
            log.paused = Some(Paused {
                up_to: newest,
                new: 0,
            });
            for _ in 0..4 {
                store_one(&store, 200);
            }
            assert_eq!(
                total(&store, &log.query()),
                3,
                "the paused view holds what was stored then"
            );
            log.paused = None;
            assert_eq!(
                total(&store, &log.query()),
                7,
                "resumed, the view reads all"
            );
        }

        #[test]
        fn the_paused_count_is_the_new_exchanges_the_filter_keeps() {
            let store = WorkspaceStore::open_in_memory().unwrap();
            let newest = store_one(&store, 200);
            let mut log = State::new(Log::Logger);
            log.filter.status_classes = vec![5];
            log.paused = Some(Paused {
                up_to: newest,
                new: 0,
            });
            store_one(&store, 200);
            store_one(&store, 500);
            store_one(&store, 503);
            let since = log.since_pause().unwrap();
            assert_eq!(
                total(&store, &since),
                2,
                "only 5xx exchanges stored after the pause"
            );
            log.paused = None;
            assert!(log.since_pause().is_none(), "a live log counts nothing");
        }

        #[test]
        fn the_live_loop_tails_live_and_counts_paused() {
            let mut h = State::new(Log::Logger);
            h.loaded = true;
            h.want_tail = true;
            assert_eq!(next_step(&h), Step::Tail);
            h.paused = Some(Paused { up_to: 1, new: 0 });
            assert_eq!(next_step(&h), Step::Idle, "paused, a tail is not fetched");
            h.want_count = true;
            assert_eq!(next_step(&h), Step::Count);
            h.want_settle.insert(5);
            assert_eq!(
                next_step(&h),
                Step::Settle,
                "a shown row's change comes first"
            );
            h.live_busy = true;
            assert_eq!(next_step(&h), Step::Idle, "one query at a time");
        }

        #[test]
        fn a_traffic_event_asks_for_a_count_while_paused_and_a_tail_while_live() {
            let mut h = State::new(Log::Logger);
            h.traffic_stored();
            assert!(h.want_tail && !h.want_count);
            h.want_tail = false;
            h.paused = Some(Paused { up_to: 1, new: 0 });
            h.traffic_stored();
            assert!(h.want_count && !h.want_tail);
        }
    }

    #[test]
    fn a_live_exchange_takes_its_place_in_a_sort_by_an_own_column() {
        use super::{Log, Picked};
        use domain::store::TrafficSortColumn;
        use domain::{TrafficRecord, WorkspaceLayout, WorkspaceStore};
        use std::time::{Duration, Instant};
        fn ids(app: &App) -> Vec<i64> {
            app.history.rows.iter().map(|r| r.data.record.id).collect()
        }
        fn until(rt: &mut weft::Runtime<App>, want: &[i64]) {
            let deadline = Instant::now() + Duration::from_secs(10);
            while ids(rt.state()) != want {
                assert!(Instant::now() < deadline, "{:?}", ids(rt.state()));
                rt.run_proxied();
                std::thread::sleep(Duration::from_millis(5));
            }
        }
        let temp = tempfile::tempdir().unwrap();
        let dir = create_workspace_dir(&temp.path().join("w"), "W").unwrap();
        let store = WorkspaceStore::open(WorkspaceLayout::from_root(&dir).db_file).unwrap();
        let record = |n: u32| {
            store
                .record_traffic(&TrafficRecord {
                    method: "GET".into(),
                    host: "app.test".into(),
                    path: "/".into(),
                    status_code: 200,
                    response_headers_json: serde_json::json!([["X-N", n.to_string()]]).to_string(),
                    ..TrafficRecord::default()
                })
                .unwrap()
        };
        for n in [5, 9] {
            record(n);
        }
        let mut rt = weft::Runtime::new(
            App::new(&dir, true),
            crate::view,
            (1280.0, 800.0),
            1.0,
            false,
        );
        crate::setup(&mut rt, true);
        rt.update(|app, act| app.open_in_new_tab(act, crate::panes::Pane::History));
        until(&mut rt, &[2, 1]);
        rt.update(|app, _| {
            super::own::add(app, Log::History, "N", "resp.header.x-n");
            let h = &mut app.history;
            h.sort.column = TrafficSortColumn::Value;
            h.sort.descending = false;
            h.sort_by = Some(0);
            super::reload(app, Log::History);
        });
        until(&mut rt, &[1, 2]);
        let arrive = |rt: &mut weft::Runtime<App>| {
            rt.update(|app, _| {
                app.history.traffic_stored();
                super::pump(app, Log::History);
            });
        };
        record(1);
        arrive(&mut rt);
        until(&mut rt, &[3, 1, 2]);
        // With a value chosen, only its exchanges: one that arrives is not among them.
        rt.update(|app, _| {
            app.history.picked = Some(Picked {
                value: "x".into(),
                ids: vec![1, 2],
            });
            super::reload(app, Log::History);
        });
        until(&mut rt, &[1, 2]);
        record(0);
        arrive(&mut rt);
        for _ in 0..20 {
            rt.run_proxied();
            std::thread::sleep(Duration::from_millis(5));
        }
        assert_eq!(ids(rt.state()), [1, 2]);
    }

    fn open_filter() -> (tempfile::TempDir, weft::Runtime<App>) {
        let temp = tempfile::tempdir().unwrap();
        let dir = create_workspace_dir(&temp.path().join("w"), "W").unwrap();
        let mut rt = weft::Runtime::new(
            App::new(&dir, true),
            crate::view,
            (1600.0, 900.0),
            1.0,
            false,
        );
        crate::setup(&mut rt, true);
        rt.update(|app, act| app.open_in_new_tab(act, crate::panes::Pane::History));
        rt.run_proxied();
        assert!(rt.press_key("history-chip-filter"));
        for _ in 0..3 {
            rt.advance(0.1);
            rt.frame();
        }
        (temp, rt)
    }

    fn press(rt: &mut weft::Runtime<App>, key: &str) {
        assert!(rt.press_key(key), "{key}");
        rt.advance(0.1);
        rt.frame();
    }

    #[test]
    fn the_filter_panels_footer_ends_on_done_and_revert_and_clear_all_differ() {
        let (_temp, mut rt) = open_filter();
        let x = |rt: &mut weft::Runtime<App>, key: &str| {
            rt.rect_of(key).unwrap_or_else(|| panic!("{key}")).x
        };
        let (clear, revert, done) = (
            x(&mut rt, "history-f-show-all"),
            x(&mut rt, "history-f-revert"),
            x(&mut rt, "history-filter-panel-done"),
        );
        assert!(
            clear < revert && revert < done,
            "{clear} {revert} {done}: Done is last"
        );

        // A filter already in force when the panel opened survives Revert, not Clear all.
        press(&mut rt, "history-f-404");
        assert!(rt.state().history.filter.hide_not_found);
        press(&mut rt, "history-f-revert");
        assert!(!rt.state().history.filter.hide_not_found);
        press(&mut rt, "history-f-404");
        press(&mut rt, "history-filter-panel-done");
        assert!(rt.press_key("history-chip-filter"));
        rt.advance(0.2);
        rt.frame();
        press(&mut rt, "history-f-params");
        assert!(rt.state().history.filter.only_with_params);
        press(&mut rt, "history-f-revert");
        assert!(
            rt.state().history.filter.hide_not_found && !rt.state().history.filter.only_with_params
        );
        press(&mut rt, "history-f-show-all");
        assert!(rt.state().history.filter == super::filter::HistoryFilter::default());
    }
}
