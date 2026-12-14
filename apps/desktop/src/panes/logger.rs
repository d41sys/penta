//! Logger: the live log of every tool's exchanges (Proxy, Repeater, Intruder, Scanner,
//! Crawler, Sequencer, Discovery, Import, Agent, Authz). One toolbar row (search, Live, the
//! count, Filter with tools, status, methods, scope and HTTPQL, Table settings, More with
//! Export HAR), the grid, and the selected exchange's request and response under it, each row
//! and body opening the shared message menu.
//!
//! Live / Paused is a view switch, not a capture switch: every tool keeps storing traffic.
//! Paused freezes the table at the newest exchange stored when it was pressed; filter, sort,
//! paging and exports read only what was stored up to then, and the exchanges stored since are
//! counted. Resume shows them.

use std::collections::{BTreeSet, HashMap, HashSet};
use std::hash::{Hash, Hasher};
use std::rc::Rc;
use std::sync::Arc;

use penta_core::store::{
    TrafficPage, TrafficQueryFilter, TrafficQueryResult, TrafficQueryRow, TrafficSearch,
    TrafficSort, TrafficSortColumn,
};
use penta_core::{EventKind, TrafficState, TrafficTool, WorkspaceEvent};
use weft::kit::{ContextMenu, ContextMenuModel, MenuOption, Tone};
use weft::{
    Act, Align, Builtin, ContextEvent, Cursor, Cx, El, KeyEvent, Role, ScrollState, SortOrder,
    TextAlign, Theme, col, el, icon, list, memo, row,
};

use crate::App;
use crate::panes::Pane;
use crate::panes::filter_form::{Form, check, checks, chip, chip_w, chips, line};
use crate::panes::history::actions as history_actions;
use crate::panes::history::detail::{self, Mode};
use crate::panes::history::{HistoryDetail, expression_error};
use crate::panes::message::{self, MenuKind, Message, Part};
use crate::theme;
use crate::ui::{self, FadeScroll, Item, Kind, Size, Tokens, grid, space};

/// Rows fetched per page.
const PAGE: usize = 200;
/// Rows fetched per live tail batch.
const TAIL_LIMIT: usize = 500;
/// Max rows re-read on non-id sort live refresh.
const WINDOW_CAP: usize = 5_000;
/// Trigger next page when within this many px of the bottom.
const NEAR_END: f32 = 600.0;
const FILTER_ERROR_PREFIX: &str = "filter: ";
/// The keys of the toolbar's panel buttons, which scripts press.
const FILTER_KEY: &str = "logger-filter";
const COLUMNS_KEY: &str = "logger-columns";
/// The Filter panel's width.
const FILTER_W: f32 = 640.0;
const SEARCH_PLACEHOLDER: &str = "Search URL, headers and bodies";
/// The search field's least width.
const SEARCH_MIN_W: f32 = 120.0;
/// The tool Logger's messages come from, as Organizer names it.
const SOURCE: &str = "Logger";

pub const ALL_TOOLS: [TrafficTool; 10] = [
    TrafficTool::Proxy,
    TrafficTool::Repeater,
    TrafficTool::Intruder,
    TrafficTool::Scanner,
    TrafficTool::Crawler,
    TrafficTool::Sequencer,
    TrafficTool::Discovery,
    TrafficTool::Import,
    TrafficTool::Agent,
    TrafficTool::Authz,
];

pub fn tool_label(tool: TrafficTool) -> &'static str {
    match tool {
        TrafficTool::Proxy => "Proxy",
        TrafficTool::Repeater => "Repeater",
        TrafficTool::Intruder => "Intruder",
        TrafficTool::Scanner => "Scanner",
        TrafficTool::Crawler => "Crawler",
        TrafficTool::Sequencer => "Sequencer",
        TrafficTool::Discovery => "Discovery",
        TrafficTool::Import => "Import",
        TrafficTool::Agent => "Agent",
        TrafficTool::Authz => "Authz",
        TrafficTool::Unknown => "Unknown",
    }
}

fn now_ms() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| i64::try_from(d.as_millis()).unwrap_or(i64::MAX))
}

// ---- Formatting --------------------------------------------------------------------------

pub fn format_bytes(n: Option<u64>) -> String {
    match n {
        None => String::new(),
        Some(n) if n < 1024 => n.to_string(),
        Some(n) if n < 1024 * 1024 => format!("{:.1}K", n as f64 / 1024.0),
        Some(n) => format!("{:.1}M", n as f64 / (1024.0 * 1024.0)),
    }
}

pub fn format_duration(ms: Option<u64>) -> String {
    match ms {
        None => String::new(),
        Some(ms) if ms < 1000 => format!("{ms} ms"),
        Some(ms) => format!("{:.2} s", ms as f64 / 1000.0),
    }
}

pub fn status_text(row: &TrafficQueryRow) -> (String, bool) {
    let r = &row.record;
    match r.state {
        TrafficState::Pending => ("pending".to_string(), true),
        TrafficState::Failed | TrafficState::Interrupted => (r.state.as_db_str().to_string(), true),
        TrafficState::Dropped if r.status_code > 0 => (format!("{} dropped", r.status_code), true),
        TrafficState::Dropped => ("dropped".to_string(), true),
        TrafficState::Complete if r.status_code > 0 => (r.status_code.to_string(), false),
        TrafficState::Complete => ("—".to_string(), false),
    }
}

fn duration_text(row: &TrafficQueryRow) -> String {
    if row.record.state == TrafficState::Pending && row.record.timestamp_ms > 0 {
        return format_duration(Some((now_ms() - row.record.timestamp_ms).max(0) as u64));
    }
    format_duration(row.duration_ms)
}

// ---- Filter & state ----------------------------------------------------------------------

pub fn toggle_tool(tools: &mut Vec<TrafficTool>, tool: TrafficTool) {
    if let Some(pos) = tools.iter().position(|t| *t == tool) {
        tools.remove(pos);
    } else {
        tools.push(tool);
    }
}

pub fn build_query_filter(
    tools: &[TrafficTool],
    search: &str,
    expression: &str,
) -> TrafficQueryFilter {
    TrafficQueryFilter {
        tools: tools.to_vec(),
        search: (!search.trim().is_empty()).then(|| TrafficSearch {
            term: search.trim().to_string(),
            regex: false,
            case_sensitive: false,
            negate: false,
        }),
        expression: (!expression.trim().is_empty()).then(|| expression.trim().to_string()),
        ..TrafficQueryFilter::default()
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum OpenMenu {
    ReqMode,
    ResMode,
}

/// The toolbar's open panel.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
enum Panel {
    #[default]
    None,
    Filter,
    Columns,
}

/// The methods the Filter panel offers.
const METHODS: [&str; 7] = ["GET", "POST", "PUT", "PATCH", "DELETE", "OPTIONS", "HEAD"];

/// A paused log: the newest exchange stored when it was paused, and how many exchanges the
/// filter keeps were stored since.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
struct Paused {
    up_to: i64,
    new: u64,
}

pub struct State {
    pub(crate) rows: Vec<TrafficQueryRow>,
    total: u64,
    tools: Vec<TrafficTool>,
    /// Status classes by hundreds digit (2 = 2xx), the methods kept, and in scope only.
    status_classes: Vec<u8>,
    methods: Vec<String>,
    in_scope_only: bool,
    search: String,
    httpql_draft: String,
    httpql_applied: String,
    httpql_error: Option<String>,
    sort: TrafficSort,
    /// `None` while live.
    paused: Option<Paused>,
    selected_id: Option<i64>,
    detail: Option<HistoryDetail>,
    /// Bumped each time `detail` changes; the detail lines' memos key on it.
    detail_rev: u64,
    detail_loading: Option<i64>,
    detail_wanted: Option<i64>,
    request_mode: Mode,
    response_mode: Mode,
    open_menu: Option<OpenMenu>,
    panel: Panel,
    /// The columns shown, in [`LOG_COLS`] order.
    shown: [bool; LOG_COLS.len()],
    /// The row menu, the row it was opened on, and the request's and response's menus.
    menu: ContextMenuModel,
    menu_row: Option<i64>,
    request_menu: ContextMenuModel,
    response_menu: ContextMenuModel,
    /// The grid's share of the body's height, and the request's of the detail's width.
    split_ratio: ui::SplitState,
    side_ratio: ui::SplitState,
    /// Why the last query failed (not an HTTPQL rejection, which shows under its field).
    error: Option<String>,
    loaded: bool,
    paging: bool,
    generation: u64,
    live_busy: bool,
    want_tail: bool,
    want_settle: BTreeSet<i64>,
    /// Paused, and exchanges may have been stored since the last count.
    want_count: bool,
}

impl Default for State {
    fn default() -> Self {
        Self {
            rows: Vec::new(),
            total: 0,
            tools: Vec::new(),
            status_classes: Vec::new(),
            methods: Vec::new(),
            in_scope_only: false,
            search: String::new(),
            httpql_draft: String::new(),
            httpql_applied: String::new(),
            httpql_error: None,
            sort: TrafficSort::default(),
            paused: None,
            selected_id: None,
            detail: None,
            detail_rev: 0,
            detail_loading: None,
            detail_wanted: None,
            request_mode: Mode::Pretty,
            response_mode: Mode::Pretty,
            open_menu: None,
            panel: Panel::None,
            shown: default_shown(),
            menu: ContextMenuModel::new(),
            menu_row: None,
            request_menu: ContextMenuModel::new(),
            response_menu: ContextMenuModel::new(),
            split_ratio: ui::SplitState::new(0.46),
            side_ratio: ui::SplitState::new(0.5),
            error: None,
            loaded: false,
            paging: false,
            generation: 0,
            live_busy: false,
            want_tail: false,
            want_settle: BTreeSet::new(),
            want_count: false,
        }
    }
}

impl State {
    /// The filter in force; while paused, only what was stored up to the pause.
    fn query(&self) -> TrafficQueryFilter {
        TrafficQueryFilter {
            status_classes: self.status_classes.clone(),
            methods: self.methods.clone(),
            up_to_id: self.paused.map(|p| p.up_to),
            ..build_query_filter(&self.tools, &self.search, &self.httpql_applied)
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

    /// Freeze the table at exchange `up_to` (raised later when the store knows a newer one).
    fn pause(&mut self, up_to: i64) {
        self.paused = Some(Paused { up_to, new: 0 });
        self.want_tail = false;
        self.want_count = true;
    }

    fn resume(&mut self) {
        self.paused = None;
        self.want_count = false;
    }

    /// A traffic event or a bus lag: the tail fetches what it names, or, paused, the count
    /// is taken again.
    fn traffic_stored(&mut self) {
        if self.paused.is_some() {
            self.want_count = true;
        } else {
            self.want_tail = true;
        }
    }

    /// How many of the Filter panel's filters are in force.
    fn filters_on(&self) -> usize {
        self.tools.len()
            + self.status_classes.len()
            + self.methods.len()
            + usize::from(self.in_scope_only)
            + usize::from(!self.httpql_applied.trim().is_empty())
    }

    fn has_active_filters(&self) -> bool {
        self.filters_on() > 0 || !self.search.trim().is_empty()
    }

    fn newest_loaded_id(&self) -> i64 {
        self.rows.iter().map(|r| r.record.id).max().unwrap_or(0)
    }

    fn selected_row(&self) -> Option<&TrafficQueryRow> {
        let id = self.selected_id?;
        self.rows.iter().find(|r| r.record.id == id)
    }
}

// ---- Lifecycle, live tailing & queries ---------------------------------------------------

pub fn opened(app: &mut App, act: &mut Act) {
    if !app.logger.loaded {
        reload(app);
    } else {
        pump(app);
    }
    act.focus("logger-grid");
}

pub fn on_event(app: &mut App, _act: &mut Act, ev: &WorkspaceEvent) {
    let l = &mut app.logger;
    let relevant = matches!(
        ev.kind,
        EventKind::TrafficExchangeStarted
            | EventKind::TrafficExchangeCaptured
            | EventKind::TrafficExchangeFailed
    );
    if !relevant {
        return;
    }
    if l.paused.is_some() {
        l.traffic_stored();
        pump(app);
        return;
    }
    match ev.kind {
        EventKind::TrafficExchangeStarted => l.want_tail = true,
        EventKind::TrafficExchangeCaptured | EventKind::TrafficExchangeFailed => {
            match ev
                .payload
                .get("traffic_id")
                .and_then(serde_json::Value::as_i64)
            {
                Some(id) => {
                    l.want_settle.insert(id);
                }
                None => l.want_tail = true,
            }
        }
        _ => return,
    }
    pump(app);
}

/// The bus dropped events: as [`on_event`] for the rows it would have named. A paused view
/// keeps its rows and counts again.
pub fn on_lag(app: &mut App) {
    let l = &mut app.logger;
    l.traffic_stored();
    if l.paused.is_some() {
        pump(app);
        return;
    }
    let pending = l
        .rows
        .iter()
        .filter(|r| r.record.state == TrafficState::Pending)
        .map(|r| r.record.id);
    l.want_settle.extend(pending);
    pump(app);
}

fn query_failed(app: &mut App, err: &str) {
    match err.split_once(FILTER_ERROR_PREFIX) {
        Some((_, msg)) => app.logger.httpql_error = Some(msg.to_string()),
        // Without rows the grid's place says what failed, beside Retry.
        None if app.logger.rows.is_empty() => app.logger.error = Some(err.to_string()),
        None => app.toast(Tone::Danger, format!("Logger query failed: {err}")),
    }
}

pub fn reload(app: &mut App) {
    let Some(host) = app.host.clone() else { return };
    let l = &mut app.logger;
    l.generation += 1;
    l.paging = true;
    l.want_tail = false;
    l.want_settle.clear();
    let generation = l.generation;
    let fut = host.query_traffic(
        l.query(),
        l.in_scope_only,
        l.sort,
        TrafficPage {
            offset: 0,
            limit: PAGE,
        },
    );
    app.spawn(fut, move |app, _, result| {
        if app.logger.generation != generation {
            return;
        }
        app.logger.paging = false;
        app.logger.loaded = true;
        match result {
            Ok(res) => {
                app.logger.error = None;
                reloaded(app, res);
            }
            Err(e) => query_failed(app, &e),
        }
    });
}

/// The first page of a new query.
fn reloaded(app: &mut App, res: TrafficQueryResult) {
    let l = &mut app.logger;
    // The query ran with the expression in force: the reason under the field stays while the
    // field holds a different one that does not parse.
    let draft = l.httpql_draft.trim();
    l.httpql_error = if draft == l.httpql_applied {
        None
    } else {
        expression_error(draft)
    };
    l.total = res.total;
    l.rows = res.rows;
    // A paused log under another filter counts what that filter keeps.
    l.want_count = l.paused.is_some();
    let still_present = l
        .selected_id
        .is_some_and(|id| l.rows.iter().any(|r| r.record.id == id));
    if !still_present {
        l.selected_id = l.rows.first().map(|r| r.record.id);
        if let Some(id) = l.selected_id {
            load_detail(app, id);
        } else {
            app.logger.detail = None;
        }
    }
}

fn load_more(app: &mut App) {
    let Some(host) = app.host.clone() else { return };
    let l = &mut app.logger;
    if l.paging || !l.loaded || l.rows.len() as u64 >= l.total {
        return;
    }
    l.paging = true;
    let generation = l.generation;
    let fut = host.query_traffic(
        l.query(),
        l.in_scope_only,
        l.sort,
        TrafficPage {
            offset: l.rows.len() as u64,
            limit: PAGE,
        },
    );
    app.spawn(fut, move |app, _, result| {
        if app.logger.generation != generation {
            return;
        }
        app.logger.paging = false;
        match result {
            Ok(res) => {
                let l = &mut app.logger;
                let seen: HashSet<i64> = l.rows.iter().map(|r| r.record.id).collect();
                let fresh: Vec<TrafficQueryRow> = res
                    .rows
                    .into_iter()
                    .filter(|r| !seen.contains(&r.record.id))
                    .collect();
                let empty = fresh.is_empty();
                l.rows.extend(fresh);
                l.total = if empty {
                    l.rows.len() as u64
                } else {
                    res.total.max(l.rows.len() as u64)
                };
            }
            Err(e) => query_failed(app, &e),
        }
    });
}

/// The annotations of exchanges `ids` changed (the message menu's Highlight): re-read the
/// loaded ones.
pub fn annotated(app: &mut App, ids: &[i64]) {
    let l = &mut app.logger;
    let loaded: HashSet<i64> = l.rows.iter().map(|r| r.record.id).collect();
    l.want_settle
        .extend(ids.iter().copied().filter(|id| loaded.contains(id)));
    pump(app);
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

fn next_step(l: &State) -> Step {
    if l.live_busy || !l.loaded {
        Step::Idle
    } else if !l.want_settle.is_empty() {
        Step::Settle
    } else if l.paused.is_some() {
        if l.want_count {
            Step::Count
        } else {
            Step::Idle
        }
    } else if l.want_tail {
        Step::Tail
    } else {
        Step::Idle
    }
}

fn pump(app: &mut App) {
    // A log nobody sees is brought up to date when it comes back, not row by row meanwhile.
    if !app.pane_visible(Pane::Logger) {
        return;
    }
    match next_step(&app.logger) {
        Step::Idle => {}
        Step::Count => {
            app.logger.want_count = false;
            count_new(app);
        }
        Step::Settle => {
            let ids: Vec<i64> = std::mem::take(&mut app.logger.want_settle)
                .into_iter()
                .collect();
            settle(app, ids);
        }
        Step::Tail => {
            app.logger.want_tail = false;
            tail(app);
        }
    }
}

fn tail(app: &mut App) {
    let Some(host) = app.host.clone() else { return };
    let l = &mut app.logger;
    l.live_busy = true;
    let generation = l.generation;
    let descending = l.sort.descending;
    if l.sort.column != TrafficSortColumn::Id {
        let want = l.rows.len().clamp(PAGE, WINDOW_CAP);
        let fut = host.query_traffic(
            l.query(),
            l.in_scope_only,
            l.sort,
            TrafficPage {
                offset: 0,
                limit: want,
            },
        );
        app.spawn(fut, move |app, _, result| {
            app.logger.live_busy = false;
            if app.logger.generation == generation
                && let Ok(res) = result
            {
                app.logger.rows = res.rows;
                app.logger.total = res.total;
            }
            pump(app);
        });
        return;
    }
    let filter = TrafficQueryFilter {
        after_id: Some(l.newest_loaded_id()),
        ..l.query()
    };
    let fut = host.query_traffic(
        filter,
        l.in_scope_only,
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
        app.logger.live_busy = false;
        if app.logger.generation == generation
            && let Ok(batch) = result
            && merge_tail(
                &mut app.logger.rows,
                &mut app.logger.total,
                batch,
                descending,
            )
        {
            app.logger.want_tail = true;
        }
        pump(app);
    });
}

/// How many exchanges the filter keeps were stored since the pause.
fn count_new(app: &mut App) {
    let Some(host) = app.host.clone() else { return };
    let l = &mut app.logger;
    let Some(filter) = l.since_pause() else {
        return;
    };
    l.live_busy = true;
    let generation = l.generation;
    let fut = host.query_traffic(
        filter,
        l.in_scope_only,
        TrafficSort::default(),
        TrafficPage {
            offset: 0,
            limit: 1,
        },
    );
    app.spawn(fut, move |app, _, result| {
        app.logger.live_busy = false;
        if app.logger.generation == generation
            && let Ok(res) = result
            && let Some(p) = &mut app.logger.paused
        {
            p.new = res.total;
        }
        pump(app);
    });
}

fn merge_tail(
    rows: &mut Vec<TrafficQueryRow>,
    total: &mut u64,
    batch: TrafficQueryResult,
    descending: bool,
) -> bool {
    if !descending && (rows.len() as u64) < *total {
        *total = rows.len() as u64 + batch.total;
        return false;
    }
    let more = batch.total > batch.rows.len() as u64 && !batch.rows.is_empty();
    let seen: HashSet<i64> = rows.iter().map(|r| r.record.id).collect();
    let fresh: Vec<TrafficQueryRow> = batch
        .rows
        .into_iter()
        .filter(|r| !seen.contains(&r.record.id))
        .collect();
    *total += fresh.len() as u64;
    if descending {
        let old = std::mem::take(rows);
        *rows = fresh.into_iter().rev().chain(old).collect();
    } else {
        rows.extend(fresh);
    }
    more
}

fn settle(app: &mut App, ids: Vec<i64>) {
    let Some(host) = app.host.clone() else { return };
    let l = &mut app.logger;
    l.live_busy = true;
    let generation = l.generation;
    let filter = TrafficQueryFilter {
        ids: Some(ids.clone()),
        ..l.query()
    };
    let fut = host.query_traffic(
        filter,
        l.in_scope_only,
        l.sort,
        TrafficPage {
            offset: 0,
            limit: ids.len(),
        },
    );
    app.spawn(fut, move |app, _, result| {
        app.logger.live_busy = false;
        if app.logger.generation == generation
            && let Ok(res) = result
        {
            let l = &mut app.logger;
            let newest = l.newest_loaded_id();
            if res.rows.iter().any(|r| r.record.id > newest) {
                l.want_tail = true;
            }
            let mut by_id: HashMap<i64, TrafficQueryRow> =
                res.rows.into_iter().map(|r| (r.record.id, r)).collect();
            let asked: HashSet<i64> = ids.iter().copied().collect();
            let before = l.rows.len();
            let old = std::mem::take(&mut l.rows);
            for r in old {
                if !asked.contains(&r.record.id) {
                    l.rows.push(r);
                } else if let Some(updated) = by_id.remove(&r.record.id) {
                    l.rows.push(updated);
                }
            }
            l.total = l.total.saturating_sub((before - l.rows.len()) as u64);
            if let Some(sel) = l.selected_id
                && ids.contains(&sel)
            {
                load_detail(app, sel);
            }
        }
        pump(app);
    });
}

fn load_detail(app: &mut App, id: i64) {
    let Some(host) = app.host.clone() else { return };
    let l = &mut app.logger;
    if l.detail_loading.is_some() {
        l.detail_wanted = Some(id);
        return;
    }
    l.detail_loading = Some(id);
    app.spawn(host.history_detail(id), move |app, _, result| {
        let l = &mut app.logger;
        l.detail_loading = None;
        let wanted = l.detail_wanted.take();
        let current = l.selected_id;
        match result {
            Ok(d) if current == Some(id) => {
                l.detail_rev = l.detail_rev.wrapping_add(1);
                l.detail = Some(d);
            }
            Ok(_) => {}
            Err(e) if current == Some(id) => {
                app.toast(Tone::Danger, format!("Failed to load #{id}: {e}"));
            }
            Err(_) => {}
        }
        // The same id again is a re-read asked for while this one was in flight (the exchange
        // finished meanwhile): what just landed may predate it.
        if let Some(next) = wanted.filter(|&w| app.logger.selected_id == Some(w)) {
            load_detail(app, next);
        }
    });
}

fn select_row(app: &mut App, id: i64) {
    if app.logger.selected_id == Some(id)
        && app
            .logger
            .detail
            .as_ref()
            .is_some_and(|d| d.detail.record.id == id)
    {
        return;
    }
    app.logger.selected_id = Some(id);
    load_detail(app, id);
}

/// Enter or Apply: an expression that does not parse stays in the field with the reason under
/// it, and the one in force (with the rows and the live tail it drives) stays.
fn apply_httpql(app: &mut App) {
    let l = &mut app.logger;
    l.httpql_error = expression_error(&l.httpql_draft);
    if l.httpql_error.is_none() {
        l.httpql_applied = l.httpql_draft.trim().to_string();
        reload(app);
    }
}

fn clear_filters(app: &mut App) {
    let l = &mut app.logger;
    l.tools.clear();
    l.status_classes.clear();
    l.methods.clear();
    l.in_scope_only = false;
    l.search.clear();
    l.httpql_draft.clear();
    l.httpql_applied.clear();
    l.httpql_error = None;
    reload(app);
}

/// Exchange `id` as a message: read in full when the detail shows it, else its row's summary
/// (the menu reads the rest when an item needs it).
fn message_of(app: &App, id: i64) -> Option<Message> {
    let l = &app.logger;
    if let Some(d) = l.detail.as_ref().filter(|d| d.detail.record.id == id) {
        return Some(Message::from_detail(&d.detail, SOURCE));
    }
    l.rows
        .iter()
        .find(|r| r.record.id == id)
        .map(|r| Message::from_record(&r.record, SOURCE))
}

/// Send exchange `id` to `to` (the grid's ⌘R, ⌘I, ⌘O).
fn send_to(app: &mut App, act: &mut Act, to: Pane, id: i64) {
    if let Some(msg) = message_of(app, id) {
        message::send_read(app, act, to, &msg, Part::Request);
    }
}

/// The shared message menu on exchange `id`, with Highlight.
fn menu(app: &App, cx: &Cx, id: i64) -> Vec<MenuOption<App>> {
    let Some(msg) = message_of(app, id) else {
        return Vec::new();
    };
    let row = app.logger.rows.iter().find(|r| r.record.id == id);
    let current = row.map(|r| r.color.as_str()).unwrap_or_default();
    let mut extra = Vec::new();
    if row.is_some_and(|r| r.record.status_code > 0) {
        extra.push(
            MenuOption::new("Copy links in response")
                .on_press(move |app: &mut App, _| history_actions::copy_links(app, id)),
        );
    }
    extra.push(
        MenuOption::new("Save item")
            .on_press(move |app: &mut App, _| history_actions::save_items(app, vec![id])),
    );
    message::menu(
        app,
        cx,
        &msg,
        MenuKind::default()
            .highlight(vec![id], current)
            .extra(extra)
            .delete("Delete item", move |app: &mut App, _| delete(app, id)),
    )
}

/// Delete exchange `id` (the row menu shows one row at a time, so nothing to confirm). The log
/// reloads whatever happened.
fn delete(app: &mut App, id: i64) {
    let Some(host) = app.host.clone() else { return };
    app.spawn(host.delete_traffic(vec![id]), move |app, _, result| {
        match result {
            Ok(gone) => {
                crate::panes::history::actions::report_deletion(
                    app,
                    &gone,
                    "exchange",
                    "exchanges",
                );
                if gone.deleted > 0 && app.logger.selected_id == Some(id) {
                    app.logger.selected_id = None;
                    app.logger.detail = None;
                }
            }
            Err(e) => app.toast(Tone::Danger, format!("Could not delete #{id}: {e}")),
        }
        reload(app);
    });
}

/// A secondary press on row `id`: it becomes the selection and its menu opens.
fn open_menu(app: &mut App, id: i64, at: weft::Point) {
    select_row(app, id);
    app.logger.menu_row = Some(id);
    app.logger.menu.open_at(at);
}

/// Pause or resume. Paused, the table keeps its rows at the newest exchange shown; the store
/// is then asked for the newest exchange it holds (a filter may hide newer ones stored before
/// the pause), which becomes the line. Resume reads the log again with what came since.
fn toggle_live(app: &mut App) {
    if app.logger.paused.is_some() {
        app.logger.resume();
        reload(app);
        return;
    }
    let shown = app.logger.newest_loaded_id();
    app.logger.pause(shown);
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
    app.spawn(newest, |app, _, result| {
        if let Some(p) = &mut app.logger.paused
            && let Ok(res) = result
            && let Some(row) = res.rows.first()
        {
            p.up_to = p.up_to.max(row.record.id);
            app.logger.want_count = true;
        }
        pump(app);
    });
}

// ---- Sizing helpers ----------------------------------------------------------------------

fn words_w(t: &Theme, words: &str) -> f32 {
    ui::text_w(Tokens::of(t).text.body.size, words)
}

fn control_w(t: &Theme, words: &str, has_icon: bool) -> f32 {
    let tk = Tokens::of(t);
    words_w(t, words) + 2.0 * tk.block + if has_icon { tk.icon + tk.gap } else { 0.0 }
}

// ---- Toolbars ----------------------------------------------------------------------------

fn set_panel(app: &mut App, panel: Panel, on: bool) {
    app.logger.panel = if on { panel } else { Panel::None };
}

/// Change a filter of the panel and query again.
fn set_filter(app: &mut App, change: impl FnOnce(&mut State)) {
    change(&mut app.logger);
    reload(app);
}

fn toggle_in<T: PartialEq>(list: &mut Vec<T>, v: T) {
    match list.iter().position(|x| *x == v) {
        Some(at) => {
            list.remove(at);
        }
        None => list.push(v),
    }
}

/// The Filter panel, built like History's: a label column and, beside it, outlined chips for the
/// sets (tools, status classes, methods) and a checkbox for the option that stands alone.
fn filter_panel(app: &App, cx: &Cx) -> El<App> {
    let t = cx.theme();
    let tk = Tokens::of(t);
    let l = &app.logger;
    let panel_w = FILTER_W.min(app.pane_width(cx, Pane::Logger));
    let form = Form::of(cx, panel_w);
    let tools = chips(
        cx,
        form,
        ALL_TOOLS
            .into_iter()
            .map(|tool| {
                let label = tool_label(tool);
                (
                    chip(
                        cx,
                        format!("logger-tool-{}", label.to_ascii_lowercase()),
                        label,
                        None,
                        l.tools.contains(&tool),
                        move |app| set_filter(app, |l| toggle_tool(&mut l.tools, tool)),
                    ),
                    chip_w(cx, label, false),
                )
            })
            .collect(),
    );
    let status = chips(
        cx,
        form,
        (1u8..=5)
            .map(|c| {
                let label = format!("{c}xx");
                (
                    chip(
                        cx,
                        format!("logger-f-{c}xx"),
                        &label,
                        None,
                        l.status_classes.contains(&c),
                        move |app| set_filter(app, |l| toggle_in(&mut l.status_classes, c)),
                    ),
                    chip_w(cx, &label, false),
                )
            })
            .collect(),
    );
    let methods = chips(
        cx,
        form,
        METHODS
            .into_iter()
            .map(|m| {
                (
                    chip(
                        cx,
                        format!("logger-f-method-{}", m.to_ascii_lowercase()),
                        m,
                        None,
                        l.methods.iter().any(|x| x == m),
                        move |app| set_filter(app, |l| toggle_in(&mut l.methods, m.to_string())),
                    ),
                    chip_w(cx, m, false),
                )
            })
            .collect(),
    );
    let scope = checks(
        cx,
        form,
        vec![(
            check(
                cx,
                "logger-f-scope",
                "In scope only",
                l.in_scope_only,
                |app| set_filter(app, |l| l.in_scope_only = !l.in_scope_only),
            ),
            0.0,
        )],
        1,
    );
    let httpql_field = ui::field(
        cx,
        "logger-httpql",
        "HTTPQL expression",
        l.httpql_draft.clone(),
    )
    .placeholder("tool == \"repeater\" and status >= 400")
    .invalid(l.httpql_error.is_some())
    .clearable(true)
    .on_change(|app: &mut App, _, v| {
        let l = &mut app.logger;
        let emptied = v.is_empty();
        l.httpql_draft = v;
        if emptied {
            l.httpql_error = None;
            if !l.httpql_applied.is_empty() {
                l.httpql_applied.clear();
                reload(app);
            }
        }
    })
    .on_submit(|app: &mut App, _| apply_httpql(app))
    .build(cx);
    let mut httpql = col().w_full().gap(tk.gap).child(
        row()
            .w_full()
            .gap(tk.gap)
            .align(Align::Center)
            .child(httpql_field.w(0.0).grow(1.0))
            .child(
                ui::button(cx, "logger-httpql-apply", "Apply", Kind::Quiet)
                    .on_press(|app: &mut App, _| apply_httpql(app))
                    .build(cx),
            ),
    );
    if let Some(err) = &l.httpql_error {
        httpql = httpql.child(
            ui::text::caption(t, err.clone())
                .key("logger-httpql-error")
                .color(t.colors.danger)
                .tooltip(err.clone())
                .w_full(),
        );
    }
    let active = l.filters_on() > 0 || !l.httpql_draft.is_empty();
    ui::popover_panel("logger-filter-panel", FILTER_KEY, "Filter")
        .width(panel_w)
        .child(
            col()
                .w_full()
                .gap(space::XL)
                .child(col().w_full().gap(tk.block).child(line(
                    cx,
                    form,
                    "logger-f-row-scope",
                    "Show",
                    scope,
                )))
                .child(
                    col()
                        .w_full()
                        .gap(tk.block)
                        .child(line(cx, form, "logger-f-row-status", "Status", status))
                        .child(line(cx, form, "logger-f-row-method", "Method", methods))
                        .child(line(cx, form, "logger-f-row-tool", "Tool", tools)),
                )
                .child(line(cx, form, "logger-f-row-httpql", "HTTPQL", httpql)),
        )
        .on_reset(active, |app: &mut App, _| clear_filters(app))
        .on_close(|app: &mut App, _| set_panel(app, Panel::None, false))
        .build(cx)
}

/// The Table settings panel: the grid's columns.
fn columns_panel(app: &App, cx: &Cx) -> El<App> {
    let cols: Vec<ui::Column<'_>> = LOG_COLS
        .iter()
        .zip(app.logger.shown)
        .map(|(c, shown)| ui::Column {
            id: c.id,
            title: c.title,
            shown,
        })
        .collect();
    let changed = app.logger.shown != default_shown();
    ui::popover_panel("logger-columns-panel", COLUMNS_KEY, "Table settings")
        .width(space::XXL * 7.0)
        .child(ui::table_settings(
            cx,
            "logger-col",
            &cols,
            |app: &mut App, _, i| {
                let shown = &mut app.logger.shown;
                // The grid keeps one column at least.
                if shown[i] && shown.iter().filter(|on| **on).count() == 1 {
                    return;
                }
                shown[i] = !shown[i];
            },
        ))
        .on_reset(changed, |app: &mut App, _| {
            app.logger.shown = default_shown();
        })
        .on_close(|app: &mut App, _| set_panel(app, Panel::None, false))
        .build(cx)
}

/// Export HAR: the loaded rows, which are what the filter shows, saved as
/// `exports/logger-<ms>.har` in the workspace.
fn export_har(app: &mut App) {
    let Some(host) = app.host.clone() else { return };
    let ids: Vec<i64> = app.logger.rows.iter().map(|r| r.record.id).collect();
    let save = host.clone();
    app.spawn(
        async move {
            let har = host.export_har(Some(ids)).await?;
            save.save_export(format!("logger-{}.har", now_ms()), har)
                .await
        },
        |app, _, result| match result {
            Ok(path) => app.toast(Tone::Neutral, format!("Saved HAR to {path}.")),
            Err(e) => app.toast(Tone::Danger, format!("HAR export failed: {e}")),
        },
    );
}

/// One CSV field: quoted when it holds a comma, a quote or a line break.
fn csv_field(s: &str) -> String {
    // A spreadsheet runs a cell that starts with one of these as a formula; the target site
    // controls paths, queries and notes, so such a cell starts with `'` and stays text.
    let s = if s.starts_with(['=', '+', '-', '@', '\t', '\r']) {
        format!("'{s}")
    } else {
        s.to_string()
    };
    if s.contains([',', '"', '\n', '\r']) {
        format!("\"{}\"", s.replace('"', "\"\""))
    } else {
        s
    }
}

/// The loaded rows as CSV, Open Suite's Logger columns: `#, Time, Tool, Method, Host, Path,
/// Query, Param count, Status code, Length, Duration (ms), Comment`.
pub fn rows_csv(rows: &[TrafficQueryRow]) -> String {
    let mut out = String::from(
        "#,Time,Tool,Method,Host,Path,Query,Param count,Status code,Length,Duration (ms),Comment\r\n",
    );
    for r in rows {
        let (path, query) = r
            .record
            .path
            .split_once('?')
            .unwrap_or((r.record.path.as_str(), ""));
        let fields = [
            r.record.id.to_string(),
            r.record.timestamp_ms.to_string(),
            tool_label(r.record.tool).to_string(),
            r.record.method.clone(),
            r.record.host.clone(),
            path.to_string(),
            query.to_string(),
            r.param_count.map_or_else(String::new, |n| n.to_string()),
            if r.record.status_code > 0 {
                r.record.status_code.to_string()
            } else {
                String::new()
            },
            r.response_length
                .map_or_else(String::new, |n| n.to_string()),
            r.duration_ms.map_or_else(String::new, |n| n.to_string()),
            r.note.clone(),
        ];
        let line: Vec<String> = fields.iter().map(|f| csv_field(f)).collect();
        out.push_str(&line.join(","));
        out.push_str("\r\n");
    }
    out
}

/// Export CSV: the loaded rows, saved as `exports/logger-<ms>.csv` in the workspace.
fn export_csv(app: &mut App) {
    let Some(host) = app.host.clone() else { return };
    let csv = rows_csv(&app.logger.rows);
    app.spawn(
        host.save_export(format!("logger-{}.csv", now_ms()), csv),
        |app, _, result| match result {
            Ok(path) => app.toast(Tone::Neutral, format!("Saved CSV to {path}.")),
            Err(e) => app.toast(Tone::Danger, format!("CSV export failed: {e}")),
        },
    );
}

/// The one row: search, Live, the count, Filter, Table settings, More.
fn toolbar(app: &App, cx: &Cx, width: f32) -> El<App> {
    let t = cx.theme();
    let tk = Tokens::of(t);
    let l = &app.logger;
    let live_label = match l.paused {
        None => "Live".to_string(),
        Some(Paused { new: 0, .. }) => "Paused".to_string(),
        Some(Paused { new, .. }) => format!("Paused, {new} new"),
    };
    let live_tip = if l.paused.is_some() {
        "The table is frozen; traffic is still being stored. Press to resume and show it."
    } else {
        "New traffic appears as it is stored. Pausing freezes the table; traffic is still stored."
    };
    let live_w = tk.control_h + space::XS + tk.gap + ui::text_w(tk.text.label.size, &live_label);
    let count_str = if l.total == 1 {
        "1 request".to_string()
    } else {
        format!("{} requests", l.total)
    };
    let count_w = ui::data_w(tk.text.label.size, &count_str);
    let room = width - 2.0 * tk.inset;
    let ends_w = count_w + live_w + 3.0 * (tk.control_h + tk.gap) + 2.0 * tk.gap;
    let wanted = control_w(t, SEARCH_PLACEHOLDER, true);
    let search_w = (room - ends_w).clamp(SEARCH_MIN_W, wanted.max(SEARCH_MIN_W));
    let search = ui::field(
        cx,
        "logger-search",
        "Search logged traffic",
        l.search.clone(),
    )
    .placeholder(if search_w >= wanted {
        SEARCH_PLACEHOLDER
    } else {
        "Search"
    })
    .leading_icon(Builtin::Search)
    .clearable(true)
    .on_change(|app: &mut App, _, v| {
        app.logger.search = v;
        reload(app);
    })
    .build(cx)
    .w(search_w);
    let live_switch = row()
        .key("logger-live-switch")
        .gap(tk.gap)
        .align(Align::Center)
        .child(
            ui::switch("logger-live", "Live")
                .on(l.paused.is_none())
                .hide_label()
                .on_change(|app: &mut App, _, _| toggle_live(app))
                .build(cx),
        )
        .child(
            ui::text::label(t, live_label)
                .key("logger-live-label")
                .tabular_nums()
                .color(if l.paused.is_none() {
                    t.colors.text_strong
                } else {
                    t.colors.text_muted
                }),
        )
        .tooltip(live_tip);
    let live = Item::new(live_switch, live_w).fold(
        1,
        MenuOption::new("Live tail")
            .checked(l.paused.is_none())
            .on_press(|app: &mut App, _| toggle_live(app)),
    );
    let count = ui::text::figure(t, count_str)
        .key("logger-count")
        .color(t.colors.text_muted);
    let filter = (l.panel == Panel::Filter).then(|| filter_panel(app, cx));
    let columns = (l.panel == Panel::Columns).then(|| columns_panel(app, cx));
    let has_filters = l.has_active_filters();
    ui::toolbar("logger-toolbar", width)
        .start(Item::new(search, search_w))
        .start(live)
        .end(Item::new(count, count_w))
        .filter(
            cx,
            FILTER_KEY,
            l.filters_on(),
            |app, on| set_panel(app, Panel::Filter, on),
            filter,
        )
        .table_settings(
            cx,
            COLUMNS_KEY,
            |app, on| set_panel(app, Panel::Columns, on),
            columns,
        )
        .more(
            MenuOption::new("Export CSV")
                .icon(Builtin::Download)
                .disabled(l.rows.is_empty())
                .on_press(|app: &mut App, _| export_csv(app)),
        )
        .more(
            MenuOption::new("Export HAR")
                .icon(Builtin::Download)
                .disabled(l.rows.is_empty())
                .on_press(|app: &mut App, _| export_har(app)),
        )
        .more(
            MenuOption::new("Clear filters")
                .disabled(!has_filters)
                .on_press(|app: &mut App, _| clear_filters(app)),
        )
        .build(app, cx)
}

// ---- Grid --------------------------------------------------------------------------------

struct LogCol {
    id: &'static str,
    title: &'static str,
    width: f32,
    sort: TrafficSortColumn,
    numeric: bool,
    keep: u8,
    /// Shown until Table settings says otherwise.
    default_on: bool,
}

/// The columns shown by default.
fn default_shown() -> [bool; LOG_COLS.len()] {
    LOG_COLS.map(|c| c.default_on)
}

const LOG_COLS: [LogCol; 10] = [
    LogCol {
        id: "id",
        title: "#",
        width: 68.0,
        sort: TrafficSortColumn::Id,
        numeric: true,
        keep: 7,
        default_on: true,
    },
    LogCol {
        id: "tool",
        title: "Tool",
        width: 88.0,
        sort: TrafficSortColumn::Tool,
        numeric: false,
        keep: 6,
        default_on: true,
    },
    LogCol {
        id: "method",
        title: "Method",
        width: 76.0,
        sort: TrafficSortColumn::Method,
        numeric: false,
        keep: 8,
        default_on: true,
    },
    LogCol {
        id: "host",
        title: "Host",
        width: 168.0,
        sort: TrafficSortColumn::Host,
        numeric: false,
        keep: 4,
        default_on: true,
    },
    LogCol {
        id: "path",
        title: "Path",
        width: 240.0,
        sort: TrafficSortColumn::Url,
        numeric: false,
        keep: 9,
        default_on: true,
    },
    LogCol {
        id: "status",
        title: "Status",
        width: 78.0,
        sort: TrafficSortColumn::Status,
        numeric: true,
        keep: 5,
        default_on: true,
    },
    LogCol {
        id: "length",
        title: "Length",
        width: 76.0,
        sort: TrafficSortColumn::Length,
        numeric: true,
        keep: 2,
        default_on: true,
    },
    LogCol {
        id: "duration",
        title: "Duration",
        width: 84.0,
        sort: TrafficSortColumn::Duration,
        numeric: true,
        keep: 3,
        default_on: true,
    },
    LogCol {
        id: "query",
        title: "Query",
        width: 160.0,
        sort: TrafficSortColumn::Query,
        numeric: false,
        keep: 1,
        default_on: false,
    },
    LogCol {
        id: "params",
        title: "Param count",
        width: 96.0,
        sort: TrafficSortColumn::ParamCount,
        numeric: true,
        keep: 1,
        default_on: false,
    },
];

fn fit_cols(room: f32, shown: &[bool; LOG_COLS.len()]) -> Vec<(usize, f32)> {
    let mut cols: Vec<usize> = (0..LOG_COLS.len()).filter(|&i| shown[i]).collect();
    let path_min = 140.0;
    let least = |cols: &[usize]| -> f32 {
        cols.iter()
            .map(|&i| if i == 4 { path_min } else { LOG_COLS[i].width })
            .sum()
    };
    while cols.len() > 2 && least(&cols) > room {
        // A column turned on in Table settings stays; only the default set gives way.
        let Some(at) = (0..cols.len())
            .filter(|&at| LOG_COLS[cols[at]].default_on)
            .min_by_key(|&at| LOG_COLS[cols[at]].keep)
        else {
            break;
        };
        cols.remove(at);
    }
    let mut widths: Vec<(usize, f32)> = cols.iter().map(|&i| (i, LOG_COLS[i].width)).collect();
    let total: f32 = widths.iter().map(|(_, w)| w).sum();
    if let Some(at) = cols
        .iter()
        .position(|&i| i == 4)
        .or(cols.len().checked_sub(1))
    {
        let (_, w) = &mut widths[at];
        *w = (*w + room - total).max(path_min);
    }
    widths
}

fn sort_by(app: &mut App, col_idx: usize) {
    let Some(c) = LOG_COLS.get(col_idx) else {
        return;
    };
    if app.logger.sort.column == c.sort {
        app.logger.sort.descending = !app.logger.sort.descending;
    } else {
        app.logger.sort.column = c.sort;
        app.logger.sort.descending = matches!(c.sort, TrafficSortColumn::Id);
    }
    reload(app);
}

fn on_grid_key(app: &mut App, act: &mut Act, ev: &KeyEvent, row_h: f32) -> bool {
    let l = &app.logger;
    let n = l.rows.len();
    if n == 0 || ev.mods.alt {
        act.view_unchanged();
        return false;
    }
    if let Some(to) = message::send_key(ev) {
        let Some(id) = l.selected_id else {
            act.view_unchanged();
            return false;
        };
        send_to(app, act, to, id);
        return true;
    }
    let at = l
        .selected_id
        .and_then(|id| l.rows.iter().position(|r| r.record.id == id));
    if ev.key == "Enter" {
        if let Some(id) = l.selected_id {
            send_to(app, act, Pane::Repeater, id);
            return true;
        }
        return false;
    }
    let page = grid::page_rows("logger-grid-scroll", row_h, 0.0);
    if let Some(to) = grid::nav_target(ev, at, n, page) {
        let id = app.logger.rows[to].record.id;
        select_row(app, id);
        act.scroll_to_row("logger-grid", to, Align::Stretch);
        return true;
    }
    act.view_unchanged();
    false
}

/// What a row of the grid shows, owned: the row's version is a hash of it.
#[derive(Hash)]
struct Line {
    id: i64,
    tool: &'static str,
    method: String,
    host: String,
    path: String,
    status: String,
    muted: bool,
    status_code: i64,
    length: String,
    duration: String,
    params: String,
    color: String,
}

impl Line {
    fn of(r: &TrafficQueryRow) -> Line {
        let (status, muted) = status_text(r);
        Line {
            id: r.record.id,
            tool: tool_label(r.record.tool),
            method: r.record.method.clone(),
            host: r.record.host.clone(),
            path: r.record.path.clone(),
            status,
            muted,
            status_code: i64::from(r.record.status_code),
            length: format_bytes(r.response_length),
            duration: duration_text(r),
            params: r.param_count.map_or_else(String::new, |n| n.to_string()),
            color: r.color.clone(),
        }
    }
}

/// One row of the grid.
fn log_row(
    t: &weft::Theme,
    line: &Line,
    chosen: bool,
    cols: &[(usize, f32)],
    min_w: f32,
) -> El<App> {
    let ink = grid::Ink::of(t);
    let id = line.id;
    let cells = cols.iter().enumerate().map(|(d, &(ci, w))| {
        let inner = match LOG_COLS[ci].id {
            "id" => Some(
                grid::data(&ink, format!("#{id}"), ink.muted)
                    .text_align(TextAlign::End)
                    .tooltip(format!("#{id}")),
            ),
            "tool" => Some(grid::data(&ink, line.tool, ink.body).tooltip(line.tool)),
            "method" => Some(
                grid::data(
                    &ink,
                    line.method.clone(),
                    theme::method_color(t, &line.method),
                )
                .weight(ink.semibold)
                .tooltip(line.method.clone()),
            ),
            "host" => {
                Some(grid::data(&ink, line.host.clone(), ink.body).tooltip(line.host.clone()))
            }
            "path" => {
                Some(grid::data(&ink, line.path.clone(), ink.body).tooltip(line.path.clone()))
            }
            "status" => {
                let color = if line.muted {
                    ink.muted
                } else {
                    theme::status_color(t, u16::try_from(line.status_code).ok().filter(|c| *c > 0))
                };
                let mut cell = grid::data(&ink, line.status.clone(), color)
                    .text_align(TextAlign::End)
                    .tooltip(line.status.clone());
                if !line.muted {
                    cell = cell.weight(ink.semibold);
                }
                Some(cell)
            }
            "length" => Some(
                grid::data(&ink, line.length.clone(), ink.body)
                    .text_align(TextAlign::End)
                    .tooltip(line.length.clone()),
            ),
            "duration" => Some(
                grid::data(&ink, line.duration.clone(), ink.muted)
                    .text_align(TextAlign::End)
                    .tooltip(line.duration.clone()),
            ),
            "query" => {
                let q = line.path.split_once('?').map_or("", |(_, q)| q).to_string();
                Some(grid::data(&ink, q.clone(), ink.body).tooltip(q))
            }
            "params" => Some(
                grid::data(&ink, line.params.clone(), ink.body)
                    .text_align(TextAlign::End)
                    .tooltip(line.params.clone()),
            ),
            _ => None,
        };
        grid::cell(&ink, d, w, inner)
    });
    let tint = theme::highlight_color(t, &line.color).map(|c| theme::highlight_tint(c, chosen));
    grid::row_of(&ink, chosen, tint, min_w, cells)
        .cursor(Cursor::Pointer)
        .on_press(move |app: &mut App| select_row(app, id))
        .on_double_click_with(move |app: &mut App, act| send_to(app, act, Pane::Repeater, id))
        .on_context_menu_with(move |app: &mut App, _, ev: ContextEvent| open_menu(app, id, ev.at))
}

fn grid_region(app: &App, cx: &Cx, width: f32) -> El<App> {
    let t = cx.theme();
    let l = &app.logger;

    if l.rows.is_empty() {
        if !l.loaded {
            return ui::empty_state(cx, "logger-loading", "Loading the log", None, None);
        }
        if let Some(err) = &l.error {
            let retry = ui::button(cx, "logger-retry", "Retry", Kind::Quiet)
                .on_press(|app: &mut App, _| reload(app))
                .build(cx);
            return ui::empty_state(
                cx,
                "logger-error",
                "The log could not be read",
                Some(err),
                Some(retry),
            );
        }
        if l.has_active_filters() {
            let clear = ui::button(cx, "logger-empty-clear", "Clear filters", Kind::Quiet)
                .on_press(|app: &mut App, _| clear_filters(app))
                .build(cx);
            return ui::empty_state(
                cx,
                "logger-empty",
                "No requests match the filter",
                None,
                Some(clear),
            );
        }
        return ui::empty_state(
            cx,
            "logger-empty",
            "No requests logged yet",
            Some("Requests from every tool appear here as they are sent."),
            None,
        );
    }

    let cols: Rc<[(usize, f32)]> = Rc::from(fit_cols(width.max(320.0), &l.shown));
    let min_w: f32 = cols.iter().map(|(_, w)| *w).sum();
    let ink = grid::Ink::of(t);
    let selected_id = l.selected_id;
    let sort = l.sort;
    let row_count = l.rows.len();

    let mut head = row()
        .role(Role::Row)
        .w_full()
        .min_w(min_w)
        .h(ink.row_h)
        .fill(ui::color::island(t))
        .align(Align::Center);
    for (d, &(ci, w)) in cols.iter().enumerate() {
        let c = &LOG_COLS[ci];
        let active = sort.column == c.sort;
        let mut cell = grid::header_cell(&ink, d, w, c.title, c.numeric)
            .key(format!("logger-grid:h:{}", c.id))
            .gap(space::XS)
            .hover_fill(ink.hover)
            .cursor(Cursor::Pointer)
            .on_press(move |app: &mut App| sort_by(app, ci));
        if active {
            cell = cell
                .sort_order(if sort.descending {
                    SortOrder::Descending
                } else {
                    SortOrder::Ascending
                })
                .child(
                    icon(if sort.descending {
                        Builtin::ArrowDown
                    } else {
                        Builtin::ArrowUp
                    })
                    .size(ink.size)
                    .color(t.colors.text_strong)
                    .el()
                    .shrink(0.0),
                );
        }
        head = head.child(cell);
    }
    head = head.child(
        el().absolute()
            .left(0.0)
            .right(0.0)
            .bottom(0.0)
            .h(1.0)
            .fill(ink.line),
    );

    let cols_body = Rc::clone(&cols);
    let ids: Rc<[i64]> = l.rows.iter().map(|r| r.record.id).collect();
    let dark = t.scheme == weft::Scheme::Dark;
    let layout = {
        let mut h = std::hash::DefaultHasher::new();
        for (c, w) in cols.iter() {
            (c, w.to_bits()).hash(&mut h);
        }
        min_w.to_bits().hash(&mut h);
        dark.hash(&mut h);
        h.finish()
    };
    let body_list = list(
        "logger-grid",
        row_count,
        move |i| format!("logger-r-{}", ids[i]),
        move |app: &App, cx: &Cx, i| {
            let Some(r) = app.logger.rows.get(i) else {
                return el();
            };
            let id = r.record.id;
            let chosen = selected_id == Some(id);
            let line = Line::of(r);
            let version = {
                let mut h = std::hash::DefaultHasher::new();
                (&line, chosen, layout).hash(&mut h);
                h.finish()
            };
            let theme = cx.theme().clone();
            let cols = Rc::clone(&cols_body);
            // A row is built again only when what it shows changes: a new row above it
            // moves it, it does not change it.
            memo(format!("logger-row-{id}"), version, move || {
                log_row(&theme, &line, chosen, &cols, min_w)
            })
        },
    )
    .role(Role::Grid)
    .focusable()
    .focus_ring(t.colors.focus_ring)
    .on_key_with(move |app: &mut App, act: &mut Act, ev: &KeyEvent| {
        on_grid_key(app, act, ev, ink.row_h)
    });

    // The items are built only while the menu is open, on the row it was opened on.
    let items = match l.menu_row.filter(|_| l.menu.is_open()) {
        Some(id) => menu(app, cx, id),
        None => Vec::new(),
    };
    let region = col()
        .key("logger-grid-region")
        .w_full()
        .h_full()
        .child(head.shrink(0.0))
        .child(
            col()
                .w_full()
                .grow(1.0)
                .h(0.0)
                .fade_scroll_y(cx, "logger-grid-scroll", ui::Surface::Island)
                .on_scroll_with(|app: &mut App, act: &mut Act, sc: ScrollState| {
                    let near_end = sc.content.h - (sc.offset.y + sc.viewport.h) < NEAR_END;
                    let faded = ui::track("logger-grid-scroll", &sc);
                    if near_end {
                        load_more(app);
                    } else if !faded {
                        act.view_unchanged();
                    }
                })
                .child(body_list.w_full()),
        );
    ContextMenu::new("logger-menu", region)
        .items(items)
        .bind(&l.menu, |app: &mut App| &mut app.logger.menu)
        .build(cx)
}

// ---- Detail view -------------------------------------------------------------------------

fn detail_side(app: &App, cx: &Cx, is_request: bool, side_size: Size) -> El<App> {
    let t = cx.theme();
    let tk = Tokens::of(t);
    let l = &app.logger;
    let id_tag = if is_request { "request" } else { "response" };
    let title = if is_request { "Request" } else { "Response" };
    let mode = if is_request {
        l.request_mode
    } else {
        l.response_mode
    };
    let open_which = if is_request {
        OpenMenu::ReqMode
    } else {
        OpenMenu::ResMode
    };

    let mut head = row()
        .key(format!("logger-{id_tag}-head"))
        .w_full()
        .shrink(0.0)
        .h(tk.control_h + 2.0 * space::XS)
        .pad_xy(tk.inset, 0.0)
        .gap(tk.gap)
        .align(Align::Center)
        .child(ui::text::body_strong(t, title).shrink(0.0));

    // One compact row: the title, the response's status, and the view.
    if !is_request && let Some(r) = l.selected_row() {
        let (words, muted) = status_text(r);
        let status = if muted || r.record.status_code == 0 {
            ui::text::data_muted(t, words)
        } else {
            let tone = match r.record.status_code {
                500.. => Tone::Danger,
                400..=499 => Tone::Warning,
                300..=399 => Tone::Accent,
                _ => Tone::Success,
            };
            ui::tag(cx, format!("HTTP {}", r.record.status_code), tone)
        };
        head = head.child(status.key("logger-response-status").shrink(0.0));
    }

    head = head.child(el().grow(1.0));

    head = head.child(
        ui::segmented(
            &format!("logger-{id_tag}-mode"),
            &format!("{title} view"),
            Mode::ALL.map(Mode::label),
        )
        .selected(Mode::ALL.iter().position(|&m| m == mode))
        .on_select(move |app: &mut App, _, idx| {
            app.logger.open_menu = None;
            if let Some(&next) = Mode::ALL.get(idx) {
                if is_request {
                    app.logger.request_mode = next;
                } else {
                    app.logger.response_mode = next;
                }
            }
        })
        .fold(
            side_size,
            l.open_menu == Some(open_which),
            move |app: &mut App, on| {
                app.logger.open_menu = on.then_some(open_which);
            },
        )
        .build(cx)
        .shrink(0.0),
    );

    let shown = l.detail.as_ref().filter(|_| l.selected_id.is_some());
    let body_el = match shown.map(|d| Arc::clone(&d.view)) {
        Some(view)
            if !(if is_request {
                view.request.empty
            } else {
                view.response.empty
            }) =>
        {
            let keys = detail::Keys {
                well: format!("logger-{id_tag}-body"),
                scroll: format!("logger-{id_tag}-scroll"),
                list: format!("logger-{id_tag}-lines"),
                row: format!("logger-{id_tag}-l"),
                text: format!("logger-{id_tag}-t"),
                memo: format!("logger-{id_tag}-m"),
            };
            let version = detail::version(l.detail_rev, mode, t);
            let marks = crate::shell::find::marks(app, Pane::Logger, usize::from(!is_request));
            detail::message(cx, keys, view, is_request, mode, version, marks)
        }
        _ => detail::empty(
            t,
            &format!("logger-{id_tag}-empty"),
            &format!("Select an exchange to inspect its {id_tag}."),
        ),
    };

    let (model, get): (_, fn(&mut App) -> &mut ContextMenuModel) = if is_request {
        (&l.request_menu, |app| &mut app.logger.request_menu)
    } else {
        (&l.response_menu, |app| &mut app.logger.response_menu)
    };
    let body_el = match shown.map(|d| d.detail.record.id) {
        Some(id) => {
            let items = if model.is_open() {
                menu(app, cx, id)
            } else {
                Vec::new()
            };
            ContextMenu::new(format!("logger-{id_tag}-menu"), body_el)
                .items(items)
                .bind(model, get)
                .build(cx)
        }
        None => body_el,
    };

    col()
        .key(format!("logger-{id_tag}"))
        .w_full()
        .h_full()
        .child(head)
        .child(body_el)
}

// ---- Root view ---------------------------------------------------------------------------

/// The island header's action: read the log again.
pub fn header_actions(_: &App, cx: &Cx) -> Vec<El<App>> {
    vec![
        ui::chrome_button("logger-refresh", "Refresh logger", Builtin::Refresh)
            .on_press(|app: &mut App, _| reload(app))
            .build(cx)
            .tooltip("Refresh logger"),
    ]
}

/// The header's sub-tabs (`panes::subtabs`): this pane has none yet.
pub fn subtabs(_app: &crate::App) -> Vec<super::SubTab> {
    Vec::new()
}

/// The header's sub-tab at `index` was chosen.
pub fn select_section(_app: &mut crate::App, _index: usize) {}

pub fn view(app: &App, cx: &Cx) -> El<App> {
    let t = cx.theme();
    let tk = Tokens::of(t);
    let width = app.pane_width(cx, Pane::Logger);
    let compact = app.pane_size(cx, Pane::Logger) == Size::Compact;

    let detail_min = 4.0 * tk.row_h + tk.block;
    let l = &app.logger;

    // The grid over the exchange, shared 46 to 54 until the divider is dragged; in a compact
    // pane the request over the response in a scroll.
    let body = if l.rows.is_empty() {
        grid_region(app, cx, width).w_full().grow(1.0).h(0.0)
    } else {
        let split = ui::split(
            "logger-split",
            "Resize log and detail",
            &l.split_ratio,
            (width, app.below_toolbar(cx, Pane::Logger)),
        )
        .axis(ui::Axis::Vertical)
        .bounds(0.2, 0.8);
        let sides = ui::split(
            "logger-sides",
            "Resize request and response",
            &l.side_ratio,
            split.layout().second,
        )
        .bounds(0.25, 0.75);
        let at = sides.layout();
        let size_of = |w: f32| Size::of(if compact { width } else { w });
        let req = detail_side(app, cx, true, size_of(at.first.0));
        let res = detail_side(app, cx, false, size_of(at.second.0));
        let exchange = if compact {
            col()
                .fade_scroll_y(cx, "logger-exchange-scroll", ui::Surface::Island)
                .child(req.h(detail_min).shrink(0.0))
                .child(ui::divider(t))
                .child(res.h(detail_min).shrink(0.0))
        } else {
            sides.build(cx, req, res, |app| &mut app.logger.side_ratio)
        };
        split
            .build(
                cx,
                grid_region(app, cx, width),
                exchange.key("logger-exchange"),
                |app| &mut app.logger.split_ratio,
            )
            .w_full()
            .grow(1.0)
            .h(0.0)
    };

    col()
        .key("logger-pane")
        .w_full()
        .h_full()
        .child(toolbar(app, cx, width))
        .child(body)
}

/// The selected request or response as find reads it, built when called; `None` while there
/// is none.
pub(crate) fn find_text(app: &App, request: bool) -> Option<impl Fn() -> String + '_> {
    let l = &app.logger;
    let d = l.detail.as_ref().filter(|_| l.selected_id.is_some())?;
    let (side, mode) = if request {
        (&d.view.request, l.request_mode)
    } else {
        (&d.view.response, l.response_mode)
    };
    (!side.empty).then_some(move || side.find_text(mode))
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;
    use penta_core::{TrafficRecord, TrafficScheme};

    fn make_row(
        id: i64,
        tool: TrafficTool,
        status_code: u16,
        state: TrafficState,
    ) -> TrafficQueryRow {
        TrafficQueryRow {
            record: TrafficRecord {
                id,
                timestamp_ms: 1_000,
                method: "GET".to_string(),
                host: "api.example".to_string(),
                path: "/v1/items".to_string(),
                status_code,
                request_blob_hash: None,
                response_blob_hash: None,
                request_headers_json: "{}".to_string(),
                response_headers_json: "{}".to_string(),
                scheme: TrafficScheme::Https,
                tool,
                http_version: "HTTP/1.1".to_string(),
                state,
                state_reason: String::new(),
            },
            has_params: false,
            response_length: Some(512),
            mime_type: None,
            extension: String::new(),
            page_title: String::new(),
            duration_ms: Some(42),
            color: String::new(),
            note: String::new(),
            bookmarked: false,
            tags: Vec::new(),
            edited: false,
            remote_ip: String::new(),
            listener_port: None,
            param_count: None,
        }
    }

    #[test]
    fn csv_splits_path_and_query_and_quotes_fields() {
        let mut r = make_row(7, TrafficTool::Proxy, 200, TrafficState::Complete);
        r.record.path = "/search?q=a,b&x=\"1\"".to_string();
        r.param_count = Some(2);
        r.note = "line\nbreak".to_string();
        let csv = rows_csv(&[r]);
        let mut lines = csv.split("\r\n");
        assert_eq!(
            lines.next(),
            Some(
                "#,Time,Tool,Method,Host,Path,Query,Param count,Status code,Length,Duration (ms),Comment"
            )
        );
        assert_eq!(
            lines.next(),
            Some(
                "7,1000,Proxy,GET,api.example,/search,\"q=a,b&x=\"\"1\"\"\",2,200,512,42,\"line\nbreak\""
            )
        );
    }

    #[test]
    fn csv_cells_a_spreadsheet_would_run_stay_text() {
        assert_eq!(csv_field("=HYPERLINK(\"x\")"), "\"'=HYPERLINK(\"\"x\"\")\"");
        for (cell, safe) in [
            ("+1", "'+1"),
            ("-2", "'-2"),
            ("@SUM(A1)", "'@SUM(A1)"),
            ("\tx", "'\tx"),
            ("\rx", "\"'\rx\""),
            ("a=b", "a=b"),
        ] {
            assert_eq!(csv_field(cell), safe);
        }
    }

    #[test]
    fn tool_filter_toggles_and_builds_query() {
        let mut tools = Vec::new();
        toggle_tool(&mut tools, TrafficTool::Repeater);
        toggle_tool(&mut tools, TrafficTool::Scanner);
        assert_eq!(tools, vec![TrafficTool::Repeater, TrafficTool::Scanner]);
        toggle_tool(&mut tools, TrafficTool::Repeater);
        assert_eq!(tools, vec![TrafficTool::Scanner]);

        let filter = build_query_filter(&tools, "  admin ", "status >= 400");
        assert_eq!(filter.tools, vec![TrafficTool::Scanner]);
        assert_eq!(filter.search.as_ref().unwrap().term, "admin");
        assert_eq!(filter.expression.as_deref(), Some("status >= 400"));
    }

    #[test]
    fn a_highlight_settles_while_the_tail_is_paused() {
        let mut l = State {
            loaded: true,
            ..State::default()
        };
        l.pause(3);
        l.want_count = false;
        l.want_tail = true;
        assert_eq!(next_step(&l), Step::Idle);
        l.want_settle.insert(7);
        assert_eq!(next_step(&l), Step::Settle);
        l.want_settle.clear();
        l.resume();
        assert_eq!(next_step(&l), Step::Tail);
    }

    #[test]
    fn traffic_stored_while_paused_is_counted_not_tailed() {
        let mut l = State {
            loaded: true,
            ..State::default()
        };
        l.pause(3);
        assert_eq!(next_step(&l), Step::Count);
        l.want_count = false;
        l.traffic_stored();
        assert!(!l.want_tail, "a paused table takes no new rows");
        assert_eq!(next_step(&l), Step::Count);
        l.resume();
        l.traffic_stored();
        assert_eq!(next_step(&l), Step::Tail);
        assert_eq!(l.query().up_to_id, None);
        assert_eq!(l.since_pause(), None);
    }

    /// Exchanges stored after the pause: the table, a new filter, a sort and the exports read
    /// only what was stored up to the pause; the count reads the rest; Resume shows them.
    #[tokio::test]
    async fn a_paused_log_reads_only_what_was_stored_up_to_the_pause() {
        let temp = tempfile::tempdir().unwrap();
        let dir = temp.path().to_path_buf();
        let host = tokio::task::spawn_blocking({
            let dir = dir.clone();
            move || crate::host::Host::open(&dir).map(Arc::new)
        })
        .await
        .unwrap()
        .unwrap();
        let record = |tool: TrafficTool, path: &str| {
            host.store
                .record_traffic(&penta_core::TrafficRecord {
                    timestamp_ms: 1,
                    method: "GET".to_string(),
                    host: "shop.test".to_string(),
                    path: path.to_string(),
                    status_code: 200,
                    tool,
                    state: TrafficState::Complete,
                    ..penta_core::TrafficRecord::default()
                })
                .unwrap()
        };
        let read = |filter: TrafficQueryFilter, sort: TrafficSort| {
            host.query_traffic(
                filter,
                false,
                sort,
                TrafficPage {
                    offset: 0,
                    limit: PAGE,
                },
            )
        };
        let paths = |rows: &[TrafficQueryRow]| -> Vec<String> {
            rows.iter().map(|r| r.record.path.clone()).collect()
        };
        record(TrafficTool::Proxy, "/a");
        record(TrafficTool::Repeater, "/b");
        let newest = record(TrafficTool::Proxy, "/c");

        let mut l = State {
            loaded: true,
            ..State::default()
        };
        l.rows = read(l.query(), l.sort).await.unwrap().rows;
        l.pause(newest);
        record(TrafficTool::Repeater, "/new-1");
        record(TrafficTool::Proxy, "/new-2");

        // The table read again (Refresh) keeps the frozen rows.
        let frozen = read(l.query(), l.sort).await.unwrap();
        assert_eq!(paths(&frozen.rows), ["/c", "/b", "/a"]);
        assert_eq!(frozen.total, 3);
        let counted = read(l.since_pause().unwrap(), l.sort).await.unwrap();
        assert_eq!(counted.total, 2);

        // A filter and a sort work on the frozen set; the count follows the filter.
        toggle_tool(&mut l.tools, TrafficTool::Repeater);
        let ascending = TrafficSort {
            column: TrafficSortColumn::Id,
            descending: false,
        };
        let filtered = read(l.query(), ascending).await.unwrap();
        assert_eq!(paths(&filtered.rows), ["/b"]);
        let counted = read(l.since_pause().unwrap(), l.sort).await.unwrap();
        assert_eq!(counted.total, 1);
        // Export CSV writes the rows the table holds: the frozen ones.
        let csv = rows_csv(&filtered.rows);
        assert!(csv.contains(",/b,") && !csv.contains("/new-1"), "{csv}");

        // Resume: what was stored meanwhile shows.
        l.resume();
        let shown = read(l.query(), l.sort).await.unwrap();
        assert_eq!(paths(&shown.rows), ["/new-1", "/b"]);
        tokio::task::spawn_blocking(move || drop(host))
            .await
            .unwrap();
    }

    #[test]
    fn the_filter_panel_reaches_the_query_and_the_count() {
        let mut l = State::default();
        assert_eq!(l.filters_on(), 0);
        toggle_in(&mut l.status_classes, 5);
        toggle_in(&mut l.methods, "POST".to_string());
        l.in_scope_only = true;
        let q = l.query();
        assert_eq!(q.status_classes, vec![5]);
        assert_eq!(q.methods, vec!["POST".to_string()]);
        assert_eq!(l.filters_on(), 3);
        toggle_in(&mut l.status_classes, 5);
        assert!(l.query().status_classes.is_empty());
        assert_eq!(l.filters_on(), 2);
    }

    #[test]
    fn formats_bytes_duration_and_status() {
        assert_eq!(format_bytes(None), "");
        assert_eq!(format_bytes(Some(512)), "512");
        assert_eq!(format_bytes(Some(2048)), "2.0K");
        assert_eq!(format_bytes(Some(2 * 1024 * 1024)), "2.0M");

        assert_eq!(format_duration(None), "");
        assert_eq!(format_duration(Some(120)), "120 ms");
        assert_eq!(format_duration(Some(1500)), "1.50 s");

        assert_eq!(
            status_text(&make_row(
                1,
                TrafficTool::Proxy,
                200,
                TrafficState::Complete
            )),
            ("200".to_string(), false)
        );
        assert_eq!(
            status_text(&make_row(2, TrafficTool::Agent, 0, TrafficState::Pending)),
            ("pending".to_string(), true)
        );
    }

    #[test]
    fn a_rejected_expression_keeps_the_one_in_force() {
        let temp = tempfile::tempdir().unwrap();
        let dir =
            crate::backend::workspace_catalog::create_workspace_dir(&temp.path().join("w"), "W")
                .unwrap();
        let mut app = App::new(&dir, true);
        app.logger.httpql_draft = "status >= 500".to_string();
        apply_httpql(&mut app);
        assert_eq!(app.logger.httpql_applied, "status >= 500");
        assert_eq!(app.logger.httpql_error, None);

        // A typo is shown and not applied: the tail and the paging keep a query the store takes.
        app.logger.httpql_draft = "stauts >= 500".to_string();
        apply_httpql(&mut app);
        assert_eq!(app.logger.httpql_applied, "status >= 500");
        assert!(
            app.logger
                .httpql_error
                .as_deref()
                .is_some_and(|e| e.starts_with("unknown field 'stauts' at column 1"))
        );
        assert_eq!(
            app.logger.query().expression.as_deref(),
            Some("status >= 500")
        );

        // A tool chip, a sort or a search reloads with the one in force: the typo in the
        // field keeps its reason.
        let page = || TrafficQueryResult {
            rows: Vec::new(),
            total: 0,
        };
        reloaded(&mut app, page());
        assert!(app.logger.httpql_error.is_some());

        // The field back on the one in force: nothing to flag.
        app.logger.httpql_draft = "status >= 500 ".to_string();
        reloaded(&mut app, page());
        assert_eq!(app.logger.httpql_error, None);
    }

    #[test]
    fn merge_tail_prepends_in_descending_order_and_deduplicates() {
        let mut rows = vec![make_row(1, TrafficTool::Proxy, 200, TrafficState::Complete)];
        let mut total = 1u64;
        let batch = TrafficQueryResult {
            rows: vec![
                make_row(1, TrafficTool::Proxy, 200, TrafficState::Complete),
                make_row(2, TrafficTool::Repeater, 201, TrafficState::Complete),
                make_row(3, TrafficTool::Agent, 204, TrafficState::Complete),
            ],
            total: 2,
        };
        merge_tail(&mut rows, &mut total, batch, true);
        let ids: Vec<i64> = rows.iter().map(|r| r.record.id).collect();
        assert_eq!(ids, vec![3, 2, 1]);
        assert_eq!(total, 3);
    }
}
