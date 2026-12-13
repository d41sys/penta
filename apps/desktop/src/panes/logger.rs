//! Logger pane: live unified multi-tool traffic log showing exchanges across every Penta tool
//! (Proxy, Repeater, Intruder, Scanner, Crawler, Sequencer, Discovery, Import, Agent, Authz),
//! with tool filter chips, search, HTTPQL filtering, live tail pause/resume, virtualized grid,
//! and a responsive Request/Response inspector (Pretty, Raw, Headers, Hex).
//!
//! Live multi-tool traffic stream with HTTPQL filtering and split inspector.

use std::collections::{BTreeSet, HashMap, HashSet};
use std::rc::Rc;
use std::sync::Arc;

use penta_core::store::{
    TrafficPage, TrafficQueryFilter, TrafficQueryResult, TrafficQueryRow, TrafficSearch,
    TrafficSort, TrafficSortColumn,
};
use penta_core::{EventKind, TrafficState, TrafficTool, WorkspaceEvent};
use weft::kit::{MenuOption, Tone};
use weft::{
    Act, Align, Builtin, Cursor, Cx, El, KeyEvent, Role, ScrollState, SortOrder, TextAlign, Theme,
    col, el, icon, list, row,
};

use crate::App;
use crate::panes::history::detail::{self, Mode};
use crate::panes::history::{HistoryDetail, expression_error};
use crate::panes::{Pane, repeater};
use crate::theme;
use crate::ui::{self, Item, Kind, Size, Tokens, grid, space};

/// Rows fetched per page.
const PAGE: usize = 200;
/// Rows fetched per live tail batch.
const TAIL_LIMIT: usize = 500;
/// Max rows re-read on non-id sort live refresh.
const WINDOW_CAP: usize = 5_000;
/// Trigger next page when within this many px of the bottom.
const NEAR_END: f32 = 600.0;
const FILTER_ERROR_PREFIX: &str = "filter: ";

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

pub struct State {
    rows: Vec<TrafficQueryRow>,
    total: u64,
    tools: Vec<TrafficTool>,
    search: String,
    httpql_draft: String,
    httpql_applied: String,
    httpql_error: Option<String>,
    sort: TrafficSort,
    live: bool,
    paused_events: u64,
    selected_id: Option<i64>,
    detail: Option<HistoryDetail>,
    /// Bumped each time `detail` changes; the detail lines' memos key on it.
    detail_rev: u64,
    detail_loading: Option<i64>,
    detail_wanted: Option<i64>,
    request_mode: Mode,
    response_mode: Mode,
    open_menu: Option<OpenMenu>,
    loaded: bool,
    paging: bool,
    generation: u64,
    live_busy: bool,
    want_tail: bool,
    want_settle: BTreeSet<i64>,
}

impl Default for State {
    fn default() -> Self {
        Self {
            rows: Vec::new(),
            total: 0,
            tools: Vec::new(),
            search: String::new(),
            httpql_draft: String::new(),
            httpql_applied: String::new(),
            httpql_error: None,
            sort: TrafficSort::default(),
            live: true,
            paused_events: 0,
            selected_id: None,
            detail: None,
            detail_rev: 0,
            detail_loading: None,
            detail_wanted: None,
            request_mode: Mode::Pretty,
            response_mode: Mode::Pretty,
            open_menu: None,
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
    fn query(&self) -> TrafficQueryFilter {
        build_query_filter(&self.tools, &self.search, &self.httpql_applied)
    }

    fn has_active_filters(&self) -> bool {
        !self.tools.is_empty()
            || !self.search.trim().is_empty()
            || !self.httpql_applied.trim().is_empty()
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
    if !l.live {
        l.paused_events += 1;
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
/// keeps its rows and counts the loss as something new.
pub fn on_lag(app: &mut App) {
    let l = &mut app.logger;
    if !l.live {
        l.paused_events += 1;
        return;
    }
    l.want_tail = true;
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
    l.paused_events = 0;
    let generation = l.generation;
    let fut = host.query_traffic(
        l.query(),
        false,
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
            Ok(res) => reloaded(app, res),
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
        false,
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

fn pump(app: &mut App) {
    let l = &mut app.logger;
    if l.live_busy || !l.loaded || !l.live {
        return;
    }
    if !l.want_settle.is_empty() {
        let ids: Vec<i64> = std::mem::take(&mut l.want_settle).into_iter().collect();
        settle(app, ids);
    } else if l.want_tail {
        l.want_tail = false;
        tail(app);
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
            false,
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
        false,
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
        false,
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

fn open_in_repeater(app: &mut App, act: &mut Act, id: i64) {
    if let Some(d) = app
        .logger
        .detail
        .as_ref()
        .filter(|d| d.detail.record.id == id)
        .map(|d| d.detail.clone())
    {
        repeater::load_from_history(app, act, &d);
        return;
    }
    let Some(host) = app.host.clone() else { return };
    app.spawn(
        host.traffic_detail(id),
        move |app, act, result| match result {
            Ok(d) => repeater::load_from_history(app, act, &d),
            Err(e) => app.toast(Tone::Danger, format!("Failed to load #{id}: {e}")),
        },
    );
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
    l.search.clear();
    l.httpql_draft.clear();
    l.httpql_applied.clear();
    l.httpql_error = None;
    reload(app);
}

fn toggle_live(app: &mut App) {
    let next = !app.logger.live;
    app.logger.live = next;
    if next {
        reload(app);
    }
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

fn toolbars(app: &App, cx: &Cx, width: f32) -> El<App> {
    let t = cx.theme();
    let tk = Tokens::of(t);
    let l = &app.logger;
    let compact = Size::of(width) == Size::Compact;

    // Row 1: Search + Tool filter chips + Live pause/resume + Clear + Refresh
    let search_ph = if compact { "Search" } else { "Search traffic" };
    let search_w = if compact {
        (width - 2.0 * tk.inset - control_w(t, "Live", false) - 2.0 * tk.control_h - 3.0 * tk.gap)
            .clamp(96.0, 200.0)
    } else {
        control_w(t, "Search traffic", true).clamp(160.0, 220.0)
    };
    let search_el = ui::field(
        cx,
        "logger-search",
        "Search logged traffic",
        l.search.clone(),
    )
    .placeholder(search_ph)
    .leading_icon(Builtin::Search)
    .clearable(true)
    .on_change(|app: &mut App, _, v| {
        app.logger.search = v;
        reload(app);
    })
    .build(cx)
    .w(search_w);

    let all_on = l.tools.is_empty();
    let mut bar1 = ui::toolbar("logger-toolbar", width)
        .start(Item::new(search_el, search_w))
        .start(
            Item::new(
                ui::chip_toggle(cx, "logger-tool-all", "All", all_on)
                    .on_change(|app: &mut App, _, _| {
                        app.logger.tools.clear();
                        reload(app);
                    })
                    .build(cx),
                control_w(t, "All", false),
            )
            .fold(
                6,
                MenuOption::new("All tools")
                    .checked(all_on)
                    .on_press(|app: &mut App, _| {
                        app.logger.tools.clear();
                        reload(app);
                    }),
            ),
        );

    for (idx, tool) in ALL_TOOLS.iter().copied().enumerate() {
        let label = tool_label(tool);
        let on = l.tools.contains(&tool);
        let priority = match idx {
            0..=3 => 5 - idx as u8, // Proxy, Repeater, Intruder, Scanner stay longest
            _ => 1,
        };
        bar1 = bar1.start(
            Item::new(
                ui::chip_toggle(
                    cx,
                    &format!("logger-tool-{}", label.to_ascii_lowercase()),
                    label,
                    on,
                )
                .on_change(move |app: &mut App, _, _| {
                    toggle_tool(&mut app.logger.tools, tool);
                    reload(app);
                })
                .build(cx),
                control_w(t, label, false),
            )
            .fold(
                priority,
                MenuOption::new(label)
                    .checked(on)
                    .on_press(move |app: &mut App, _| {
                        toggle_tool(&mut app.logger.tools, tool);
                        reload(app);
                    }),
            ),
        );
    }

    let live_label = if l.live {
        "Live".to_string()
    } else if l.paused_events > 0 {
        format!("Paused (+{})", l.paused_events)
    } else {
        "Paused".to_string()
    };
    let live_btn = Item::new(
        ui::chip_toggle(cx, "logger-live", &live_label, l.live)
            .on_change(|app: &mut App, _, _| toggle_live(app))
            .build(cx),
        control_w(t, &live_label, false),
    )
    .fold(
        7,
        MenuOption::new(if l.live {
            "Pause live tail"
        } else {
            "Resume live tail"
        })
        .checked(l.live)
        .on_press(|app: &mut App, _| toggle_live(app)),
    );

    let has_filters = l.has_active_filters();
    let clear_btn = Item::new(
        ui::button(cx, "logger-clear", "Clear filters", Kind::Quiet)
            .disabled(!has_filters)
            .on_press(|app: &mut App, _| clear_filters(app))
            .build(cx),
        control_w(t, "Clear filters", false),
    )
    .fold(
        2,
        MenuOption::new("Clear filters")
            .disabled(!has_filters)
            .on_press(|app: &mut App, _| clear_filters(app)),
    );

    let refresh_btn = Item::new(
        ui::icon_button(cx, "logger-refresh", "Refresh logger", Builtin::Refresh)
            .on_press(|app: &mut App, _| reload(app))
            .build(cx),
        tk.control_h,
    );

    let row1 = bar1
        .end(live_btn)
        .end(clear_btn)
        .end(refresh_btn)
        .build(app, cx);

    // Row 2: HTTPQL expression input + Apply + count
    let count_str = format!("{} / {}", l.rows.len(), l.total);
    let count_w = ui::data_w(tk.text.caption.size, &count_str) + space::SM;
    let apply_w = control_w(t, "Apply", false);
    let room = width - 2.0 * tk.inset;
    let httpql_w = (room - apply_w - count_w - 2.0 * tk.gap).max(120.0);
    let httpql_ph =
        if control_w(t, "HTTPQL: tool == \"repeater\" and status >= 400", false) <= httpql_w {
            "HTTPQL: tool == \"repeater\" and status >= 400"
        } else {
            "HTTPQL filter"
        };
    let httpql_field = ui::field(
        cx,
        "logger-httpql",
        "HTTPQL expression",
        l.httpql_draft.clone(),
    )
    .placeholder(httpql_ph)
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
    .build(cx)
    .w(httpql_w);

    let apply_btn = ui::button(cx, "logger-httpql-apply", "Apply", Kind::Quiet)
        .on_press(|app: &mut App, _| apply_httpql(app))
        .build(cx);

    let count_el = ui::text::data_muted(t, count_str.clone())
        .key("logger-count")
        .tooltip(count_str);

    let row2 = ui::toolbar("logger-httpql-row", width)
        .start(Item::new(httpql_field, httpql_w))
        .start(Item::new(apply_btn, apply_w))
        .end(Item::new(count_el, count_w))
        .build(app, cx);

    let mut out = col().w_full().shrink(0.0).child(row1).child(row2);
    if let Some(err) = &l.httpql_error {
        out = out.child(
            row()
                .w_full()
                .pad_edges(weft::Edges {
                    top: 0.0,
                    right: tk.inset,
                    bottom: tk.gap,
                    left: tk.inset,
                })
                .child(
                    ui::text::caption(t, err.clone())
                        .key("logger-httpql-error")
                        .color(t.colors.danger)
                        .tooltip(err.clone())
                        .w(0.0)
                        .grow(1.0),
                ),
        );
    }
    out
}

// ---- Grid --------------------------------------------------------------------------------

struct LogCol {
    id: &'static str,
    title: &'static str,
    width: f32,
    sort: TrafficSortColumn,
    numeric: bool,
    keep: u8,
}

const LOG_COLS: [LogCol; 8] = [
    LogCol {
        id: "id",
        title: "#",
        width: 68.0,
        sort: TrafficSortColumn::Id,
        numeric: true,
        keep: 7,
    },
    LogCol {
        id: "tool",
        title: "Tool",
        width: 88.0,
        sort: TrafficSortColumn::Tool,
        numeric: false,
        keep: 6,
    },
    LogCol {
        id: "method",
        title: "Method",
        width: 76.0,
        sort: TrafficSortColumn::Method,
        numeric: false,
        keep: 8,
    },
    LogCol {
        id: "host",
        title: "Host",
        width: 168.0,
        sort: TrafficSortColumn::Host,
        numeric: false,
        keep: 4,
    },
    LogCol {
        id: "path",
        title: "Path",
        width: 240.0,
        sort: TrafficSortColumn::Url,
        numeric: false,
        keep: 9,
    },
    LogCol {
        id: "status",
        title: "Status",
        width: 78.0,
        sort: TrafficSortColumn::Status,
        numeric: true,
        keep: 5,
    },
    LogCol {
        id: "length",
        title: "Length",
        width: 76.0,
        sort: TrafficSortColumn::Length,
        numeric: true,
        keep: 2,
    },
    LogCol {
        id: "duration",
        title: "Duration",
        width: 84.0,
        sort: TrafficSortColumn::Duration,
        numeric: true,
        keep: 3,
    },
];

fn fit_cols(room: f32) -> Vec<(usize, f32)> {
    let mut cols: Vec<usize> = (0..LOG_COLS.len()).collect();
    let path_min = 140.0;
    let least = |cols: &[usize]| -> f32 {
        cols.iter()
            .map(|&i| if i == 4 { path_min } else { LOG_COLS[i].width })
            .sum()
    };
    while cols.len() > 2 && least(&cols) > room {
        if let Some(at) = (0..cols.len()).min_by_key(|&at| LOG_COLS[cols[at]].keep) {
            cols.remove(at);
        } else {
            break;
        }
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

fn on_grid_key(app: &mut App, act: &mut Act, ev: &KeyEvent) -> bool {
    let l = &app.logger;
    let n = l.rows.len();
    if n == 0 || ev.mods.alt {
        act.view_unchanged();
        return false;
    }
    let at = l
        .selected_id
        .and_then(|id| l.rows.iter().position(|r| r.record.id == id));
    let target = match ev.key.as_str() {
        "ArrowDown" => Some(at.map_or(0, |p| (p + 1).min(n - 1))),
        "ArrowUp" => Some(at.map_or(0, |p| p.saturating_sub(1))),
        "Home" => Some(0),
        "End" => Some(n - 1),
        "Enter" => {
            if let Some(id) = l.selected_id {
                open_in_repeater(app, act, id);
                return true;
            }
            return false;
        }
        _ => None,
    };
    if let Some(to) = target {
        let id = app.logger.rows[to].record.id;
        select_row(app, id);
        act.scroll_to_row("logger-grid", to + 1, Align::Stretch);
        return true;
    }
    act.view_unchanged();
    false
}

fn grid_region(app: &App, cx: &Cx, width: f32) -> El<App> {
    let t = cx.theme();
    let l = &app.logger;

    if l.rows.is_empty() {
        let (title, msg) = if l.has_active_filters() {
            (
                "No requests match the filter",
                "Adjust or clear the tool chips, search term, or HTTPQL expression.",
            )
        } else {
            (
                "No requests logged yet",
                "Requests from Proxy, Repeater, Intruder, Scanner, Agent, and other tools appear here live.",
            )
        };
        return ui::empty_state(cx, "logger-empty", title, Some(msg), None);
    }

    let cols: Rc<[(usize, f32)]> = Rc::from(fit_cols(width.max(320.0)));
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
    let body_list = list(
        "logger-grid",
        row_count,
        |i| format!("logger-r-{i}"),
        move |app: &App, cx: &Cx, i| {
            let Some(r) = app.logger.rows.get(i) else {
                return el();
            };
            let t = cx.theme();
            let ink = grid::Ink::of(t);
            let id = r.record.id;
            let chosen = selected_id == Some(id);
            let cells = cols_body.iter().enumerate().map(|(d, &(ci, w))| {
                let inner = match LOG_COLS[ci].id {
                    "id" => Some(
                        grid::data(&ink, format!("#{id}"), ink.muted)
                            .text_align(TextAlign::End)
                            .tooltip(format!("#{id}")),
                    ),
                    "tool" => Some(
                        grid::data(&ink, tool_label(r.record.tool), ink.body)
                            .tooltip(tool_label(r.record.tool)),
                    ),
                    "method" => Some(
                        grid::data(
                            &ink,
                            r.record.method.clone(),
                            theme::method_color(t, &r.record.method),
                        )
                        .weight(ink.semibold)
                        .tooltip(r.record.method.clone()),
                    ),
                    "host" => Some(
                        grid::data(&ink, r.record.host.clone(), ink.body)
                            .tooltip(r.record.host.clone()),
                    ),
                    "path" => Some(
                        grid::data(&ink, r.record.path.clone(), ink.body)
                            .tooltip(r.record.path.clone()),
                    ),
                    "status" => {
                        let (s, muted) = status_text(r);
                        let color = if muted {
                            ink.muted
                        } else {
                            theme::status_color(
                                t,
                                (r.record.status_code > 0).then_some(r.record.status_code),
                            )
                        };
                        let mut cell = grid::data(&ink, s.clone(), color)
                            .text_align(TextAlign::End)
                            .tooltip(s);
                        if !muted {
                            cell = cell.weight(ink.semibold);
                        }
                        Some(cell)
                    }
                    "length" => {
                        let s = format_bytes(r.response_length);
                        Some(
                            grid::data(&ink, s.clone(), ink.body)
                                .text_align(TextAlign::End)
                                .tooltip(s),
                        )
                    }
                    "duration" => {
                        let s = duration_text(r);
                        Some(
                            grid::data(&ink, s.clone(), ink.muted)
                                .text_align(TextAlign::End)
                                .tooltip(s),
                        )
                    }
                    _ => None,
                };
                grid::cell(&ink, d, w, inner)
            });
            grid::row_of(&ink, chosen, None, min_w, cells)
                .key(format!("logger-row-{id}"))
                .cursor(Cursor::Pointer)
                .on_press(move |app: &mut App| select_row(app, id))
                .on_double_click_with(move |app: &mut App, act| open_in_repeater(app, act, id))
        },
    )
    .role(Role::Grid)
    .focusable()
    .focus_ring(t.colors.focus_ring)
    .on_key_with(on_grid_key);

    col()
        .key("logger-grid-region")
        .w_full()
        .h_full()
        .child(head.shrink(0.0))
        .child(
            col()
                .key("logger-grid-scroll")
                .w_full()
                .grow(1.0)
                .h(0.0)
                .scroll_y()
                .on_scroll_with(|app: &mut App, act: &mut Act, sc: ScrollState| {
                    let near_end = sc.content.h - (sc.offset.y + sc.viewport.h) < NEAR_END;
                    if near_end {
                        load_more(app);
                    } else {
                        act.view_unchanged();
                    }
                })
                .child(body_list.w_full()),
        )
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

    if let Some(r) = l.selected_row() {
        if is_request {
            head = head
                .child(ui::text::data_muted(t, format!("#{}", r.record.id)).shrink(0.0))
                .child(ui::tag(cx, tool_label(r.record.tool), Tone::Neutral).shrink(0.0));
        } else if r.record.status_code > 0 {
            let tone = match r.record.status_code {
                500.. => Tone::Danger,
                400..=499 => Tone::Warning,
                300..=399 => Tone::Accent,
                _ => Tone::Success,
            };
            head =
                head.child(ui::tag(cx, format!("HTTP {}", r.record.status_code), tone).shrink(0.0));
        }
    }

    head = head.child(el().grow(1.0));

    if is_request && let Some(sel_id) = l.selected_id {
        head = head.child(
            ui::icon_button(
                cx,
                "logger-send-repeater",
                "Open in Repeater",
                Builtin::Send,
            )
            .on_press(move |app: &mut App, act| open_in_repeater(app, act, sel_id))
            .build(cx)
            .shrink(0.0),
        );
    }

    if let Some(d) = l.detail.as_ref().filter(|_| l.selected_id.is_some()) {
        let copy_text = if is_request {
            d.detail.request_text.clone()
        } else {
            d.detail.response_text.clone()
        };
        if !copy_text.is_empty() {
            head = head.child(
                ui::icon_button(
                    cx,
                    &format!("logger-{id_tag}-copy"),
                    &format!("Copy {id_tag}"),
                    Builtin::Copy,
                )
                .on_press(move |app: &mut App, act| {
                    act.copy(copy_text.clone());
                    app.toast(Tone::Neutral, format!("Copied {id_tag}"));
                })
                .build(cx)
                .shrink(0.0),
            );
        }
    }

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
            detail::message(t, keys, view, is_request, mode, version)
        }
        _ => detail::empty(
            t,
            &format!("logger-{id_tag}-empty"),
            &format!("Select an exchange to inspect its {id_tag}."),
        ),
    };

    col()
        .key(format!("logger-{id_tag}"))
        .w_full()
        .h_full()
        .child(head)
        .child(ui::divider(t))
        .child(body_el)
}

// ---- Root view ---------------------------------------------------------------------------

pub fn view(app: &App, cx: &Cx) -> El<App> {
    let t = cx.theme();
    let tk = Tokens::of(t);
    let width = app.pane_width(cx, Pane::Logger);
    let compact = app.pane_size(cx, Pane::Logger) == Size::Compact;

    let grid_min = 4.0 * tk.row_h;
    let detail_min = 4.0 * tk.row_h + tk.block;

    let body = if app.logger.rows.is_empty() {
        grid_region(app, cx, width).w_full().grow(1.0).h(0.0)
    } else {
        let side_size = Size::of(if compact { width } else { width / 2.0 });
        let req = detail_side(app, cx, true, side_size);
        let res = detail_side(app, cx, false, side_size);
        let exchange = if compact {
            col()
                .scroll_y()
                .child(req.h(detail_min).shrink(0.0))
                .child(ui::divider(t))
                .child(res.h(detail_min).shrink(0.0))
        } else {
            row()
                .child(req.w(0.0).grow(1.0).h_full())
                .child(ui::vdivider(t))
                .child(res.w(0.0).grow(1.0).h_full())
        };
        col()
            .grow(1.0)
            .h(0.0)
            .w_full()
            .child(
                grid_region(app, cx, width)
                    .w_full()
                    .grow(46.0)
                    .h(0.0)
                    .min_h(grid_min),
            )
            .child(ui::divider(t))
            .child(
                exchange
                    .key("logger-exchange")
                    .w_full()
                    .grow(54.0)
                    .h(0.0)
                    .min_h(detail_min),
            )
    };

    col()
        .key("logger-pane")
        .w_full()
        .h_full()
        .child(toolbars(app, cx, width))
        .child(ui::divider(t))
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
