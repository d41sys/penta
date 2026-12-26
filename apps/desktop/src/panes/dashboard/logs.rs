//! The Logs sub-tab: one table of LLM turns, risk-scored commands and workspace events, its
//! search and filter in the island's header, and the chosen line in full under it.

use weft::kit::Tone;
use weft::{Cursor, Cx, El, Role, col};

use super::model::{
    LogEntry, LogLevel, LogStream, estimate_turn_cost_usd, format_usd, log_entries,
};
use super::{Panel, event_kind_label, overview::grid_head, placeholder};
use crate::App;
use crate::panes::Pane;
use ui::{self, Art, FadeScroll, Size, Tokens, form, grid, space, text as role};

const TIME_W: f32 = 152.0;
const LEVEL_W: f32 = 88.0;
const STREAM_W: f32 = 120.0;
const SOURCE_W: f32 = 184.0;

fn level_tone(level: LogLevel) -> Tone {
    match level {
        LogLevel::Info => Tone::Neutral,
        LogLevel::Warning => Tone::Warning,
        LogLevel::Error => Tone::Danger,
    }
}

fn total(app: &App) -> usize {
    let d = &app.dashboard;
    d.telemetry.len() + d.audits.len() + d.events.len()
}

fn entries(app: &App) -> Vec<LogEntry> {
    let d = &app.dashboard;
    log_entries(
        &d.telemetry,
        &d.audits,
        &d.events,
        &d.logs_search,
        &d.log_streams,
        &d.log_levels,
    )
}

/// Search, count and filter while anything is logged.
pub(super) fn header_tools(
    app: &App,
    cx: &Cx,
    mut tools: ui::HeaderTools<App>,
) -> ui::HeaderTools<App> {
    let d = &app.dashboard;
    let total = total(app);
    if total == 0 {
        return tools;
    }
    let shown = entries(app).len();
    let active =
        usize::from(d.log_streams.contains(&false)) + usize::from(d.log_levels.contains(&false));
    let panel = (d.panel == Some(Panel::LogFilter)).then(|| filter_panel(app, cx));
    tools = tools
        .search(
            "dashboard-logs-search",
            "Search logs",
            &d.logs_search,
            |app: &mut App, v| app.dashboard.logs_search = v,
        )
        .count(if shown == total {
            ui::count_label(total, "line", "lines")
        } else {
            format!("{shown} of {total}")
        })
        .filter(
            "dashboard-logs-filter",
            active,
            |app: &mut App, on| app.dashboard.panel = on.then_some(Panel::LogFilter),
            panel,
        );
    tools
}

fn filter_panel(app: &App, cx: &Cx) -> El<App> {
    let d = &app.dashboard;
    let mut streams = ui::option_list("dashboard-logs-filter-stream", "Stream");
    let counts = [d.telemetry.len(), d.audits.len(), d.events.len()];
    for (i, s) in LogStream::ALL.iter().enumerate() {
        streams = streams.option(
            format!("dashboard-logs-filter-stream-{i}"),
            s.label(),
            ui::count_label(counts[i], "line", "lines"),
            d.log_streams[i],
        );
    }
    let streams = streams
        .on_toggle(|app: &mut App, _, i, on| {
            if let Some(slot) = app.dashboard.log_streams.get_mut(i) {
                *slot = on;
            }
        })
        .on_all(|app: &mut App, _, on| app.dashboard.log_streams = [on; 3])
        .build(cx);
    let mut levels = ui::option_list("dashboard-logs-filter-level", "Level");
    for (i, l) in LogLevel::ALL.iter().enumerate() {
        levels = levels.option(
            format!("dashboard-logs-filter-level-{i}"),
            l.label(),
            "",
            d.log_levels[i],
        );
    }
    let levels = levels
        .on_toggle(|app: &mut App, _, i, on| {
            if let Some(slot) = app.dashboard.log_levels.get_mut(i) {
                *slot = on;
            }
        })
        .on_all(|app: &mut App, _, on| app.dashboard.log_levels = [on; 3])
        .build(cx);
    let active = d.log_streams.contains(&false) || d.log_levels.contains(&false);
    ui::popover_panel(
        "dashboard-logs-filter-panel",
        "dashboard-logs-filter",
        "Filter",
    )
    .child(streams)
    .child(levels)
    .on_reset(active, |app: &mut App, _| {
        app.dashboard.log_streams = [true; 3];
        app.dashboard.log_levels = [true; 3];
    })
    .on_close(|app: &mut App, _| app.dashboard.panel = None)
    .build(cx)
}

pub(super) fn view(app: &App, cx: &Cx, size: Size, width: f32) -> El<App> {
    let t = cx.theme();
    let content = if let Some(stand_in) = placeholder(app, cx, "logs") {
        stand_in
    } else if total(app) == 0 {
        ui::empty_state(
            cx,
            "dashboard-logs-empty",
            "Nothing logged yet",
            Some(
                "LLM turns, shell commands and workspace events from the proxy, scanner, terminal and agents show here.",
            ),
            None,
        )
    } else {
        let entries = entries(app);
        if entries.is_empty() {
            ui::empty_scene(
                cx,
                "dashboard-logs-filtered",
                Art::NoResults,
                "No lines match",
                Some("Clear the search or turn streams and levels back on in Filter."),
                None,
            )
        } else {
            table(app, cx, size, width, &entries, t)
        }
    };
    col()
        .key("dashboard-logs-pane")
        .w_full()
        .grow(1.0)
        .h(0.0)
        .child(content)
}

fn table(
    app: &App,
    cx: &Cx,
    size: Size,
    width: f32,
    entries: &[LogEntry],
    t: &weft::Theme,
) -> El<App> {
    let d = &app.dashboard;
    let ink = grid::Ink::of(t);
    let show_source = size != Size::Compact;
    let summary_w =
        (width - TIME_W - LEVEL_W - STREAM_W - if show_source { SOURCE_W } else { 0.0 }).max(96.0);
    let mut heads = vec![
        ("Time", TIME_W, false),
        ("Level", LEVEL_W, false),
        ("Stream", STREAM_W, false),
    ];
    if show_source {
        heads.push(("Source", SOURCE_W, false));
    }
    heads.push(("Summary", summary_w, false));
    let head = grid_head(t, heads.iter().copied());
    let mut rows = col().w_full().grow(1.0).h(0.0).fade_scroll_y(
        cx,
        "dashboard-logs-list",
        ui::Surface::Island,
    );
    for e in entries.iter().take(500) {
        let mut cells = vec![
            grid::data(&ink, ui::utc_stamp(e.at_ms), ink.muted),
            ui::tag(cx, e.level.label(), level_tone(e.level)),
            role::label(t, e.stream.label()).color(t.colors.text_body),
        ];
        if show_source {
            cells.push(grid::data(&ink, e.source.clone(), ink.body).tooltip(e.source.clone()));
        }
        cells.push(
            role::label(t, e.summary.clone())
                .color(t.colors.text_body)
                .tooltip(e.summary.clone())
                .w(0.0)
                .grow(1.0),
        );
        let id = e.id.clone();
        let chosen = d.selected_log.as_deref() == Some(e.id.as_str());
        rows = rows.child(
            grid::row_of(
                &ink,
                chosen,
                None,
                0.0,
                cells
                    .into_iter()
                    .zip(&heads)
                    .enumerate()
                    .map(|(i, (inner, (_, w, _)))| grid::cell(&ink, i, *w, Some(inner))),
            )
            .key(format!("dashboard-{}", e.id))
            .cursor(Cursor::Pointer)
            .on_press(move |app: &mut App| app.dashboard.selected_log = Some(id.clone())),
        );
    }
    let table = col()
        .key("dashboard-logs-table")
        .role(Role::Grid)
        .w_full()
        .grow(1.0)
        .h(0.0)
        .child(head)
        .child(rows);
    match d
        .selected_log
        .as_deref()
        .and_then(|id| entries.iter().find(|e| e.id == id))
    {
        Some(entry) => col().w_full().grow(1.0).h(0.0).child(
            ui::split(
                "dashboard-logs-split",
                "Resize the log table and the entry",
                &d.log_split,
                (width, app.body_box(cx, Pane::Dashboard).1),
            )
            .axis(ui::Axis::Vertical)
            .bounds(0.2, 0.85)
            .build(cx, table, detail(app, cx, entry), |s| {
                &mut s.dashboard.log_split
            }),
        ),
        None => table,
    }
}

/// The chosen log line in full: its facts, then what the record holds.
fn detail(app: &App, cx: &Cx, entry: &LogEntry) -> El<App> {
    let t = cx.theme();
    let tk = Tokens::of(t);
    let d = &app.dashboard;
    let mut facts = vec![
        form::fact(t, "Time", ui::utc_stamp(entry.at_ms)),
        form::fact(t, "Stream", entry.stream.label().to_string()),
        form::fact(t, "Level", entry.level.label().to_string()),
        form::fact(t, "Source", entry.source.clone()),
    ];
    let mut body: Option<String> = None;
    let raw_id = entry.id.split_once('-').map_or("", |(_, id)| id);
    match entry.stream {
        LogStream::Telemetry => {
            if let Some(turn) = d.telemetry.iter().find(|x| x.id.to_string() == raw_id) {
                facts.push(form::fact(t, "Session", turn.session_id.clone()));
                facts.push(form::fact(
                    t,
                    "Tokens",
                    format!("{} in, {} out", turn.prompt_tokens, turn.completion_tokens),
                ));
                facts.push(form::fact(
                    t,
                    "Cost",
                    format_usd(estimate_turn_cost_usd(turn)),
                ));
                body = Some(format!(
                    "Request\n{}\n\nResponse\n{}",
                    turn.request_json, turn.response_json
                ));
            }
        }
        LogStream::Audits => {
            if let Some(a) = d.audits.iter().find(|x| x.id.to_string() == raw_id) {
                facts.push(form::fact(t, "Risk", format!("{}/100", a.risk_score)));
                facts.push(form::fact(t, "Decision", a.decision.clone()));
                let mut text = a.command.clone();
                if !a.risk_reasons.is_empty() {
                    text.push_str("\n\n");
                    text.push_str(&a.risk_reasons.join("\n"));
                }
                body = Some(text);
            }
        }
        LogStream::Events => {
            if let Some(ev) = d.events.iter().find(|x| x.id.to_string() == raw_id) {
                facts.push(form::fact(t, "Kind", event_kind_label(ev.kind).to_string()));
                body = serde_json::to_string_pretty(&ev.payload).ok();
            }
        }
    }
    let mut out = col()
        .key("dashboard-log-detail")
        .w_full()
        .grow(1.0)
        .h(0.0)
        .fade_scroll_y(cx, "dashboard-log-detail-scroll", ui::Surface::Island)
        .child(
            col()
                .w_full()
                .pad_xy(tk.inset, tk.block)
                .gap(space::SM)
                .child(
                    role::title(t, entry.summary.clone())
                        .tooltip(entry.summary.clone())
                        .min_w(0.0),
                )
                .children(facts),
        );
    if let Some(text) = body {
        out = out.child(
            col().w_full().pad_xy(tk.inset, tk.block).child(
                ui::code_view("dashboard-log-body", text.clone(), ui::text_version(&text))
                    .max_height(320.0)
                    .build(cx),
            ),
        );
    }
    out
}
