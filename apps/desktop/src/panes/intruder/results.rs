//! Results & Execution sub-tab of Intruder: live progress bar, Start/Pause/Resume/Cancel
//! execution wired to `proxy::run_intruder_attack`, sortable/filterable results grid,
//! and selected row request/response inspector.

use std::rc::Rc;
use std::sync::Arc;

use proxy::{AttackControl, IntruderRow, OddReason};
use weft::kit::{ContextMenu, Tone};
use weft::{Act, Align, Builtin, ContextEvent, Cx, El, col, el, list};

use super::host::ControlAction;
use super::{AttackStatus, OPTIONAL_COLUMNS, Panel, ResultSortKey, Tab, cut_requests, row_flagged};
use crate::App;
use crate::panes::editor::pair::{Half, Pair, Status, Which, failed_words};
use crate::panes::message::{self, MenuKind, Message};
use ui::theme;
use ui::{self, FadeScroll, Tokens, grid};

pub fn start_attack(app: &mut App) {
    let Some(host) = app.host.clone() else { return };
    if app.intruder.is_running() {
        return;
    }
    let attack = match super::build_attack(&app.intruder) {
        Ok(a) => a,
        Err(e) => {
            let why = e.say(|key, args| app.format(key, args));
            app.toast(Tone::Danger, why);
            return;
        }
    };
    let preview = proxy::preview_intruder_attack(&attack);
    if let Some(err) = preview.error {
        app.toast(Tone::Danger, err);
        return;
    }

    let attack_id = app.intruder.next_attack_id.wrapping_add(1).max(1);
    app.intruder.next_attack_id = attack_id;
    let control = Arc::new(AttackControl::default());
    app.intruder.active_attack_id = Some(attack_id);
    app.intruder.active_control = Some(Arc::clone(&control));
    app.intruder.status = Some(AttackStatus::Running);
    app.intruder.planned_for_run = preview.planned_requests;
    app.intruder.asked_for_run = preview.asked;
    app.intruder.result_grep = attack.grep.clone();
    app.intruder.rows.clear();
    app.intruder.selected_row = None;
    app.intruder.detail = None;
    app.intruder.detail_error = None;
    app.intruder.tab = Tab::Results;
    app.intruder.panel = super::Panel::None;

    let ui = app.ui.clone();
    app.spawn(
        host.run_intruder(attack_id, attack, control, ui),
        move |app, act, result| {
            if app.intruder.active_attack_id != Some(attack_id) {
                return;
            }
            let order = app.intruder.order();
            app.intruder.rows.replace(result.rows);
            if app.intruder.order() != order {
                show_first(act);
            }
            app.intruder.active_control = None;
            app.intruder.status = Some(if result.stopped {
                AttackStatus::Stopped
            } else {
                AttackStatus::Finished
            });
            let tone = if result.stopped {
                Tone::Warning
            } else {
                Tone::Success
            };
            let failed = app
                .intruder
                .rows
                .iter()
                .filter(|r| r.error.is_some())
                .count();
            let tone = if failed > 0 { Tone::Warning } else { tone };
            let requests = app.plural(
                "intruder.requests",
                result.total_sent as f64,
                &[("n", &result.total_sent)],
            );
            let key = match (result.stopped, failed > 0) {
                (false, false) => "intruder.toast.finished",
                (false, true) => "intruder.toast.finished_failed",
                (true, false) => "intruder.toast.cancelled",
                (true, true) => "intruder.toast.cancelled_failed",
            };
            let mut words = app.format(key, &[("requests", &requests), ("failed", &failed)]);
            let mut tone = tone;
            if let Some(stopped) = &result.sign_in {
                words = app.format(
                    "intruder.toast.sign_in",
                    &[
                        ("account", &stopped.account),
                        ("why", &stopped.why),
                        ("requests", &requests),
                    ],
                );
                tone = Tone::Danger;
            }
            if let Some(requests) = cut_requests(app, app.intruder.planned_for_run, result.asked) {
                words.push(' ');
                words.push_str(&app.format("intruder.limit_cut", &[("requests", &requests)]));
                tone = Tone::Warning;
            }
            app.toast(tone, words);
        },
    );
}

pub fn control_attack(app: &mut App, action: ControlAction) {
    let Some(control) = app.intruder.active_control.as_ref() else {
        return;
    };
    match action {
        ControlAction::Pause => {
            control.pause();
            app.intruder.status = Some(AttackStatus::Paused);
        }
        ControlAction::Resume => {
            control.resume();
            app.intruder.status = Some(AttackStatus::Running);
        }
        ControlAction::Cancel => {
            control.stop();
            app.intruder.status = Some(AttackStatus::Stopped);
        }
    }
    if let (Some(host), Some(id)) = (&app.host, app.intruder.active_attack_id) {
        host.sync_intruder_control(id, action);
    }
}

pub fn on_stream_row(app: &mut App, attack_id: u64, row: IntruderRow, paused: bool) {
    if app.intruder.active_attack_id != Some(attack_id) {
        return;
    }
    app.intruder.rows.push(row);
    if paused && app.intruder.status == Some(AttackStatus::Running) {
        app.intruder.status = Some(AttackStatus::Paused);
    }
}

pub(super) fn select_row(app: &mut App, row_index: usize) {
    app.intruder.selected_row = Some(row_index);
    app.intruder.detail = None;
    app.intruder.detail_error = None;
    let traffic_id = app.intruder.rows.row(row_index).and_then(|r| r.traffic_id);
    let (Some(host), Some(tid)) = (app.host.clone(), traffic_id) else {
        return;
    };
    app.spawn(host.history_detail(tid), move |app, _, res| {
        // A later choice wins over this read.
        if app.intruder.selected_row != Some(row_index) {
            return;
        }
        match res {
            Ok(detail) => {
                app.intruder.detail_rev = app.intruder.detail_rev.wrapping_add(1);
                app.intruder.detail = Some(detail);
            }
            Err(e) => app.intruder.detail_error = Some(e),
        }
    });
}

/// Hide: the pair goes and no result is chosen.
fn hide(app: &mut App, _: &mut Act) {
    let s = &mut app.intruder;
    s.selected_row = None;
    s.detail = None;
    s.detail_error = None;
}

/// Requests sent, requests planned and the fraction done: of the run once one has started (an
/// edit made afterwards changes the preview, not what that run planned), else of the preview.
pub(super) fn run_progress(s: &super::State) -> (usize, usize, f64) {
    let sent = s.rows.sent();
    let planned = if s.status.is_some() {
        s.planned_for_run
    } else {
        s.preview.as_ref().map_or(0, |p| p.planned_requests)
    };
    let frac = if planned > 0 {
        (sent as f64 / planned as f64).clamp(0.0, 1.0)
    } else if s.status == Some(AttackStatus::Finished) {
        1.0
    } else {
        0.0
    };
    (sent, planned, frac)
}

/// What a column of the results table shows.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Kind {
    Index,
    Payload,
    Status,
    Odd,
    Length,
    Time,
    Grep,
    Error,
}

/// The table's columns: `#`, Payload and Status always, then the shown ones of
/// [`super::OPTIONAL_COLUMNS`]; all but Odd leave a narrow table, Error or stop last:
/// nothing else in a row says that its request failed.
fn result_cols<'a>(
    cx: &'a Cx<'a>,
    shown: [bool; OPTIONAL_COLUMNS.len()],
) -> (Vec<grid::Col<'a>>, Vec<Kind>) {
    let mut cols = vec![
        grid::Col::num("#", 56.0),
        grid::Col::fill("Payload", 160.0),
        grid::Col::num(cx.text("ui.status"), 88.0),
    ];
    let mut kinds = vec![Kind::Index, Kind::Payload, Kind::Status];
    let optional = [
        (grid::Col::num(cx.text("intruder.col.odd"), 56.0), Kind::Odd),
        (
            grid::Col::num(cx.text("intruder.col.length"), 88.0).drops(3),
            Kind::Length,
        ),
        (
            grid::Col::num(cx.text("intruder.col.duration"), 88.0).drops(4),
            Kind::Time,
        ),
        (
            grid::Col::text(cx.text("intruder.col.grep"), 120.0).drops(2),
            Kind::Grep,
        ),
        (
            grid::Col::fill(cx.text("intruder.col.error"), 160.0).drops(1),
            Kind::Error,
        ),
    ];
    for ((col, kind), on) in optional.into_iter().zip(shown) {
        if on {
            cols.push(col);
            kinds.push(kind);
        }
    }
    (cols, kinds)
}

fn grep_summary(cx: &Cx, row: &IntruderRow, terms: &[String]) -> String {
    let mut parts = Vec::new();
    for (idx, &matched) in row.matches.iter().enumerate() {
        if matched {
            if let Some(term) = terms.get(idx) {
                parts.push(term.clone());
            } else {
                parts.push(format!("#{}", idx + 1));
            }
        }
    }
    if row.reflected {
        parts.push(cx.text("intruder.grep.reflected").to_string());
    }
    if row.anomaly && row.error.is_none() {
        parts.push(cx.text("intruder.grep.anomaly").to_string());
    }
    if parts.is_empty() {
        "—".to_string()
    } else {
        parts.join(", ")
    }
}

/// The exchange a result row recorded, for the shared message menu.
fn row_message(s: &super::State, row: &IntruderRow) -> Option<Message> {
    let id = row.traffic_id?;
    let mut msg = Message::from_raw(&row.url, String::new(), None, "Intruder");
    msg.method = s.raw.split_whitespace().next().unwrap_or("GET").to_string();
    msg.record = Some(id);
    Some(msg)
}

fn result_row(
    app: &App,
    cx: &Cx,
    row_data: &IntruderRow,
    table: &grid::Table,
    kinds: &[Kind],
) -> El<App> {
    let t = cx.theme();
    let ink = grid::Ink::of(t);
    let s = &app.intruder;
    let idx = row_data.index;
    let selected = s.selected_row == Some(idx);
    let cells = kinds.iter().map(|kind| {
        Some(match kind {
            Kind::Index => grid::figure(
                &ink,
                if idx == 0 {
                    cx.text("intruder.results.base").to_string()
                } else {
                    idx.to_string()
                },
            )
            .color(ink.muted),
            Kind::Payload => grid::mono(
                &ink,
                if idx == 0 {
                    cx.text("intruder.results.baseline").to_string()
                } else {
                    row_data.payloads.join(", ")
                },
                ink.strong,
            ),
            Kind::Status => grid::figure(
                &ink,
                row_data
                    .status_code
                    .map_or_else(|| "ERR".to_string(), |c| c.to_string()),
            )
            .color(theme::status_color(t, row_data.status_code)),
            Kind::Odd => match &row_data.odd {
                Some(odd) => grid::figure(&ink, shown_score(odd.score)).color(
                    if row_data.anomaly && row_data.error.is_none() {
                        t.colors.warning
                    } else if odd.score == 0 {
                        ink.muted
                    } else {
                        ink.body
                    },
                ),
                None => grid::figure(&ink, "—").color(ink.muted),
            },
            Kind::Length => grid::figure(&ink, format!("{} B", row_data.response_bytes)),
            Kind::Time => grid::figure(&ink, format!("{} ms", row_data.duration_ms)),
            Kind::Grep => {
                let color = if row_flagged(row_data) && row_data.error.is_none() {
                    t.colors.warning
                } else {
                    ink.muted
                };
                grid::words(
                    &ink,
                    grep_summary(cx, row_data, &s.result_grep.match_terms),
                    color,
                )
            }
            Kind::Error => {
                let color = if row_data.error.is_some() {
                    t.colors.danger
                } else if row_data.chain_stop.is_some() {
                    ink.body
                } else {
                    ink.muted
                };
                grid::words(
                    &ink,
                    row_data
                        .error
                        .clone()
                        .or_else(|| row_data.chain_stop.clone())
                        .unwrap_or_else(|| "—".to_string()),
                    color,
                )
            }
        })
    });
    let key = format!("intruder-row-{idx}");
    let line = table
        .row(selected, cells)
        .key(key.clone())
        .on_press(move |s: &mut App| select_row(s, idx));
    let Some(msg) = row_message(s, row_data) else {
        return line;
    };
    let line = line.on_context_menu(move |s: &mut App, ev: ContextEvent| {
        s.intruder.menu_row = Some(idx);
        s.intruder.row_menu.open_at(ev.at);
    });
    if s.menu_row != Some(idx) {
        return line;
    }
    ContextMenu::new(format!("{key}-menu"), line)
        .items(message::menu(app, cx, &msg, MenuKind::default()))
        .bind(&s.row_menu, |s: &mut App| &mut s.intruder.row_menu)
        .build(cx)
}

/// The status line of one half of the chosen result: what the row knows of it. The request
/// holds the payloads it carried and why a recursive-grep chain ended; the response holds
/// its code, time, size and what the extract rules took from it.
fn status_of(cx: &Cx, s: &super::State, row: &IntruderRow, which: Which) -> Status {
    match which {
        Which::Request => {
            let mut facts = Vec::new();
            if row.index == 0 {
                facts.push(cx.text("intruder.results.nothing_replaced").to_string());
            } else if !row.payloads.is_empty() {
                facts.push(cx.format(
                    "intruder.results.payload",
                    &[("payload", &row.payloads.join(", "))],
                ));
            }
            Status {
                code: None,
                facts,
                note: row.chain_stop.clone(),
            }
        }
        Which::Response => {
            let mut facts = vec![format!("{} ms", row.duration_ms)];
            if row.status_code.is_some() {
                facts.push(format!("{} B", row.response_bytes));
            }
            for (idx, value) in row
                .extracts
                .iter()
                .enumerate()
                .filter(|(_, v)| !v.is_empty())
            {
                let name = s.result_grep.extract.get(idx).map_or_else(
                    || cx.text("intruder.results.extract"),
                    |r| {
                        if r.name.is_empty() {
                            r.pattern.as_str()
                        } else {
                            r.name.as_str()
                        }
                    },
                );
                facts.push(format!("{name}: {value}"));
            }
            Status {
                code: row.status_code,
                facts,
                note: row.error.clone(),
            }
        }
    }
}

/// A score of 0 to 1000 as the table shows it, out of 100; one that is not nothing is not 0.
fn shown_score(score: u16) -> String {
    match score {
        1..10 => "<1".to_string(),
        _ => (score / 10).to_string(),
    }
}

/// `reason` in words.
fn reason_words(cx: &Cx, reason: &OddReason) -> String {
    let or_none = |value: &str| {
        if value.is_empty() {
            cx.text("intruder.odd.none").to_string()
        } else {
            value.to_string()
        }
    };
    // A label as it stands in the body carries its brackets and quotes: `{"id"`.
    let bare = |name: &str| {
        name.trim_matches(|c: char| "{}[]()\"' ".contains(c))
            .to_string()
    };
    match reason {
        OddReason::Status { got, usual } => {
            let words = |status: &Option<u16>| {
                status.map_or_else(
                    || cx.text("intruder.odd.no_answer").to_string(),
                    |c| c.to_string(),
                )
            };
            cx.format(
                "intruder.odd.status",
                &[("got", &words(got)), ("usual", &words(usual))],
            )
        }
        OddReason::ContentType { got, usual } => cx.format(
            "intruder.odd.type",
            &[("got", &or_none(got)), ("usual", &or_none(usual))],
        ),
        OddReason::Location { got, usual } => cx.format(
            "intruder.odd.location",
            &[("got", &or_none(got)), ("usual", &or_none(usual))],
        ),
        OddReason::Cookies { got, usual } => cx.format(
            "intruder.odd.cookies",
            &[("got", &or_none(got)), ("usual", &or_none(usual))],
        ),
        OddReason::Length { got, usual } => {
            cx.format("intruder.odd.length", &[("got", got), ("usual", usual)])
        }
        OddReason::Time { got_ms, usual_ms } => {
            cx.format("intruder.odd.time", &[("got", got_ms), ("usual", usual_ms)])
        }
        OddReason::Part { name } | OddReason::Extra { name } => {
            let extra = matches!(reason, OddReason::Extra { .. });
            let name = bare(name);
            match (extra, name.is_empty()) {
                (false, false) => cx.format("intruder.odd.part", &[("name", &name)]),
                (false, true) => cx.text("intruder.odd.body").to_string(),
                (true, false) => cx.format("intruder.odd.extra", &[("name", &name)]),
                (true, true) => cx.text("intruder.odd.extra_text").to_string(),
            }
        }
    }
}

/// Why the chosen result has its score, in one line under the table; none before the attack has
/// ended, and none for a row without a score.
fn why_odd(cx: &Cx, row: &IntruderRow) -> Option<El<App>> {
    let odd = row.odd.as_ref()?;
    let words = if odd.reasons.is_empty() {
        cx.text("intruder.odd.like_most").to_string()
    } else {
        let mut reasons: Vec<String> = Vec::new();
        for reason in &odd.reasons {
            let words = reason_words(cx, reason);
            if !reasons.contains(&words) {
                reasons.push(words);
            }
        }
        cx.format(
            "intruder.odd.why",
            &[
                ("score", &shown_score(odd.score)),
                ("reasons", &reasons.join(" · ")),
            ],
        )
    };
    Some(grid::note(cx, ui::text::sanitize_display(words)).key("intruder-odd-why"))
}

/// The shared pair of the chosen result: its request as sent and the response it got.
fn result_pair(app: &App, cx: &Cx, row_idx: usize, width: f32) -> El<App> {
    let s = &app.intruder;
    let row = s.rows.row(row_idx);
    let shown = s
        .detail
        .as_ref()
        .filter(|d| row.is_some_and(|r| r.traffic_id == Some(d.detail.record.id)));
    let failed = s
        .detail_error
        .as_ref()
        .map(|e| cx.format("intruder.results.unread", &[("error", e)]));
    let unsent = row
        .filter(|r| r.traffic_id.is_none())
        .and_then(|r| r.error.clone())
        .map(|e| failed_words(&e));
    let sent_nothing = cx.text("intruder.results.not_sent");
    let half = |which: Which| {
        let reading = cx.text(match which {
            Which::Request => "intruder.results.reading_request",
            Which::Response => "intruder.results.reading_response",
        });
        let words = match (&failed, &unsent, shown) {
            (Some(f), _, _) => f.as_str(),
            (None, Some(_), _) if which == Which::Request => sent_nothing,
            (None, Some(u), _) => u.as_str(),
            (None, None, Some(_)) if which == Which::Response => {
                cx.text("intruder.results.no_response")
            }
            _ => reading,
        };
        let half = match shown {
            Some(d) => Half::read(&d.view, which, s.detail_rev, words),
            None => Half::empty(words),
        };
        let half = half.failed(failed.is_some() || (unsent.is_some() && which == Which::Response));
        match row {
            Some(r) => half.status(status_of(cx, s, r, which)),
            None => half,
        }
    };
    Pair::new("intruder", &s.pair, |s| &mut s.intruder.pair)
        .width(width)
        .hide(hide)
        .request(half(Which::Request))
        .response(half(Which::Response))
        .build(app, cx)
}

fn set_panel(app: &mut App, panel: Panel, open: bool) {
    app.intruder.panel = if open { panel } else { Panel::None };
}

/// The sort choices: the key, the choice's id and the key of its label (none for `#` and
/// Payload, which read the same in every language).
const SORTS: [(ResultSortKey, &str, Option<&str>); 6] = [
    (ResultSortKey::Index, "#", None),
    (ResultSortKey::Payload, "payload", None),
    (ResultSortKey::Status, "status", Some("ui.status")),
    (ResultSortKey::Odd, "odd", Some("intruder.col.odd")),
    (ResultSortKey::Length, "length", Some("intruder.col.length")),
    (
        ResultSortKey::Duration,
        "duration",
        Some("intruder.col.duration"),
    ),
];

const ROWS_KEY: &str = "intruder-results-rows";

/// Go to the first row of a new order: the list would stay at the row it was at, wherever that
/// has gone.
fn show_first(act: &mut Act) {
    act.scroll_to_row(ROWS_KEY, 0, Align::Start);
}

fn sort_by(app: &mut App, act: &mut Act, key: ResultSortKey) {
    let s = &mut app.intruder;
    let (was, descending) = s.order();
    s.sort = Some(if was == key {
        (key, !descending)
    } else {
        // The oddest are what one looks for.
        (key, key == ResultSortKey::Odd)
    });
    show_first(act);
}

const FILTER_KEY: &str = "intruder-results-filter";
const COLUMNS_KEY: &str = "intruder-results-columns";

fn filter_panel(app: &App, cx: &Cx) -> El<App> {
    let s = &app.intruder;
    ui::popover_panel("intruder-filter-panel", FILTER_KEY, cx.text("ui.filter"))
        .child(
            ui::checkbox("intruder-flagged-only", cx.text("intruder.filter.flagged"))
                .state(s.flagged_only)
                .on_change(|app: &mut App, _, c| app.intruder.flagged_only = c.is_on())
                .build(cx),
        )
        .child(ui::text::label(cx.theme(), cx.text("intruder.filter.flagged_help")).max_lines(3))
        .on_reset(s.flagged_only, |app: &mut App, _| {
            app.intruder.flagged_only = false;
        })
        .on_close(|app: &mut App, _| set_panel(app, Panel::None, false))
        .build(cx)
}

fn columns_panel(app: &App, cx: &Cx) -> El<App> {
    let s = &app.intruder;
    let (sort_key, descending) = s.order();
    let columns: Vec<ui::Column> = OPTIONAL_COLUMNS
        .iter()
        .zip(s.shown_columns)
        .map(|(&(id, title), shown)| ui::Column {
            id,
            title: cx.text(title),
            shown,
        })
        .collect();
    let mut sorts = ui::option_list("intruder-sort", cx.text("intruder.sort_by"));
    for (key, id, label) in SORTS {
        let label = label.map_or(
            if key == ResultSortKey::Index {
                "#"
            } else {
                "Payload"
            },
            |k| cx.text(k),
        );
        sorts = sorts.option(format!("intruder-sort-{id}"), label, "", sort_key == key);
    }
    ui::popover_panel(
        "intruder-columns-panel",
        COLUMNS_KEY,
        cx.text("intruder.table_settings"),
    )
    .child(ui::table_settings(
        cx,
        "intruder-column",
        &columns,
        |app: &mut App, _, i| {
            if let Some(on) = app.intruder.shown_columns.get_mut(i) {
                *on = !*on;
            }
        },
    ))
    .child(
        sorts
            .on_toggle(|app: &mut App, act, i, _| {
                if let Some(&(key, ..)) = SORTS.get(i) {
                    sort_by(app, act, key);
                }
            })
            .build(cx),
    )
    .child(
        ui::checkbox("intruder-sort-desc", cx.text("intruder.descending"))
            .state(descending)
            .on_change(|app: &mut App, act, c| {
                show_first(act);
                let (key, _) = app.intruder.order();
                app.intruder.sort = Some((key, c.is_on()));
            })
            .build(cx),
    )
    .on_reset(
        s.shown_columns.contains(&false) || s.sort.is_some(),
        |app: &mut App, act| {
            show_first(act);
            let s = &mut app.intruder;
            s.shown_columns = [true; OPTIONAL_COLUMNS.len()];
            s.sort = None;
        },
    )
    .on_close(|app: &mut App, _| set_panel(app, Panel::None, false))
    .build(cx)
}

/// `2 of 5`, and after a run Max requests cut short, how much of the attack that was.
fn shown_count(app: &App, shown: usize) -> String {
    let s = &app.intruder;
    let count = app.format("intruder.shown", &[("n", &shown), ("total", &s.rows.len())]);
    match s
        .status
        .and_then(|_| cut_requests(app, s.planned_for_run, s.asked_for_run))
    {
        Some(requests) => format!("{count} · {requests}"),
        None => count,
    }
}

/// The island header's tools (`super::header_tools`).
pub(super) fn header_tools(app: &App, cx: &Cx) -> ui::HeaderTools<App> {
    let s = &app.intruder;
    let mut out = ui::header_tools("intruder-toolbar");
    // The scores come with the rows the run hands over, also after Stop.
    if s.active_control.is_some() {
        out = out.count_detail(cx.text("intruder.odd.pending"));
    }
    if s.tab == Tab::Results && !s.rows.is_empty() {
        let (sort_key, descending) = s.order();
        let shown = s
            .rows
            .shown(&s.filter_text, s.flagged_only, sort_key, descending)
            .len();
        out = out
            .search(
                "intruder-filter",
                cx.text("intruder.filter.results"),
                &s.filter_text,
                |app: &mut App, v| app.intruder.filter_text = v,
            )
            .count(shown_count(app, shown))
            .filter(
                FILTER_KEY,
                usize::from(s.flagged_only),
                |app: &mut App, on| set_panel(app, Panel::Filter, on),
                (s.panel == Panel::Filter).then(|| filter_panel(app, cx)),
            )
            .table_settings(
                COLUMNS_KEY,
                |app: &mut App, on| set_panel(app, Panel::Columns, on),
                (s.panel == Panel::Columns).then(|| columns_panel(app, cx)),
            );
    }
    if !s.is_running() {
        // An empty Results page holds Start attack itself.
        if s.tab == Tab::Results && s.rows.is_empty() {
            return out;
        }
        return out.primary(
            "intruder-start",
            cx.text("intruder.start"),
            Some(Builtin::Play),
            !super::can_start(s),
            |app: &mut App, _| start_attack(app),
        );
    }
    let (sent, planned, _) = run_progress(s);
    let paused = s.status == Some(AttackStatus::Paused);
    out = out.count(cx.format(
        if paused {
            "intruder.paused_at"
        } else {
            "intruder.sent_of"
        },
        &[("sent", &sent), ("planned", &planned)],
    ));
    out = if paused {
        out.tool(
            "intruder-resume",
            cx.text("intruder.resume"),
            Builtin::Play,
            false,
            |app: &mut App, _| control_attack(app, ControlAction::Resume),
        )
    } else {
        out.tool(
            "intruder-pause",
            cx.text("intruder.pause"),
            Builtin::Pause,
            false,
            |app: &mut App, _| control_attack(app, ControlAction::Pause),
        )
    };
    out.primary(
        "intruder-cancel",
        cx.text("ui.stop"),
        Some(Builtin::CircleX),
        false,
        |app: &mut App, _| control_attack(app, ControlAction::Cancel),
    )
}

pub fn view(app: &App, cx: &Cx, (width, height): (f32, f32)) -> El<App> {
    let t = cx.theme();
    let tk = Tokens::of(t);
    let ink = grid::Ink::under_strip(t, ui::Surface::Island);
    let s = &app.intruder;

    if s.rows.is_empty() {
        let (title, words, action) = if s.is_running() {
            (
                cx.text("intruder.results.running"),
                cx.text("intruder.results.running_help"),
                None,
            )
        } else {
            let start = ui::button(
                cx,
                "intruder-start",
                cx.text("intruder.start"),
                ui::Kind::Primary,
            )
            .icon(Builtin::Play)
            .disabled(!super::can_start(s))
            .on_press(|app: &mut App, _| start_attack(app))
            .build(cx);
            (
                cx.text("intruder.results.none"),
                cx.text("intruder.results.none_help"),
                Some(start),
            )
        };
        return ui::part("intruder-results")
            .body([ui::empty_state(
                cx,
                "intruder-results-empty",
                title,
                Some(words),
                action,
            )])
            .build(t)
            .w_full()
            .h_full();
    }
    let (sort_key, descending) = s.order();
    let visible = s
        .rows
        .shown(&s.filter_text, s.flagged_only, sort_key, descending);

    let row_h = tk.control_h;
    let shown_columns = s.shown_columns;
    let (cols, kinds) = result_cols(cx, shown_columns);
    let strip = grid::Table::new(&ink, &cols)
        .fit(width)
        .strip(t, "intruder-results-strip");
    let (keys, shown) = (Rc::clone(&visible), Rc::clone(&visible));
    let body: El<App> = if visible.is_empty() {
        ui::empty_scene(
            cx,
            "intruder-results-none-shown",
            ui::Art::NoResults,
            cx.text("intruder.results.no_match"),
            Some(cx.text("intruder.results.no_match_help")),
            None,
        )
    } else {
        let kinds = Rc::new(kinds);
        col()
            .key("intruder-results-table")
            .w_full()
            .grow(1.0)
            .h(0.0)
            .child(
                col()
                    .w_full()
                    .grow(1.0)
                    .h(0.0)
                    .fade_scroll_y(cx, "intruder-results-scroll", ui::Surface::Island)
                    .child(
                        list(
                            ROWS_KEY,
                            shown.len(),
                            move |i| {
                                format!(
                                    "intruder-row-{}",
                                    keys.get(i).map_or(0, |&(index, _)| index)
                                )
                            },
                            move |a: &App, c: &Cx, i| match shown
                                .get(i)
                                .and_then(|&(_, at)| a.intruder.rows.get(at))
                            {
                                Some(row_item) => {
                                    let ink = grid::Ink::of(c.theme());
                                    let (cols, _) = result_cols(c, shown_columns);
                                    let table = grid::Table::new(&ink, &cols).fit(width);
                                    result_row(a, c, row_item, &table, &kinds)
                                }
                                None => el(),
                            },
                        )
                        .estimate(move |_| row_h)
                        .w_full(),
                    ),
            )
    };
    let chosen = s.selected_row.filter(|&i| s.rows.row(i).is_some());
    let why = chosen
        .and_then(|i| s.rows.row(i))
        .and_then(|row| why_odd(cx, row));
    let table = ui::part("intruder-results")
        .bar(strip)
        .body(std::iter::once(body).chain(why))
        .build(t);

    let body = match chosen {
        Some(row_idx) => {
            let split = ui::split(
                "intruder-results-split",
                cx.text("intruder.results.resize"),
                &s.results_split,
                (width, height),
            )
            .over(0.45);
            split
                .build(cx, table, result_pair(app, cx, row_idx, width), |s| {
                    &mut s.intruder.results_split
                })
                .w_full()
                .h_full()
        }
        None => table.w_full().h_full(),
    };
    col().key("intruder-results").w_full().h_full().child(body)
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use weft::Runtime;

    use super::*;
    use crate::backend::workspace_catalog::create_workspace_dir;

    const SIZE: (f32, f32) = (900.0, 600.0);

    #[test]
    fn a_new_order_shows_its_first_row() {
        let temp = tempfile::tempdir().unwrap();
        let mut app = App::new(
            &create_workspace_dir(&temp.path().join("w"), "W").unwrap(),
            true,
        );
        let rows = (1..=500).map(crate::panes::intruder::tests::row_at);
        app.intruder.rows.replace(rows.collect());
        let mut rt = Runtime::new(app, |a, cx| view(a, cx, SIZE), SIZE, 1.0, false);
        let settle = |rt: &mut Runtime<App>| {
            for _ in 0..20 {
                rt.advance(0.05);
                rt.finish_rows();
                rt.frame();
            }
        };
        let top = |rt: &mut Runtime<App>| rt.scroll_offset("intruder-results-scroll").unwrap().1;
        settle(&mut rt);
        rt.scroll_by("intruder-results-scroll", 0.0, 5000.0);
        settle(&mut rt);
        assert!(top(&mut rt) > 1000.0);
        // Time first goes up from row 1, then down from row 500.
        for first in ["intruder-row-1", "intruder-row-500"] {
            rt.scroll_by("intruder-results-scroll", 0.0, 3000.0);
            rt.update(|app, act| sort_by(app, act, ResultSortKey::Duration));
            settle(&mut rt);
            assert_eq!(top(&mut rt), 0.0, "{first}");
            assert!(rt.rect_of(first).is_some(), "{first} is built");
        }
    }
}
