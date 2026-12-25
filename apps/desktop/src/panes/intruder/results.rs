//! Results & Execution sub-tab of Intruder: live progress bar, Start/Pause/Resume/Cancel
//! execution wired to `proxy::run_intruder_attack`, sortable/filterable results grid,
//! and selected row request/response inspector.

use std::rc::Rc;
use std::sync::Arc;

use proxy::{AttackControl, IntruderRow, OddReason};
use weft::kit::{ContextMenu, MenuOption, Tone};
use weft::{Act, ContextEvent, Cx, El, col, el, list};

use super::host::ControlAction;
use super::{
    AttackStatus, OPTIONAL_COLUMNS, Panel, ResultSortKey, Tab, attack_items, cut_requests,
    row_flagged,
};
use crate::App;
use crate::panes::Pane;
use crate::panes::editor::pair::{Half, Pair, Status, Which};
use crate::panes::message::{self, MenuKind, Message};
use ui::theme;
use ui::{self, FadeScroll, Item, Tokens, grid, text_w};

pub fn start_attack(app: &mut App) {
    let Some(host) = app.host.clone() else { return };
    if app.intruder.is_running() {
        return;
    }
    let attack = match super::build_attack(&app.intruder) {
        Ok(a) => a,
        Err(e) => {
            app.toast(Tone::Danger, e);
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
            let mut words = format!(
                "Intruder {} ({} request{} sent).",
                if result.stopped {
                    "cancelled"
                } else {
                    "finished"
                },
                result.total_sent,
                if result.total_sent == 1 { "" } else { "s" }
            );
            let mut tone = tone;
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
/// [`super::OPTIONAL_COLUMNS`]; the narrow ones leave a narrow table, Grep match last.
fn result_cols(shown: [bool; OPTIONAL_COLUMNS.len()]) -> (Vec<grid::Col<'static>>, Vec<Kind>) {
    let mut cols = vec![
        grid::Col::num("#", 56.0),
        grid::Col::fill("Payload", 160.0),
        grid::Col::num("Status", 72.0),
    ];
    let mut kinds = vec![Kind::Index, Kind::Payload, Kind::Status];
    let optional = [
        (grid::Col::num("Odd", 56.0), Kind::Odd),
        (grid::Col::num("Length", 88.0).drops(3), Kind::Length),
        (grid::Col::num("Time ms", 88.0).drops(4), Kind::Time),
        (grid::Col::text("Grep match", 200.0).drops(2), Kind::Grep),
        // Last to go: a run that stopped or failed says so nowhere else in the row.
        (
            grid::Col::text("Error or stop", 200.0).drops(1),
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

fn grep_summary(row: &IntruderRow, terms: &[String]) -> String {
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
        parts.push("reflected".to_string());
    }
    if row.anomaly && row.error.is_none() {
        parts.push("odd".to_string());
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
                    "base".to_string()
                } else {
                    idx.to_string()
                },
            )
            .color(ink.muted),
            Kind::Payload => grid::mono(
                &ink,
                if idx == 0 {
                    "(baseline)".to_string()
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
            Kind::Length => grid::figure(&ink, row_data.response_bytes.to_string()),
            Kind::Time => grid::figure(&ink, row_data.duration_ms.to_string()),
            Kind::Grep => {
                let color = if row_flagged(row_data) {
                    t.colors.warning
                } else {
                    ink.muted
                };
                grid::words(
                    &ink,
                    grep_summary(row_data, &s.result_grep.match_terms),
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
fn status_of(s: &super::State, row: &IntruderRow, which: Which) -> Status {
    match which {
        Which::Request => {
            let mut facts = Vec::new();
            if row.index == 0 {
                facts.push("baseline, nothing replaced".to_string());
            } else if !row.payloads.is_empty() {
                facts.push(format!("payload {}", row.payloads.join(", ")));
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
                facts.push(format!("{} bytes", row.response_bytes));
            }
            for (idx, value) in row
                .extracts
                .iter()
                .enumerate()
                .filter(|(_, v)| !v.is_empty())
            {
                let name = s.result_grep.extract.get(idx).map_or("extract", |r| {
                    if r.name.is_empty() {
                        r.pattern.as_str()
                    } else {
                        r.name.as_str()
                    }
                });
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
fn reason_words(app: &App, reason: &OddReason) -> String {
    let or_none = |value: &str| {
        if value.is_empty() {
            app.text("intruder.odd.none")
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
                status.map_or_else(|| app.text("intruder.odd.no_answer"), |c| c.to_string())
            };
            app.format(
                "intruder.odd.status",
                &[("got", &words(got)), ("usual", &words(usual))],
            )
        }
        OddReason::ContentType { got, usual } => app.format(
            "intruder.odd.type",
            &[("got", &or_none(got)), ("usual", &or_none(usual))],
        ),
        OddReason::Location { got, usual } => app.format(
            "intruder.odd.location",
            &[("got", &or_none(got)), ("usual", &or_none(usual))],
        ),
        OddReason::Cookies { got, usual } => app.format(
            "intruder.odd.cookies",
            &[("got", &or_none(got)), ("usual", &or_none(usual))],
        ),
        OddReason::Length { got, usual } => {
            app.format("intruder.odd.length", &[("got", got), ("usual", usual)])
        }
        OddReason::Time { got_ms, usual_ms } => {
            app.format("intruder.odd.time", &[("got", got_ms), ("usual", usual_ms)])
        }
        OddReason::Part { name } | OddReason::Extra { name } => {
            let extra = matches!(reason, OddReason::Extra { .. });
            let name = bare(name);
            match (extra, name.is_empty()) {
                (false, false) => app.format("intruder.odd.part", &[("name", &name)]),
                (false, true) => app.text("intruder.odd.body"),
                (true, false) => app.format("intruder.odd.extra", &[("name", &name)]),
                (true, true) => app.text("intruder.odd.extra_text"),
            }
        }
    }
}

/// Why the chosen result has its score, in one line under the table; none before the attack has
/// ended, and none for a row without a score.
fn why_odd(app: &App, cx: &Cx, row: &IntruderRow) -> Option<El<App>> {
    let odd = row.odd.as_ref()?;
    let words = if odd.reasons.is_empty() {
        app.text("intruder.odd.like_most")
    } else {
        let mut reasons: Vec<String> = Vec::new();
        for reason in &odd.reasons {
            let words = reason_words(app, reason);
            if !reasons.contains(&words) {
                reasons.push(words);
            }
        }
        app.format(
            "intruder.odd.why",
            &[
                ("score", &shown_score(odd.score)),
                ("reasons", &reasons.join(" · ")),
            ],
        )
    };
    let t = cx.theme();
    let tk = Tokens::of(t);
    Some(
        weft::row()
            .key("intruder-odd-why")
            .w_full()
            .shrink(0.0)
            .min_h(tk.control_h)
            .pad_xy(tk.inset, ui::space::SM)
            .align(weft::Align::Center)
            .child(
                ui::text::label(t, ui::text::sanitize_display(words.clone()))
                    .key("intruder-odd-why-words")
                    .label(words)
                    .max_lines(3)
                    .w(0.0)
                    .grow(1.0),
            ),
    )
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
        .map(|e| format!("The exchange could not be read: {e}. Choose the row again to retry."));
    let unsent = row
        .filter(|r| r.traffic_id.is_none())
        .and_then(|r| r.error.clone())
        .map(|e| format!("Not sent: {e}"));
    let half = |which: Which| {
        let reading = match which {
            Which::Request => "Reading the request…",
            Which::Response => "Reading the response…",
        };
        let words = match (&failed, &unsent, shown) {
            (Some(f), _, _) => f.as_str(),
            (None, Some(u), _) => u.as_str(),
            (None, None, Some(_)) if which == Which::Response => "This request got no response.",
            _ => reading,
        };
        let half = match shown {
            Some(d) => Half::read(&d.view, which, s.detail_rev, words),
            None => Half::empty(words),
        };
        match row {
            Some(r) => half.status(status_of(s, r, which)),
            None => half,
        }
    };
    Pair::new("intruder", &s.pair, |s| &mut s.intruder.pair)
        .width(width)
        .hide(hide)
        .request(half(Which::Request))
        .response(half(Which::Response))
        .build(cx)
}

fn set_panel(app: &mut App, panel: Panel, open: bool) {
    app.intruder.panel = if open { panel } else { Panel::None };
}

const SORTS: [(ResultSortKey, &str); 6] = [
    (ResultSortKey::Index, "#"),
    (ResultSortKey::Payload, "Payload"),
    (ResultSortKey::Status, "Status"),
    (ResultSortKey::Odd, "Odd"),
    (ResultSortKey::Length, "Length"),
    (ResultSortKey::Duration, "Time"),
];

const SCROLL_KEY: &str = "intruder-results-scroll";

/// Go to the first row of a new order: the list would stay at the row it was at, wherever that
/// has gone.
fn show_first(act: &mut Act) {
    act.scroll_to(SCROLL_KEY, 0.0, 0.0);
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
    ui::popover_panel("intruder-filter-panel", FILTER_KEY, "Filter")
        .child(
            ui::checkbox("intruder-flagged-only", "Only flagged results")
                .state(s.flagged_only)
                .on_change(|app: &mut App, _, c| app.intruder.flagged_only = c.is_on())
                .build(cx),
        )
        .child(
            ui::text::label(
                cx.theme(),
                "Flagged: a grep match, a reflected payload, an odd answer or an error.",
            )
            .max_lines(3),
        )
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
        .map(|(&(id, title), shown)| ui::Column { id, title, shown })
        .collect();
    let mut sorts = ui::option_list("intruder-sort", "Sort by");
    for (key, label) in SORTS {
        sorts = sorts.option(
            format!("intruder-sort-{}", label.to_ascii_lowercase()),
            label,
            "",
            sort_key == key,
        );
    }
    ui::popover_panel("intruder-columns-panel", COLUMNS_KEY, "Table settings")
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
                    if let Some(&(key, _)) = SORTS.get(i) {
                        sort_by(app, act, key);
                    }
                })
                .build(cx),
        )
        .child(
            ui::checkbox("intruder-sort-desc", "Descending")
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

pub fn view(app: &App, cx: &Cx, width: f32) -> El<App> {
    let t = cx.theme();
    let tk = Tokens::of(t);
    let ink = grid::Ink::under_strip(t, ui::Surface::Island);
    let s = &app.intruder;

    let (sort_key, descending) = s.order();
    let visible = s
        .rows
        .shown(&s.filter_text, s.flagged_only, sort_key, descending);
    let mut count_str = format!("{} of {}", visible.len(), s.rows.len());
    if s.status.is_some()
        && let Some(requests) = cut_requests(app, s.planned_for_run, s.asked_for_run)
    {
        count_str = format!("{count_str} · {requests}");
    }
    // Until the run hands over its rows, also while it stops.
    if s.active_control.is_some() {
        count_str = format!("{count_str} · {}", app.text("intruder.odd.pending"));
    }
    let count_w = text_w(tk.text.label.size, &count_str);
    let (attack, attack_w) = attack_items(app, cx);
    let filter_w =
        (width - 2.0 * tk.inset - count_w - attack_w - 2.0 * tk.control_h - 4.0 * tk.gap)
            .clamp(120.0, 320.0);
    let filter_field = ui::field(
        cx,
        "intruder-filter",
        "Filter results",
        s.filter_text.clone(),
    )
    .placeholder("Payload, status or error")
    .on_change(|app: &mut App, _, v| app.intruder.filter_text = v)
    .build(cx)
    .w(filter_w);
    let mut bar = ui::toolbar("intruder-results-bar", width)
        .start(Item::new(filter_field, filter_w))
        .end(
            Item::new(
                ui::text::label(t, count_str.clone())
                    .key("intruder-results-count")
                    .label(count_str.clone()),
                count_w,
            )
            .fold(1, MenuOption::new(count_str).disabled(true)),
        )
        .filter(
            cx,
            FILTER_KEY,
            usize::from(s.flagged_only),
            |app: &mut App, on| set_panel(app, Panel::Filter, on),
            (s.panel == Panel::Filter).then(|| filter_panel(app, cx)),
        )
        .table_settings(
            cx,
            COLUMNS_KEY,
            |app: &mut App, on| set_panel(app, Panel::Columns, on),
            (s.panel == Panel::Columns).then(|| columns_panel(app, cx)),
        );
    for item in attack {
        bar = bar.end(item);
    }

    let out = col()
        .key("intruder-results")
        .w_full()
        .h_full()
        .child(bar.build(app, cx));

    if s.rows.is_empty() {
        let (title, words) = if s.is_running() {
            (
                "Attack running",
                "The first results appear here as their responses arrive.",
            )
        } else {
            (
                "No results yet",
                "Mark positions and fill the payload sets, then Start attack.",
            )
        };
        return out.child(ui::empty_state(
            cx,
            "intruder-results-empty",
            title,
            Some(words),
            None,
        ));
    }

    let row_h = tk.control_h;
    let (cols, kinds) = result_cols(s.shown_columns);
    let strip = grid::Table::new(&ink, &cols)
        .fit(width)
        .strip(t, "intruder-results-strip");
    let (keys, shown) = (Rc::clone(&visible), Rc::clone(&visible));
    let body: El<App> = if visible.is_empty() {
        ui::empty_state(
            cx,
            "intruder-results-none-shown",
            "No result matches",
            Some("Change the filter to see the other results."),
            None,
        )
    } else {
        let cols = Rc::new(cols);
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
                    .fade_scroll_y(cx, SCROLL_KEY, ui::Surface::Island)
                    .child(
                        list(
                            "intruder-results-rows",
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
        .and_then(|row| why_odd(app, cx, row));
    let table = ui::part("intruder-results")
        .bar(strip)
        .body(std::iter::once(body).chain(why))
        .build(t);

    let body = match chosen {
        Some(row_idx) => {
            let split = ui::split(
                "intruder-results-split",
                "Resize results and the chosen result",
                &s.results_split,
                (width, app.below_toolbar(cx, Pane::Intruder)),
            )
            .over(0.45);
            split
                .build(cx, table, result_pair(app, cx, row_idx, width), |s| {
                    &mut s.intruder.results_split
                })
                .w_full()
                .grow(1.0)
                .h(0.0)
        }
        None => table.w_full().grow(1.0).h(0.0),
    };
    out.child(body)
}
