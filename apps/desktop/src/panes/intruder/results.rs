//! Results & Execution sub-tab of Intruder: live progress bar, Start/Pause/Resume/Cancel
//! execution wired to `penta_proxy::run_intruder_attack`, sortable/filterable results grid,
//! and selected row request/response inspector.

use std::sync::Arc;

use penta_proxy::{AttackControl, IntruderRow};
use weft::kit::{Banner, CodeEditor, ContextMenu, MenuOption, Tone};
use weft::{ContextEvent, Cx, El, col, el, list, row, wrap_row};

use super::host::ControlAction;
use super::{
    AttackStatus, OPTIONAL_COLUMNS, Panel, ResultSortKey, Tab, W, attack_items, cell, data,
    filter_and_sort_rows, fit, row_flagged, table_head, table_row, words,
};
use crate::App;
use crate::panes::Pane;
use crate::panes::message::{self, MenuKind, Message};
use crate::theme;
use crate::ui::{self, FadeScroll, Item, Kind, Size, Tokens, grid, space, text as role, text_w};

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
    let preview = penta_proxy::preview_intruder_attack(&attack);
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
    app.intruder.result_grep = attack.grep.clone();
    app.intruder.rows.clear();
    app.intruder.selected_row = None;
    app.intruder.selected_detail = None;
    app.intruder.detail_error = None;
    app.intruder.tab = Tab::Results;
    app.intruder.panel = super::Panel::None;

    let ui = app.ui.clone();
    app.spawn(
        host.run_intruder(attack_id, attack, control, ui),
        move |app, _, result| {
            if app.intruder.active_attack_id != Some(attack_id) {
                return;
            }
            app.intruder.rows = result.rows;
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
            app.toast(
                tone,
                format!(
                    "Intruder {} ({} request{} sent).",
                    if result.stopped {
                        "cancelled"
                    } else {
                        "finished"
                    },
                    result.total_sent,
                    if result.total_sent == 1 { "" } else { "s" }
                ),
            );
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
    if !app.intruder.rows.iter().any(|r| r.index == row.index) {
        app.intruder.rows.push(row);
    }
    if paused && app.intruder.status == Some(AttackStatus::Running) {
        app.intruder.status = Some(AttackStatus::Paused);
    }
}

fn select_row(app: &mut App, row_index: usize) {
    app.intruder.selected_row = Some(row_index);
    app.intruder.selected_detail = None;
    app.intruder.detail_error = None;
    let traffic_id = app
        .intruder
        .rows
        .iter()
        .find(|r| r.index == row_index)
        .and_then(|r| r.traffic_id);
    let (Some(host), Some(tid)) = (app.host.clone(), traffic_id) else {
        return;
    };
    app.spawn(host.traffic_detail(tid), move |app, _, res| {
        if app.intruder.selected_row != Some(row_index) {
            return;
        }
        match res {
            Ok(detail) => app.intruder.selected_detail = Some(detail),
            Err(e) => app.intruder.detail_error = Some(e),
        }
    });
}

/// Requests sent, requests planned and the fraction done: of the run once one has started (an
/// edit made afterwards changes the preview, not what that run planned), else of the preview.
pub(super) fn run_progress(s: &super::State) -> (usize, usize, f64) {
    let sent = s.rows.iter().filter(|r| r.index > 0).count();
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

/// One column of the results table.
#[derive(Clone, Copy)]
struct Col {
    title: &'static str,
    w: W,
    numeric: bool,
    value: fn(&IntruderRow) -> String,
}

/// The table's columns: `#`, Payload and Status always, then the shown ones of
/// [`super::OPTIONAL_COLUMNS`] (only Grep match in a narrow pane).
fn result_cols(ink: &grid::Ink, size: Size, shown: [bool; 4]) -> Vec<Col> {
    let mut cols = vec![
        Col {
            title: "#",
            w: fit(ink, 0, "base"),
            numeric: true,
            value: |r| {
                if r.index == 0 {
                    "base".to_string()
                } else {
                    r.index.to_string()
                }
            },
        },
        Col {
            title: "Payload",
            w: W::Share(1.2),
            numeric: false,
            value: |r| {
                if r.index == 0 {
                    "(baseline)".to_string()
                } else {
                    r.payloads.join(", ")
                }
            },
        },
        Col {
            title: "Status",
            w: fit(ink, 2, "Status"),
            numeric: true,
            value: |r| {
                r.status_code
                    .map_or_else(|| "ERR".to_string(), |c| c.to_string())
            },
        },
    ];
    let compact = size == Size::Compact;
    if shown[0] && !compact {
        cols.push(Col {
            title: "Length",
            w: fit(ink, 3, "999999"),
            numeric: true,
            value: |r| r.response_bytes.to_string(),
        });
    }
    if shown[1] && !compact {
        cols.push(Col {
            title: "Time ms",
            w: fit(ink, 4, "Time ms"),
            numeric: true,
            value: |r| r.duration_ms.to_string(),
        });
    }
    if shown[2] {
        cols.push(Col {
            title: "Grep match",
            w: W::Share(0.8),
            numeric: false,
            value: |_| String::new(),
        });
    }
    if shown[3] && !compact {
        cols.push(Col {
            title: "Error or stop",
            w: W::Share(1.0),
            numeric: false,
            value: |r| {
                r.error
                    .clone()
                    .or_else(|| r.chain_stop.clone())
                    .unwrap_or_else(|| "—".to_string())
            },
        });
    }
    cols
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
        parts.push("anomaly".to_string());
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

fn result_row(app: &App, cx: &Cx, row_data: &IntruderRow, cols: &[Col]) -> El<App> {
    let t = cx.theme();
    let ink = grid::Ink::of(t);
    let s = &app.intruder;
    let idx = row_data.index;
    let selected = s.selected_row == Some(idx);
    let cells = cols.iter().enumerate().map(|(d, c)| {
        let (words_of, color) = match c.title {
            "#" => ((c.value)(row_data), ink.muted),
            "Payload" => ((c.value)(row_data), ink.strong),
            "Status" => (
                (c.value)(row_data),
                theme::status_color(t, row_data.status_code),
            ),
            "Grep match" => {
                let color = if row_flagged(row_data) {
                    t.colors.warning
                } else {
                    ink.muted
                };
                return cell(
                    &ink,
                    d,
                    c.w,
                    words(
                        &ink,
                        grep_summary(row_data, &s.result_grep.match_terms),
                        color,
                    ),
                );
            }
            "Error or stop" => {
                let color = if row_data.error.is_some() {
                    t.colors.danger
                } else if row_data.chain_stop.is_some() {
                    ink.body
                } else {
                    ink.muted
                };
                return cell(&ink, d, c.w, words(&ink, (c.value)(row_data), color));
            }
            _ => ((c.value)(row_data), ink.body),
        };
        let inner = data(&ink, words_of, color);
        let inner = if c.numeric {
            inner.text_align(weft::TextAlign::End)
        } else {
            inner
        };
        cell(&ink, d, c.w, inner)
    });
    let key = format!("intruder-row-{idx}");
    let line = table_row(key.clone(), &ink, selected, cells)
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

/// One side of the selected result: a header and its read-only text.
fn message_side(cx: &Cx, which: &str, row_idx: usize, text: String) -> El<App> {
    let lower = which.to_ascii_lowercase();
    let short = if which == "Request" { "req" } else { "resp" };
    col()
        .w_full()
        .h_full()
        .child(ui::section_header(
            cx,
            &format!("intruder-{short}-head"),
            which,
            [],
        ))
        .child(ui::code_editor(
            cx,
            &format!("intruder-{short}-editor-{row_idx}"),
            CodeEditor::new(
                format!("intruder-{short}-code-{row_idx}"),
                format!("Intruder {lower}"),
                text,
            )
            .language("http")
            .read_only(true),
        ))
}

fn inspector_view(app: &App, cx: &Cx, size: Size, span: (f32, f32)) -> El<App> {
    let t = cx.theme();
    let tk = Tokens::of(t);
    let s = &app.intruder;
    let Some(row_idx) = s.selected_row else {
        return ui::empty_state(
            cx,
            "intruder-inspector-empty",
            "No result selected",
            Some("Select a row to see the request it sent and the response."),
            None,
        );
    };
    let selected_row = s.rows.iter().find(|r| r.index == row_idx);
    let chain_stop = selected_row
        .and_then(|r| r.chain_stop.clone())
        .map(|reason| {
            Banner::callout("intruder-chain-stop", Tone::Neutral, reason)
                .title("Recursive grep stopped here")
                .build(cx)
        });

    if let Some(err) = &s.detail_error {
        return col()
            .key("intruder-detail-error")
            .w_full()
            .grow(1.0)
            .pad(tk.inset)
            .gap(tk.gap)
            .child(Banner::callout("intruder-detail-err", Tone::Danger, err.clone()).build(cx))
            .child(
                row().child(
                    ui::button(cx, "intruder-detail-retry", "Read again", Kind::Quiet)
                        .on_press(move |s: &mut App, _| select_row(s, row_idx))
                        .build(cx),
                ),
            );
    }

    if let Some(row_item) = selected_row
        && row_item.traffic_id.is_none()
        && let Some(err) = &row_item.error
    {
        return col()
            .key("intruder-row-error-view")
            .w_full()
            .grow(1.0)
            .pad(tk.inset)
            .gap(tk.gap)
            .child(
                Banner::callout("intruder-row-err-banner", Tone::Danger, err.clone())
                    .title("Request was not sent or failed")
                    .build(cx),
            )
            .children(chain_stop)
            .child(role::data_muted(t, row_item.url.clone()).tooltip(row_item.url.clone()));
    }

    let (req_text, resp_text) = match &s.selected_detail {
        Some(d) => (d.request_text.clone(), d.response_text.clone()),
        None => (
            "Loading request…".to_string(),
            "Loading response…".to_string(),
        ),
    };
    // Side by side; one over the other in a narrow pane.
    let split = ui::split(
        "intruder-detail-split",
        "Resize request and response",
        &s.detail_split,
        span,
    )
    .stack(size == Size::Compact)
    .build(
        cx,
        message_side(cx, "Request", row_idx, req_text),
        message_side(cx, "Response", row_idx, resp_text),
        |s| &mut s.intruder.detail_split,
    );

    let mut out = col().key("intruder-inspector").w_full().h_full();
    if let Some(banner) = chain_stop {
        out = out.child(
            col()
                .key("intruder-chain-stop-row")
                .w_full()
                .shrink(0.0)
                .pad_xy(tk.inset, space::SM)
                .child(banner),
        );
    }
    if let Some(row_item) = selected_row
        && !row_item.extracts.is_empty()
    {
        let mut strip = wrap_row()
            .key("intruder-extracts")
            .w_full()
            .shrink(0.0)
            .pad_xy(tk.inset, space::SM)
            .gap(space::XS);
        for (idx, val) in row_item.extracts.iter().enumerate() {
            if val.is_empty() {
                continue;
            }
            let name = s
                .result_grep
                .extract
                .get(idx)
                .map(|r| {
                    if r.name.is_empty() {
                        r.pattern.as_str()
                    } else {
                        r.name.as_str()
                    }
                })
                .unwrap_or("extract");
            strip = strip.child(ui::tag(cx, format!("{name}: {val}"), Tone::Neutral));
        }
        out = out.child(strip);
    }
    out.child(col().w_full().grow(1.0).h(0.0).child(split))
}

fn set_panel(app: &mut App, panel: Panel, open: bool) {
    app.intruder.panel = if open { panel } else { Panel::None };
}

const SORTS: [(ResultSortKey, &str); 5] = [
    (ResultSortKey::Index, "#"),
    (ResultSortKey::Payload, "Payload"),
    (ResultSortKey::Status, "Status"),
    (ResultSortKey::Length, "Length"),
    (ResultSortKey::Duration, "Time"),
];

fn sort_by(app: &mut App, key: ResultSortKey) {
    let s = &mut app.intruder;
    if s.sort_key == key {
        s.sort_desc = !s.sort_desc;
    } else {
        s.sort_key = key;
        s.sort_desc = false;
    }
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
                "Flagged: a grep match, a reflected payload, an anomaly or an error.",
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
            s.sort_key == key,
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
                .on_toggle(|app: &mut App, _, i, _| {
                    if let Some(&(key, _)) = SORTS.get(i) {
                        sort_by(app, key);
                    }
                })
                .build(cx),
        )
        .child(
            ui::checkbox("intruder-sort-desc", "Descending")
                .state(s.sort_desc)
                .on_change(|app: &mut App, _, c| app.intruder.sort_desc = c.is_on())
                .build(cx),
        )
        .on_reset(
            s.shown_columns != [true; 4] || s.sort_key != ResultSortKey::Index || s.sort_desc,
            |app: &mut App, _| {
                let s = &mut app.intruder;
                s.shown_columns = [true; 4];
                s.sort_key = ResultSortKey::Index;
                s.sort_desc = false;
            },
        )
        .on_close(|app: &mut App, _| set_panel(app, Panel::None, false))
        .build(cx)
}

pub fn view(app: &App, cx: &Cx, size: Size, width: f32) -> El<App> {
    let t = cx.theme();
    let tk = Tokens::of(t);
    let ink = grid::Ink::of(t);
    let s = &app.intruder;

    let visible = filter_and_sort_rows(
        &s.rows,
        &s.filter_text,
        s.flagged_only,
        s.sort_key,
        s.sort_desc,
    );
    let count_str = format!("{} of {}", visible.len(), s.rows.len());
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

    let cols = result_cols(&ink, size, s.shown_columns);
    let head: Vec<(&str, W, bool)> = cols.iter().map(|c| (c.title, c.w, c.numeric)).collect();
    let visible_owned: Vec<IntruderRow> = visible.into_iter().cloned().collect();
    let ids: Vec<usize> = visible_owned.iter().map(|r| r.index).collect();
    let table: El<App> = if visible_owned.is_empty() {
        ui::empty_state(
            cx,
            "intruder-results-none-shown",
            "No result matches",
            Some("Change the filter to see the other results."),
            None,
        )
    } else {
        col()
            .w_full()
            .grow(1.0)
            .h(0.0)
            .fade_scroll_y(cx, "intruder-results-scroll", ui::Surface::Island)
            .child(
                list(
                    "intruder-results-rows",
                    ids.len(),
                    move |i| format!("intruder-row-{}", ids.get(i).copied().unwrap_or_default()),
                    move |a, c, i| match visible_owned.get(i) {
                        Some(row_item) => result_row(a, c, row_item, &cols),
                        None => el(),
                    },
                )
                .w_full(),
            )
    };
    let table_panel = col()
        .key("intruder-results-table")
        .w_full()
        .h_full()
        .child(table_head("intruder-results-head", cx, &ink, &head))
        .child(table);

    let split = ui::split(
        "intruder-results-split",
        "Resize results and the selected result",
        &s.results_split,
        (width, app.below_toolbar(cx, Pane::Intruder)),
    )
    .axis(ui::Axis::Vertical);
    let inspector = inspector_view(app, cx, size, split.layout().second);
    out.child(
        col()
            .w_full()
            .grow(1.0)
            .h(0.0)
            .child(split.build(cx, table_panel, inspector, |s| {
                &mut s.intruder.results_split
            })),
    )
}
