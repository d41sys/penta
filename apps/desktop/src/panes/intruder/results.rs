//! Results & Execution sub-tab of Intruder: live progress bar, Start/Pause/Resume/Cancel
//! execution wired to `penta_proxy::run_intruder_attack`, sortable/filterable results grid,
//! and selected row request/response inspector.

use std::sync::Arc;

use penta_proxy::{AttackControl, IntruderRow};
use weft::kit::{Banner, CodeEditor, ProgressBar, Tone};
use weft::{Align, Cx, El, col, el, list, row, wrap_row};

use super::host::ControlAction;
use super::{
    AttackStatus, ResultSortKey, Tab, W, cell, control_w, data, filter_and_sort_rows, fit,
    row_flagged, table_head, table_row, words,
};
use crate::App;
use crate::theme;
use crate::ui::{self, Item, Size, Tokens, grid, space, text as role, text_w};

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

fn result_cols(ink: &grid::Ink, size: Size) -> Vec<(&'static str, W)> {
    if size == Size::Compact {
        return vec![
            ("#", fit(ink, 0, "base")),
            ("Payload", W::Share(1.0)),
            ("Status", fit(ink, 2, "Status")),
            ("Grep", fit(ink, 3, "match")),
        ];
    }
    vec![
        ("#", fit(ink, 0, "base")),
        ("Payload", W::Share(1.2)),
        ("Status", fit(ink, 2, "Status")),
        ("Length", fit(ink, 3, "999999")),
        ("Duration", fit(ink, 4, "Duration")),
        ("Grep Match", W::Share(0.8)),
        ("Error", W::Share(1.0)),
    ]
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

fn result_row(app: &App, cx: &Cx, row_data: &IntruderRow, size: Size) -> El<App> {
    let t = cx.theme();
    let ink = grid::Ink::of(t);
    let idx = row_data.index;
    let selected = app.intruder.selected_row == Some(idx);
    let cols = result_cols(&ink, size);
    let num_str = if idx == 0 {
        "base".to_string()
    } else {
        idx.to_string()
    };
    let payload_str = if idx == 0 {
        "(baseline)".to_string()
    } else {
        row_data.payloads.join(", ")
    };
    let status_str = row_data
        .status_code
        .map_or_else(|| "ERR".to_string(), |c| c.to_string());
    let status_color = theme::status_color(t, row_data.status_code);
    let grep_str = grep_summary(row_data, &app.intruder.result_grep.match_terms);
    let grep_color = if row_flagged(row_data) {
        t.colors.warning
    } else {
        ink.muted
    };
    let err_str = row_data.error.as_deref().unwrap_or("—").to_string();
    let err_color = if row_data.error.is_some() {
        t.colors.danger
    } else {
        ink.muted
    };

    let cells = if size == Size::Compact {
        vec![
            cell(&ink, 0, cols[0].1, data(&ink, num_str, ink.muted)),
            cell(&ink, 1, cols[1].1, data(&ink, payload_str, ink.strong)),
            cell(&ink, 2, cols[2].1, data(&ink, status_str, status_color)),
            cell(&ink, 3, cols[3].1, words(&ink, grep_str, grep_color)),
        ]
    } else {
        vec![
            cell(&ink, 0, cols[0].1, data(&ink, num_str, ink.muted)),
            cell(&ink, 1, cols[1].1, data(&ink, payload_str, ink.strong)),
            cell(&ink, 2, cols[2].1, data(&ink, status_str, status_color)),
            cell(
                &ink,
                3,
                cols[3].1,
                data(&ink, row_data.response_bytes.to_string(), ink.body),
            ),
            cell(
                &ink,
                4,
                cols[4].1,
                data(&ink, format!("{} ms", row_data.duration_ms), ink.muted),
            ),
            cell(&ink, 5, cols[5].1, words(&ink, grep_str, grep_color)),
            cell(&ink, 6, cols[6].1, words(&ink, err_str, err_color)),
        ]
    };

    table_row(format!("intruder-row-{idx}"), &ink, selected, cells)
        .on_press(move |s: &mut App| select_row(s, idx))
}

fn inspector_view(app: &App, cx: &Cx, size: Size) -> El<App> {
    let t = cx.theme();
    let tk = Tokens::of(t);
    let s = &app.intruder;
    let Some(row_idx) = s.selected_row else {
        return ui::empty_state(
            cx,
            "intruder-inspector-empty",
            "No result selected",
            Some("Select a row above to inspect its raw HTTP request and response."),
            None,
        );
    };
    let selected_row = s.rows.iter().find(|r| r.index == row_idx);

    if let Some(err) = &s.detail_error {
        return col()
            .w_full()
            .grow(1.0)
            .pad(tk.inset)
            .child(Banner::callout("intruder-detail-err", Tone::Danger, err.clone()).build(cx));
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
            .child(role::data_muted(t, row_item.url.clone()).tooltip(row_item.url.clone()));
    }

    let (req_text, resp_text) = match &s.selected_detail {
        Some(d) => (d.request_text.clone(), d.response_text.clone()),
        None => (
            "Loading request…".to_string(),
            "Loading response…".to_string(),
        ),
    };

    let req_panel = col()
        .w_full()
        .grow(1.0)
        .h(0.0)
        .child(ui::section_header(cx, "intruder-req-head", "Request", []))
        .child(ui::code_editor(
            cx,
            &format!("intruder-req-editor-{row_idx}"),
            CodeEditor::new(
                format!("intruder-req-code-{row_idx}"),
                "Intruder request",
                req_text,
            )
            .language("http")
            .read_only(true),
        ));

    let resp_panel = col()
        .w_full()
        .grow(1.0)
        .h(0.0)
        .child(ui::section_header(cx, "intruder-resp-head", "Response", []))
        .child(ui::code_editor(
            cx,
            &format!("intruder-resp-editor-{row_idx}"),
            CodeEditor::new(
                format!("intruder-resp-code-{row_idx}"),
                "Intruder response",
                resp_text,
            )
            .language("http")
            .read_only(true),
        ));

    let split = if size == Size::Compact {
        col()
            .w_full()
            .grow(1.0)
            .h(0.0)
            .child(req_panel)
            .child(ui::divider(t))
            .child(resp_panel)
    } else {
        row()
            .w_full()
            .grow(1.0)
            .h(0.0)
            .child(col().w(0.0).grow(1.0).h_full().child(req_panel))
            .child(ui::vdivider(t))
            .child(col().w(0.0).grow(1.0).h_full().child(resp_panel))
    };

    let mut out = col().key("intruder-inspector").w_full().grow(1.0).h(0.0);

    if let Some(row_item) = selected_row
        && !row_item.extracts.is_empty()
    {
        let mut ext_strip = wrap_row()
            .w_full()
            .shrink(0.0)
            .pad_xy(tk.inset, space::XS)
            .gap(space::XS)
            .align(Align::Center);
        for (idx, val) in row_item.extracts.iter().enumerate() {
            if val.is_empty() {
                continue;
            }
            let col_name = s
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
            ext_strip = ext_strip.child(ui::tag(cx, format!("{col_name}: {val}"), Tone::Neutral));
        }
        out = out.child(ext_strip).child(ui::divider(t));
    }

    out.child(split)
}

pub fn view(app: &App, cx: &Cx, size: Size, width: f32) -> El<App> {
    let t = cx.theme();
    let tk = Tokens::of(t);
    let ink = grid::Ink::of(t);
    let s = &app.intruder;

    let (sent, planned, frac) = run_progress(s);
    let progress_text = format!("{sent} / {planned}");
    let status_tone = match s.status {
        Some(AttackStatus::Running) => Tone::Accent,
        Some(AttackStatus::Paused) => Tone::Warning,
        Some(AttackStatus::Stopped) => Tone::Danger,
        Some(AttackStatus::Finished) => Tone::Success,
        None => Tone::Neutral,
    };
    let progress_bar = row()
        .key("intruder-progress-row")
        .w_full()
        .shrink(0.0)
        .pad_xy(tk.inset, space::SM)
        .gap(tk.gap)
        .align(Align::Center)
        .child(
            ProgressBar::new("intruder-progress", "Attack progress")
                .value(Some(frac))
                .value_text(progress_text.clone())
                .tone(status_tone)
                .build(cx)
                .w(0.0)
                .grow(1.0),
        )
        .child(ui::tag(cx, progress_text, status_tone));

    let sort_options = ["#", "Payload", "Status", "Length", "Duration"];
    let sort_idx = match s.sort_key {
        ResultSortKey::Index => 0,
        ResultSortKey::Payload => 1,
        ResultSortKey::Status => 2,
        ResultSortKey::Length => 3,
        ResultSortKey::Duration => 4,
    };
    let sort_select = ui::select("intruder-sort", "Sort")
        .options(sort_options)
        .selected(Some(sort_idx))
        .open(s.sort_open)
        .on_open(|app: &mut App, open| app.intruder.sort_open = open)
        .on_choose(|app: &mut App, i| {
            let next = match i {
                1 => ResultSortKey::Payload,
                2 => ResultSortKey::Status,
                3 => ResultSortKey::Length,
                4 => ResultSortKey::Duration,
                _ => ResultSortKey::Index,
            };
            if app.intruder.sort_key == next {
                app.intruder.sort_desc = !app.intruder.sort_desc;
            } else {
                app.intruder.sort_key = next;
                app.intruder.sort_desc = false;
            }
        })
        .build(cx);

    let visible = filter_and_sort_rows(
        &s.rows,
        &s.filter_text,
        s.flagged_only,
        s.sort_key,
        s.sort_desc,
    );
    let count_str = format!("{} / {}", visible.len(), s.rows.len());
    let flagged_chip = ui::chip_toggle(cx, "intruder-flagged-only", "Flagged", s.flagged_only)
        .on_change(|app: &mut App, _, on| app.intruder.flagged_only = on)
        .build(cx);
    let flagged_w = control_w(t, "Flagged", false);
    let sort_w = 110.0;
    let count_w = text_w(tk.text.label.size, &count_str) + space::SM;
    let filter_w =
        (width - 2.0 * tk.inset - flagged_w - sort_w - count_w - 3.0 * tk.gap).clamp(120.0, 280.0);
    let filter_field = ui::field(
        cx,
        "intruder-filter",
        "Filter results",
        s.filter_text.clone(),
    )
    .placeholder("Filter payload, status, error…")
    .on_change(|app: &mut App, _, v| app.intruder.filter_text = v)
    .build(cx)
    .w(filter_w);

    let filter_bar = ui::toolbar("intruder-results-bar", width)
        .start(Item::new(filter_field, filter_w))
        .start(Item::new(flagged_chip, flagged_w))
        .end(Item::new(sort_select, sort_w))
        .end(Item::new(role::data_muted(t, count_str), count_w))
        .build(app, cx);

    let out = col()
        .key("intruder-results")
        .w_full()
        .grow(1.0)
        .h(0.0)
        .child(progress_bar)
        .child(ui::divider(t));

    if s.rows.is_empty() && !s.is_running() {
        return out.child(ui::empty_state(
            cx,
            "intruder-results-empty",
            "No attack results yet",
            Some("Configure positions and payloads, then press Start to run the Intruder attack."),
            None,
        ));
    }

    let cols = result_cols(&ink, size);
    let visible_owned: Vec<IntruderRow> = visible.into_iter().cloned().collect();
    let ids: Vec<usize> = visible_owned.iter().map(|r| r.index).collect();
    let table_panel = col()
        .key("intruder-results-table")
        .w_full()
        .grow(0.55)
        .h(0.0)
        .child(filter_bar)
        .child(ui::divider(t))
        .child(table_head("intruder-results-head", cx, &ink, &cols))
        .child(
            col()
                .key("intruder-results-scroll")
                .w_full()
                .grow(1.0)
                .h(0.0)
                .scroll_y()
                .child(
                    list(
                        "intruder-results-rows",
                        ids.len(),
                        move |i| {
                            format!("intruder-row-{}", ids.get(i).copied().unwrap_or_default())
                        },
                        move |a, c, i| match visible_owned.get(i) {
                            Some(row_item) => result_row(a, c, row_item, size),
                            None => el(),
                        },
                    )
                    .w_full(),
                ),
        );

    out.child(table_panel).child(ui::divider(t)).child(
        col()
            .w_full()
            .grow(0.45)
            .h(0.0)
            .child(inspector_view(app, cx, size)),
    )
}
