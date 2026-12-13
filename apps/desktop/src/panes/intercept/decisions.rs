//! The History sub-tab (`InterceptHistoryTab`): what happened to each held message this proxy
//! session, newest first, from the controller's decision history.

use penta_proxy::{InterceptDecision, InterceptOutcome, InterceptPhase};
use weft::{Align, Cx, El, col, el, list, row};

use super::{
    W, bar, cell, clock, data, empty, fit, hint, table_head, table_row, traffic_url, words,
};
use crate::App;
use crate::panes::Pane;
use crate::ui::{self, Kind, Size, grid, space, text as role};

fn outcome(o: InterceptOutcome) -> &'static str {
    match o {
        InterceptOutcome::Forwarded => "Forwarded",
        InterceptOutcome::Edited => "Edited",
        InterceptOutcome::Dropped => "Dropped",
        InterceptOutcome::ClientGone => "Client gone",
    }
}

/// `REASON_LABEL`; an unknown reason reads as it is.
fn reason(r: &str) -> &str {
    match r {
        "queue_full" => "queue full",
        "timeout" => "timed out",
        "intercept_off" => "intercept switched off",
        "intercept_disabled" => "phase switched off",
        "rules_changed" => "rules changed",
        "client_gone" => "client disconnected",
        other => other,
    }
}

fn clear(app: &mut App) {
    let Some(host) = app.host.clone() else { return };
    app.intercept.history.clear();
    app.spawn(host.clear_intercept_history(), |app, _, ()| {
        super::refresh(app)
    });
}

/// The columns for a pane of `size`: Phase leaves first, then Status. Decision and URL share
/// what the fixed columns leave, the URL most.
fn columns(ink: &grid::Ink, size: Size) -> Vec<(&'static str, &'static str, W)> {
    let mut out = vec![
        ("time", "Time", fit(ink, 0, "00:00:00")),
        ("outcome", "Decision", W::Share(0.5)),
    ];
    if size == Size::Wide {
        out.push(("phase", "Phase", fit(ink, 2, "response")));
    }
    out.push(("method", "Method", fit(ink, 3, "OPTIONS")));
    out.push(("url", "URL", W::Share(1.0)));
    if size != Size::Compact {
        out.push(("status", "Status", fit(ink, 5, "Status")));
    }
    out
}

fn decision_row(app: &App, cx: &Cx, i: usize) -> El<App> {
    let t = cx.theme();
    let c = &t.colors;
    let ink = grid::Ink::of(t);
    let size = app.pane_size(cx, Pane::Intercept);
    let Some(d): Option<&InterceptDecision> = app.intercept.history.get(i) else {
        return el();
    };
    let key = |col: &str| format!("intercept-decision-{i}-{col}");
    let cells = columns(&ink, size)
        .into_iter()
        .enumerate()
        .map(|(n, (col, _, w))| {
            let inner = match col {
                "time" => data(&ink, clock(d.timestamp_ms), c.text_muted).key(key("time")),
                "outcome" => {
                    let mut decision = row()
                        .w(0.0)
                        .grow(1.0)
                        .min_w(0.0)
                        .gap(space::XS)
                        .align(Align::Center)
                        .child(
                            role::label(t, outcome(d.outcome))
                                .color(c.text_body)
                                .key(key("outcome"))
                                .shrink(0.0),
                        );
                    if let Some(r) = &d.automatic_reason {
                        decision = decision.child(
                            words(&ink, format!("(auto: {})", reason(r)), c.text_muted)
                                .key(key("reason")),
                        );
                    }
                    decision
                }
                "phase" => words(
                    &ink,
                    match d.phase {
                        InterceptPhase::Request => "request",
                        InterceptPhase::Response => "response",
                    },
                    c.text_body,
                )
                .key(key("phase")),
                "method" => role::method(t, &d.method).key(key("method")),
                "url" => data(&ink, traffic_url(&d.host, &d.path), c.text_body).key(key("url")),
                _ => data(
                    &ink,
                    d.status_code.map(|s| s.to_string()).unwrap_or_default(),
                    c.text_body,
                )
                .key(key("status")),
            };
            cell(&ink, n, w, inner)
        })
        .collect::<Vec<_>>();
    table_row(format!("intercept-decision-{i}"), &ink, false, cells)
}

pub fn view(app: &App, cx: &Cx, size: Size) -> El<App> {
    let t = cx.theme();
    let ink = grid::Ink::of(t);
    let n = app.intercept.history.len();
    let top = bar(
        "intercept-history-bar",
        cx,
        hint(
            "intercept-history-hint",
            "Most recent first, for this proxy session.",
            cx,
        ),
        [
            ui::button(cx, "intercept-history-clear", "Clear", Kind::Quiet)
                .disabled(n == 0)
                .on_press(|s: &mut App, _| clear(s))
                .build(cx),
        ],
    );
    let pane = col()
        .key("intercept-history")
        .w_full()
        .h_full()
        .child(top)
        .child(ui::divider(t));
    if n == 0 {
        return pane.child(empty(
            "intercept-history-empty",
            "No decisions yet",
            "Forwarded, edited and dropped messages appear here.",
            cx,
        ));
    }
    let cols: Vec<(&str, W)> = columns(&ink, size)
        .into_iter()
        .map(|(_, title, w)| (title, w))
        .collect();
    let keys: Vec<String> = app
        .intercept
        .history
        .iter()
        .map(|d| format!("{}:{}", d.intercept_id, d.timestamp_ms))
        .collect();
    pane.child(table_head("intercept-history-head", cx, &ink, &cols))
        .child(
            col()
                .key("intercept-history-scroll")
                .w_full()
                .grow(1.0)
                .h(0.0)
                .scroll_y()
                .child(
                    list(
                        "intercept-history-rows",
                        n,
                        move |i| keys.get(i).cloned().unwrap_or_default(),
                        decision_row,
                    )
                    .w_full(),
                ),
        )
}
