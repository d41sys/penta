//! The Handled mode of Intercept's queue (`InterceptHistoryTab`): what happened to each held
//! message this proxy session, newest first, from the controller's decision history.

use penta_proxy::{InterceptDecision, InterceptOutcome, InterceptPhase};
use weft::kit::{ContextMenu, MenuOption, Tone};
use weft::{Align, Builtin, ContextEvent, Cx, El, col, el, list, row};

use super::table::{W, cell, data, empty, fit, head, row_of, words};
use super::traffic_url;
use crate::App;
use crate::panes::Pane;
use crate::ui::{self, FadeScroll, Size, grid, space, text as role};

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

/// Forget this session's decisions.
pub fn clear(app: &mut App) {
    let Some(host) = app.host.clone() else { return };
    app.intercept.history.clear();
    app.intercept.handled_at = None;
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
                "time" => data(
                    &ink,
                    ui::clock(i64::try_from(d.timestamp_ms).unwrap_or_default()),
                    c.text_muted,
                )
                .key(key("time")),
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
    let id = (d.intercept_id, d.timestamp_ms);
    let chosen = app.intercept.handled_at == Some(id);
    row_of(format!("intercept-decision-{i}"), &ink, chosen, cells)
        .on_press(move |s: &mut App| s.intercept.handled_at = Some(id))
        .on_context_menu_with(move |s: &mut App, _, ev: ContextEvent| {
            s.intercept.handled_at = Some(id);
            s.intercept.handled_menu.open_at(ev.at);
        })
}

/// The selected decision, found by its id and time (the list is read again newest first).
fn selected(history: &[InterceptDecision], at: Option<(u64, u64)>) -> Option<&InterceptDecision> {
    let (id, ms) = at?;
    history
        .iter()
        .find(|d| d.intercept_id == id && d.timestamp_ms == ms)
}

/// The row menu: a decision keeps only the method, host and path, so it offers what those
/// support: Copy URL (host and path, no scheme) and the host's scope.
fn menu_items(app: &App) -> Vec<MenuOption<App>> {
    let Some(d) = selected(&app.intercept.history, app.intercept.handled_at) else {
        return Vec::new();
    };
    let url = traffic_url(&d.host, &d.path);
    let mut items = vec![MenuOption::heading(url.clone())];
    if let Some(scope) = crate::panes::message::scope_option(app, &d.host) {
        items.push(MenuOption::separator());
        items.push(scope);
        items.push(MenuOption::separator());
    }
    items.push(MenuOption::new("Copy URL").icon(Builtin::Copy).on_press(
        move |s: &mut App, act| {
            act.copy(url.clone());
            s.toast(Tone::Neutral, "URL copied");
        },
    ));
    items
}

pub fn view(app: &App, cx: &Cx, size: Size) -> El<App> {
    let t = cx.theme();
    let ink = grid::Ink::of(t);
    let n = app.intercept.history.len();
    if n == 0 {
        return empty(
            "intercept-history-empty",
            "No decisions yet",
            "Forwarded, edited and dropped messages of this proxy session appear here, newest first.",
            cx,
            None,
        );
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
    let table = col()
        .key("intercept-history")
        .w_full()
        .h_full()
        .child(head("intercept-history-head", cx, &ink, &cols))
        .child(
            col()
                .w_full()
                .grow(1.0)
                .h(0.0)
                .fade_scroll_y(cx, "intercept-history-scroll", ui::Surface::Island)
                .child(
                    list(
                        "intercept-history-rows",
                        n,
                        move |i| keys.get(i).cloned().unwrap_or_default(),
                        decision_row,
                    )
                    .w_full(),
                ),
        );
    ui::part("intercept-handled")
        .title("Handled")
        .body([ContextMenu::new("intercept-history-menu", table)
            .items(menu_items(app))
            .bind(&app.intercept.handled_menu, |s: &mut App| {
                &mut s.intercept.handled_menu
            })
            .build(cx)])
        .build(cx.theme())
        .w_full()
        .h_full()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn decision(id: u64, at: u64) -> InterceptDecision {
        InterceptDecision {
            intercept_id: id,
            timestamp_ms: at,
            phase: InterceptPhase::Request,
            method: "GET".to_string(),
            host: "shop.example:80".to_string(),
            path: format!("/{id}"),
            status_code: None,
            outcome: InterceptOutcome::Forwarded,
            automatic_reason: None,
        }
    }

    #[test]
    fn the_selection_follows_its_decision_when_newer_ones_arrive() {
        let before = [decision(2, 20), decision(1, 10)];
        let at = Some((1, 10));
        assert_eq!(selected(&before, at).map(|d| d.path.as_str()), Some("/1"));
        let after = [decision(3, 30), decision(2, 20), decision(1, 10)];
        assert_eq!(selected(&after, at).map(|d| d.path.as_str()), Some("/1"));
        assert!(selected(&after, Some((1, 11))).is_none());
        assert!(selected(&[], at).is_none());
    }
}
