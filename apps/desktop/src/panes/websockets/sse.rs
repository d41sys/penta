//! Server-sent events (the WebSockets pane's SSE mode): the newest events the proxy recorded,
//! searched by type, id or data.

use penta_core::SseEventRecord;
use weft::kit::Tone;
use weft::{Cx, El, col, el, list};

use super::format_clock;
use crate::App;
use crate::panes::intercept::table::{W, cell, data, empty, fit, head, row_of};
use crate::ui::{self, FadeScroll, Size, grid};

#[derive(Default)]
pub struct State {
    events: Vec<SseEventRecord>,
    /// A read has come back since the pane opened.
    read: bool,
    reading: bool,
    again: bool,
}

/// Read the events again: one read at a time, one more queued behind it.
pub fn load(app: &mut App) {
    let Some(host) = app.host.clone() else { return };
    let s = &mut app.websockets.sse;
    if s.reading {
        s.again = true;
        return;
    }
    s.reading = true;
    app.spawn(host.sse_events(), |app, _, result| {
        let s = &mut app.websockets.sse;
        s.reading = false;
        s.read = true;
        match result {
            Ok(events) => s.events = events,
            Err(e) => app.toast(Tone::Danger, e),
        }
        if std::mem::take(&mut app.websockets.sse.again) {
            load(app);
        }
    });
}

fn cols(ink: &grid::Ink, size: Size) -> Vec<(&'static str, W)> {
    let mut out = Vec::new();
    if size != Size::Compact {
        out.push(("Time", fit(ink, 0, "00:00:00.000")));
    }
    let n = out.len();
    out.push(("Event", fit(ink, n, "message-type")));
    out.push(("Id", fit(ink, n + 1, "event-id-00")));
    out.push(("Data", W::Share(1.0)));
    out
}

fn shown(app: &App) -> Vec<usize> {
    let q = app.websockets.search.trim().to_lowercase();
    app.websockets
        .sse
        .events
        .iter()
        .enumerate()
        .filter(|(_, ev)| {
            q.is_empty()
                || [&ev.event_type, &ev.event_id, &ev.data_preview]
                    .iter()
                    .any(|s| s.to_lowercase().contains(&q))
        })
        .map(|(i, _)| i)
        .collect()
}

fn sse_row(app: &App, cx: &Cx, i: usize, size: Size) -> El<App> {
    let ink = grid::Ink::of(cx.theme());
    let Some(ev) = app.websockets.sse.events.get(i) else {
        return el();
    };
    let key = |c: &str| format!("intercept-sse-{}-{c}", ev.id);
    let cells = cols(&ink, size)
        .into_iter()
        .enumerate()
        .map(|(at, (title, w))| {
            let inner = match title {
                "Time" => data(&ink, format_clock(ev.timestamp_ms), ink.muted),
                "Event" => data(&ink, ev.event_type.clone(), ink.body).key(key("type")),
                "Id" => data(&ink, ev.event_id.clone(), ink.body).key(key("id")),
                _ => data(&ink, ev.data_preview.clone(), ink.body).key(key("data")),
            };
            cell(&ink, at, w, inner)
        })
        .collect::<Vec<_>>();
    row_of(format!("intercept-sse-{}", ev.id), &ink, false, cells)
}

pub fn view(app: &App, cx: &Cx, size: Size) -> El<App> {
    let ink = grid::Ink::of(cx.theme());
    let s = &app.websockets.sse;
    if s.events.is_empty() {
        if s.reading && !s.read {
            return empty(
                "intercept-sse-loading",
                "Loading events",
                "Reading the server-sent events the proxy recorded.",
                cx,
                None,
            );
        }
        return empty(
            "intercept-sse-empty",
            "No server-sent events yet",
            "Responses of type text/event-stream through the proxy are recorded here, event by event.",
            cx,
            None,
        );
    }
    let rows = shown(app);
    if rows.is_empty() {
        return empty(
            "intercept-sse-none",
            "No event matches the search",
            "Clear the search to see every event.",
            cx,
            None,
        );
    }
    let keys: Vec<i64> = rows
        .iter()
        .filter_map(|&i| s.events.get(i).map(|e| e.id))
        .collect();
    col()
        .key("intercept-sse")
        .w_full()
        .h_full()
        .child(head("intercept-sse-head", cx, &ink, &cols(&ink, size)))
        .child(
            col()
                .w_full()
                .grow(1.0)
                .h(0.0)
                .fade_scroll_y(cx, "intercept-sse-scroll", ui::Surface::Island)
                .child(
                    list(
                        "intercept-sse-rows",
                        rows.len(),
                        move |i| keys.get(i).copied().unwrap_or_default(),
                        move |a, c, i| match rows.get(i) {
                            Some(&at) => sse_row(a, c, at, size),
                            None => el(),
                        },
                    )
                    .w_full(),
                ),
        )
}
