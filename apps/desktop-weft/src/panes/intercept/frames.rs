//! The WebSockets sub-tab (`WebSocketsTab`): the newest captured WebSocket frames and SSE
//! events, read-only, from the workspace store.

use penta_core::{SseEventRecord, WebSocketFrameRecord};
use weft::kit::Tone;
use weft::{Cx, El, col, el, list};

use super::{W, bar, cell, data, empty, fit, hint, table_head, table_row};
use crate::App;
use crate::ui::{Size, Tokens, grid};

#[derive(Default)]
pub struct State {
    pub ws: Vec<WebSocketFrameRecord>,
    pub sse: Vec<SseEventRecord>,
    reading: bool,
    again: bool,
}

/// Read the frames again: one read at a time, one more queued behind it.
pub fn load(app: &mut App) {
    let Some(host) = app.host.clone() else { return };
    let s = &mut app.intercept.frames;
    if s.reading {
        s.again = true;
        return;
    }
    s.reading = true;
    app.spawn(host.captured_frames(), |app, _, result| {
        let s = &mut app.intercept.frames;
        s.reading = false;
        match result {
            Ok(frames) => {
                s.ws = frames.ws;
                s.sse = frames.sse;
            }
            Err(e) => app.toast(Tone::Danger, e),
        }
        if std::mem::take(&mut app.intercept.frames.again) {
            load(app);
        }
    });
}

fn ws_cols(ink: &grid::Ink) -> [(&'static str, W); 3] {
    [
        ("Direction", fit(ink, 0, "Direction")),
        ("Opcode", fit(ink, 1, "continuation")),
        ("WebSocket Payload", W::Share(1.0)),
    ]
}

fn sse_cols(ink: &grid::Ink) -> [(&'static str, W); 3] {
    [
        ("SSE Event", fit(ink, 0, "Direction")),
        ("ID", fit(ink, 1, "continuation")),
        ("Data", W::Share(1.0)),
    ]
}

fn frame_row(app: &App, cx: &Cx, i: usize) -> El<App> {
    let t = cx.theme();
    let ink = grid::Ink::of(t);
    let Some(f) = app.intercept.frames.ws.get(i) else {
        return el();
    };
    let key = |c: &str| format!("intercept-ws-{}-{c}", f.id);
    let [d, o, p] = ws_cols(&ink);
    table_row(
        format!("intercept-ws-{}", f.id),
        &ink,
        false,
        [
            cell(
                &ink,
                0,
                d.1,
                data(&ink, f.direction.clone(), ink.body).key(key("direction")),
            ),
            cell(
                &ink,
                1,
                o.1,
                data(&ink, f.opcode.clone(), ink.body).key(key("opcode")),
            ),
            cell(
                &ink,
                2,
                p.1,
                data(&ink, f.payload_preview.clone(), ink.body).key(key("payload")),
            ),
        ],
    )
}

fn sse_row(app: &App, cx: &Cx, i: usize) -> El<App> {
    let t = cx.theme();
    let ink = grid::Ink::of(t);
    let Some(ev) = app.intercept.frames.sse.get(i) else {
        return el();
    };
    let key = |c: &str| format!("intercept-sse-{}-{c}", ev.id);
    let [e, n, d] = sse_cols(&ink);
    table_row(
        format!("intercept-sse-{}", ev.id),
        &ink,
        false,
        [
            cell(
                &ink,
                0,
                e.1,
                data(&ink, ev.event_type.clone(), ink.body).key(key("type")),
            ),
            cell(
                &ink,
                1,
                n.1,
                data(&ink, ev.event_id.clone(), ink.body).key(key("id")),
            ),
            cell(
                &ink,
                2,
                d.1,
                data(&ink, ev.data_preview.clone(), ink.body).key(key("data")),
            ),
        ],
    )
}

pub fn view(app: &App, cx: &Cx, _size: Size) -> El<App> {
    let t = cx.theme();
    let ink = grid::Ink::of(t);
    let s = &app.intercept.frames;
    if s.ws.is_empty() && s.sse.is_empty() {
        return empty(
            "intercept-ws-empty",
            "No WebSocket or SSE frames captured",
            "Proxied WebSocket upgrades (RFC 6455) and text/event-stream responses decode here automatically.",
            cx,
        );
    }
    let mut body = col().key("intercept-ws-tables").w_full();
    if !s.ws.is_empty() {
        let ids: Vec<i64> = s.ws.iter().map(|f| f.id).collect();
        body = body
            .child(bar(
                "intercept-ws-bar",
                cx,
                hint("intercept-ws-hint", "Recent frames.", cx),
                None,
            ))
            .child(table_head("intercept-ws-head", cx, &ink, &ws_cols(&ink)))
            .child(
                list(
                    "intercept-ws-rows",
                    ids.len(),
                    move |i| ids.get(i).copied().unwrap_or_default(),
                    frame_row,
                )
                .w_full(),
            );
    }
    if !s.sse.is_empty() {
        let ids: Vec<i64> = s.sse.iter().map(|e| e.id).collect();
        if !s.ws.is_empty() {
            body = body.child(el().h(Tokens::of(t).block));
        }
        body = body
            .child(table_head("intercept-sse-head", cx, &ink, &sse_cols(&ink)))
            .child(
                list(
                    "intercept-sse-rows",
                    ids.len(),
                    move |i| ids.get(i).copied().unwrap_or_default(),
                    sse_row,
                )
                .w_full(),
            );
    }
    col()
        .key("intercept-ws")
        .w_full()
        .h_full()
        .scroll_y()
        .child(body)
}
