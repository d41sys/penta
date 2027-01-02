//! Resend, the WS Repeater in the WebSockets detail: connect and disconnect via
//! `proxy::open_ws_repeater` stored in `host.ws_sessions`, edit the handshake headers,
//! compose frames (Text, Binary, Ping, Pong), and read the frames of the session, each one
//! shown in the tables when pressed.

use std::sync::Arc;

use domain::WebSocketFrameRecord;
use proxy::WsOpcode;
use weft::kit::Tone;
use weft::{Align, Cx, El, col, el, list, row};

use super::history::{self, DetailView};
use super::host::{WsPayload, WsRepeaterOpened};
use super::{
    PayloadViewMode, decode_hex, direction_arrow, direction_label, format_bytes, format_clock,
    format_frame_preview, format_header_lines, hex_error, hex_to_text, parse_header_lines,
    spaced_hex, text_to_hex,
};
use crate::App;
use crate::panes::Pane;
use crate::panes::intercept::table::{W, cell, data, empty, fit, head, note, num, row_of};
use ui::{self, FadeScroll, Kind, Size, Tokens, form, grid, text as role, text_w};

const COMPOSER_OPCODES: &[(WsOpcode, &str)] = &[
    (WsOpcode::Text, "Text"),
    (WsOpcode::Binary, "Binary"),
    (WsOpcode::Ping, "Ping"),
    (WsOpcode::Pong, "Pong"),
];

pub struct State {
    pub url: String,
    pub headers: String,
    pub source_connection_id: Option<i64>,
    pub session: Option<WsRepeaterOpened>,
    pub connected: bool,
    pub busy: bool,
    pub opcode: WsOpcode,
    pub opcode_open: bool,
    pub payload_mode: PayloadViewMode,
    pub payload_mode_open: bool,
    pub message: String,
    pub frames: Vec<WebSocketFrameRecord>,
    /// The composer's share beside (or over) the session's frames, as last dragged.
    split: ui::SplitState,
    reading: bool,
    again: bool,
}

impl Default for State {
    fn default() -> Self {
        Self {
            url: String::new(),
            headers: String::new(),
            source_connection_id: None,
            session: None,
            connected: false,
            busy: false,
            opcode: WsOpcode::Text,
            opcode_open: false,
            payload_mode: PayloadViewMode::Text,
            payload_mode_open: false,
            message: String::new(),
            frames: Vec::new(),
            split: ui::SplitState::default(),
            reading: false,
            again: false,
        }
    }
}

/// What the composer takes from a recorded frame to replay it: the opcode the composer can
/// send (a ping stays a ping, a binary frame stays binary), and the payload as text when it
/// is UTF-8, else as hex.
pub fn composer_seed(opcode: &str, payload: &WsPayload) -> (WsOpcode, PayloadViewMode, String) {
    let op = match opcode {
        "ping" => WsOpcode::Ping,
        "pong" => WsOpcode::Pong,
        "binary" => WsOpcode::Binary,
        _ if payload.text.is_none() => WsOpcode::Binary,
        _ => WsOpcode::Text,
    };
    match &payload.text {
        Some(text) if op != WsOpcode::Binary => (op, PayloadViewMode::Text, text.clone()),
        _ => (op, PayloadViewMode::Hex, spaced_hex(&payload.hex)),
    }
}

/// Fill the Repeater from recorded connection `connection_id`, and its composer from `frame`
/// (opcode and payload) when one is given.
pub fn seed_from_connection(
    app: &mut App,
    connection_id: i64,
    frame: Option<(String, Arc<WsPayload>)>,
) {
    let Some(host) = app.host.clone() else { return };
    app.spawn(
        host.ws_repeater_template(connection_id),
        move |app, _, res| match res {
            Ok(tpl) => {
                let s = &mut app.websockets.repeater;
                s.url = tpl.url;
                s.headers = format_header_lines(&tpl.headers);
                s.source_connection_id = Some(tpl.source_connection_id);
                if let Some((opcode, payload)) = frame {
                    (s.opcode, s.payload_mode, s.message) = composer_seed(&opcode, &payload);
                }
                app.websockets.history.view = DetailView::Resend;
                app.websockets.history.open = true;
            }
            Err(e) => app.toast(Tone::Danger, e),
        },
    );
}

pub fn refresh_frames(app: &mut App) {
    let Some(host) = app.host.clone() else { return };
    let Some(conn_id) = app
        .websockets
        .repeater
        .session
        .as_ref()
        .map(|s| s.connection_id)
    else {
        return;
    };
    let s = &mut app.websockets.repeater;
    if s.reading {
        s.again = true;
        return;
    }
    s.reading = true;
    let frames_fut = host.ws_connection_frames(conn_id);
    let open_fut = host.ws_repeater_is_open(conn_id);
    app.spawn(
        async move { (frames_fut.await, open_fut.await) },
        move |app, _, (frames_res, is_open)| {
            app.websockets.repeater.reading = false;
            if app
                .websockets
                .repeater
                .session
                .as_ref()
                .is_some_and(|s| s.connection_id == conn_id)
            {
                app.websockets.repeater.connected = is_open;
                match frames_res {
                    Ok(frames) => app.websockets.repeater.frames = frames,
                    Err(e) => {
                        app.toast(Tone::Danger, e);
                        app.read_failed();
                    }
                }
            }
            if std::mem::take(&mut app.websockets.repeater.again) {
                refresh_frames(app);
            }
        },
    );
}

fn connect(app: &mut App) {
    let Some(host) = app.host.clone() else { return };
    let s = &mut app.websockets.repeater;
    if s.busy {
        return;
    }
    let url = s.url.trim().to_string();
    if url.is_empty() {
        app.toast(Tone::Warning, app.text("websockets.rep.need_url"));
        return;
    }
    let headers = match parse_header_lines(&s.headers) {
        Ok(h) => h,
        Err(e) => {
            app.toast(Tone::Danger, e);
            return;
        }
    };
    let source_id = s.source_connection_id;
    let prev_id = s
        .session
        .as_ref()
        .filter(|_| s.connected)
        .map(|x| x.connection_id);
    s.busy = true;
    app.spawn(
        host.open_ws_repeater_session(url, headers, source_id, prev_id),
        |app, _, res| {
            app.websockets.repeater.busy = false;
            match res {
                Ok(opened) => {
                    let conn_id = opened.connection_id;
                    let status = opened.handshake_status;
                    app.websockets.repeater.session = Some(opened);
                    app.websockets.repeater.connected = true;
                    app.websockets.repeater.frames.clear();
                    app.toast(
                        Tone::Success,
                        app.format(
                            "websockets.rep.connected",
                            &[("id", &conn_id), ("status", &status)],
                        ),
                    );
                    refresh_frames(app);
                }
                Err(e) => app.toast(Tone::Danger, e),
            }
        },
    );
}

fn disconnect(app: &mut App) {
    let Some(host) = app.host.clone() else { return };
    let Some(conn_id) = app
        .websockets
        .repeater
        .session
        .as_ref()
        .map(|s| s.connection_id)
    else {
        return;
    };
    app.spawn(
        host.close_ws_repeater_session(conn_id),
        move |app, _, ()| {
            if app
                .websockets
                .repeater
                .session
                .as_ref()
                .is_some_and(|s| s.connection_id == conn_id)
            {
                app.websockets.repeater.connected = false;
            }
            app.toast(
                Tone::Neutral,
                app.format("websockets.rep.closed_toast", &[("id", &conn_id)]),
            );
            refresh_frames(app);
        },
    );
}

/// The scope no longer allows connection `conn_id`, and it was closed for `reason`.
pub(crate) fn closed_by_scope(app: &mut App, conn_id: i64, reason: &str) {
    app.toast(
        Tone::Warning,
        app.format(
            "websockets.rep.closed_by_scope",
            &[("id", &conn_id), ("reason", &reason)],
        ),
    );
    refresh_frames(app);
}

fn send_frame(app: &mut App) {
    let Some(host) = app.host.clone() else { return };
    let s = &app.websockets.repeater;
    let Some(conn_id) = s.session.as_ref().map(|x| x.connection_id) else {
        app.toast(Tone::Warning, app.text("websockets.rep.need_session"));
        return;
    };
    let opcode = s.opcode;
    let bytes = match s.payload_mode {
        PayloadViewMode::Text => s.message.as_bytes().to_vec(),
        PayloadViewMode::Hex => match decode_hex(&s.message) {
            Ok(b) => b,
            Err(e) => {
                app.toast(Tone::Danger, e);
                return;
            }
        },
    };
    app.spawn(
        host.send_ws_repeater_frame(conn_id, opcode, bytes),
        |app, _, res| {
            if let Err(e) = res {
                app.toast(Tone::Danger, e);
            }
            refresh_frames(app);
        },
    );
}

fn switch_composer_mode(app: &mut App, next: PayloadViewMode) {
    let s = &mut app.websockets.repeater;
    if s.payload_mode == next {
        return;
    }
    match next {
        PayloadViewMode::Hex => {
            s.message = spaced_hex(&text_to_hex(&s.message));
            s.payload_mode = PayloadViewMode::Hex;
        }
        PayloadViewMode::Text => {
            if let Some(text) = hex_to_text(&s.message) {
                s.message = text;
                s.payload_mode = PayloadViewMode::Text;
            } else {
                app.toast(Tone::Warning, app.text("websockets.rep.not_utf8"));
            }
        }
    }
}

fn log_cols<'a>(cx: &'a Cx, ink: &grid::Ink, size: Size) -> Vec<(&'a str, W)> {
    let dir = cx.text("websockets.col.dir");
    let kind = cx.text("ui.type");
    let mut out = vec![(dir, fit(ink, 0, dir)), (kind, fit(ink, 1, "binary"))];
    if size != Size::Compact {
        out.push((cx.text("websockets.col.length"), fit(ink, 2, "999.9 KB")));
        out.push((cx.text("ui.time"), fit(ink, 3, "00:00:00.000")));
    }
    out.push(("Payload", W::Share(1.0)));
    out
}

fn log_row(app: &App, cx: &Cx, i: usize, size: Size) -> El<App> {
    let t = cx.theme();
    let ink = grid::Ink::of(t);
    let s = &app.websockets.repeater;
    let (Some(f), Some(conn_id)) = (s.frames.get(i), s.session.as_ref().map(|x| x.connection_id))
    else {
        return el();
    };
    let id = f.id;
    let cols = log_cols(cx, &ink, size);
    let dir_el = data(&ink, direction_arrow(&f.direction), ink.strong)
        .tooltip(direction_label(&f.direction));
    let preview = format_frame_preview(&f.payload_preview, 100);
    let cells = if size == Size::Compact {
        vec![
            cell(&ink, 0, cols[0].1, dir_el),
            cell(&ink, 1, cols[1].1, data(&ink, f.opcode.clone(), ink.body)),
            cell(&ink, 2, cols[2].1, data(&ink, preview, ink.body)),
        ]
    } else {
        vec![
            cell(&ink, 0, cols[0].1, dir_el),
            cell(&ink, 1, cols[1].1, data(&ink, f.opcode.clone(), ink.body)),
            cell(
                &ink,
                2,
                cols[2].1,
                num(&ink, format_bytes(f.payload_len), ink.muted),
            ),
            cell(
                &ink,
                3,
                cols[3].1,
                data(&ink, format_clock(f.timestamp_ms), ink.muted),
            ),
            cell(&ink, 4, cols[4].1, data(&ink, preview, ink.body)),
        ]
    };
    row_of(format!("websockets-rep-frame-{id}"), &ink, false, cells)
        .on_press(move |s: &mut App| history::show_frame(s, conn_id, id))
        .tooltip(cx.text("websockets.rep.show_frame"))
}

/// The least composer width the opcode segments fit in.
const OPCODES_W: f32 = 400.0;

/// The composer width that keeps the opcode and the encoding on one line.
const COMPOSER_ONE_LINE: f32 = 420.0;

fn composer_panel(app: &App, cx: &Cx, size: Size, room: f32) -> El<App> {
    let t = cx.theme();
    let tk = Tokens::of(t);
    let s = &app.websockets.repeater;
    let header_err = parse_header_lines(&s.headers).err();
    let hex_err = if s.payload_mode == PayloadViewMode::Hex {
        hex_error(&s.message)
    } else {
        None
    };

    let op_idx = COMPOSER_OPCODES
        .iter()
        .position(|(o, _)| *o == s.opcode)
        .unwrap_or(0);
    let opcode_seg = ui::segmented(
        "websockets-rep-opcode",
        cx.text("websockets.rep.opcode"),
        COMPOSER_OPCODES.iter().map(|&(op, l)| match op {
            WsOpcode::Text => cx.text("websockets.text"),
            WsOpcode::Binary => cx.text("websockets.binary"),
            _ => l,
        }),
    )
    .selected(Some(op_idx))
    .on_select(|app: &mut App, _, i| {
        app.websockets.repeater.opcode_open = false;
        if let Some((op, _)) = COMPOSER_OPCODES.get(i) {
            app.websockets.repeater.opcode = *op;
        }
    })
    .fold(
        // Its five words do not fit beside "Type" in a narrow composer.
        if room < OPCODES_W {
            Size::Compact
        } else {
            size
        },
        s.opcode_open,
        |app: &mut App, open| {
            app.websockets.repeater.opcode_open = open;
        },
    )
    .build(cx);

    let mode_idx = usize::from(s.payload_mode == PayloadViewMode::Hex);
    let mode_seg = ui::segmented(
        "websockets-rep-mode",
        cx.text("websockets.rep.encoding_label"),
        [cx.text("websockets.text"), "Hex"],
    )
    .selected(Some(mode_idx))
    .on_select(|app: &mut App, _, i| {
        app.websockets.repeater.payload_mode_open = false;
        switch_composer_mode(
            app,
            if i == 1 {
                PayloadViewMode::Hex
            } else {
                PayloadViewMode::Text
            },
        );
    })
    .fold(size, s.payload_mode_open, |app: &mut App, open| {
        app.websockets.repeater.payload_mode_open = open;
    })
    .build(cx);

    let headers_label = match s.source_connection_id {
        Some(id) => cx.format("websockets.rep.headers_from", &[("id", &id)]),
        None => cx.text("websockets.rep.headers").to_string(),
    };

    let mut out = col().w_full().pad_xy(tk.inset, tk.block).gap(tk.block);
    let labelled = |words: &str, control: El<App>| {
        row()
            .gap(tk.gap)
            .align(Align::Center)
            .child(ui::text::label(t, words.to_string()).color(t.colors.text_muted))
            .child(control)
    };
    let opcode_seg = labelled(cx.text("ui.type"), opcode_seg);
    let mode_seg = labelled(cx.text("websockets.rep.encoding"), mode_seg);
    out = out
        .child(if size != Size::Compact && room < COMPOSER_ONE_LINE {
            col()
                .w_full()
                .gap(tk.gap)
                .align(Align::Start)
                .child(opcode_seg)
                .child(mode_seg)
        } else {
            row()
                .w_full()
                .gap(tk.gap)
                .align(Align::Center)
                .child(opcode_seg)
                .child(mode_seg)
        })
        .child(form::field(
            cx,
            "websockets-rep-payload-field",
            cx.text("websockets.rep.payload"),
            ui::text_area(
                "websockets-rep-payload",
                cx.text("websockets.rep.payload"),
                s.message.clone(),
            )
            .placeholder(if s.payload_mode == PayloadViewMode::Hex {
                "48 65 6c 6c 6f"
            } else {
                "{\"type\":\"ping\"}"
            })
            .min_height(tk.control_h * 4.0)
            .on_change(|app: &mut App, _, v| app.websockets.repeater.message = v)
            .build(cx),
        ));
    if let Some(err) = &hex_err {
        out = out.child(note(
            cx,
            "websockets-rep-hex-err",
            err.clone(),
            t.colors.danger,
        ));
    }
    out = out.child(form::field(
        cx,
        "websockets-rep-headers-field",
        &headers_label,
        ui::text_area(
            "websockets-rep-headers",
            cx.text("websockets.rep.headers"),
            s.headers.clone(),
        )
        .placeholder("Origin: https://app.example\nCookie: sid=...")
        .min_height(tk.control_h * 3.0)
        .on_change(|app: &mut App, _, v| app.websockets.repeater.headers = v)
        .build(cx),
    ));
    if let Some(err) = header_err {
        out = out.child(note(cx, "websockets-rep-hdr-err", err, t.colors.danger));
    }
    out = out.child(
        row().w_full().align(Align::Center).child(
            ui::button(
                cx,
                "websockets-rep-send",
                cx.text("websockets.rep.send"),
                Kind::Primary,
            )
            .disabled(!s.connected || hex_err.is_some())
            .on_press(|app: &mut App, _| send_frame(app))
            .build(cx)
            .tooltip(cx.text(if s.connected {
                "websockets.rep.send_tip"
            } else {
                "websockets.rep.connect_first"
            })),
        ),
    );
    col()
        .key("websockets-rep-composer-box")
        .w_full()
        .h_full()
        .fade_scroll_y(cx, "websockets-rep-composer", ui::Surface::Island)
        .child(out)
}

fn log_panel(app: &App, cx: &Cx, size: Size) -> El<App> {
    let t = cx.theme();
    let ink = grid::Ink::of(t);
    let s = &app.websockets.repeater;
    if s.frames.is_empty() {
        return empty(
            "websockets-rep-log-empty",
            cx.text("websockets.rep.log_empty"),
            cx.text("websockets.rep.log_empty_body"),
            cx,
            None,
        );
    }
    let ids: Vec<i64> = s.frames.iter().map(|f| f.id).collect();
    col()
        .key("websockets-rep-log-table")
        .w_full()
        .h_full()
        .child(head(
            "websockets-rep-table-head",
            &ink,
            &log_cols(cx, &ink, size),
            (size != Size::Compact).then_some(2),
        ))
        .child(
            col()
                .w_full()
                .grow(1.0)
                .h(0.0)
                .fade_scroll_y(cx, "websockets-rep-log-scroll", ui::Surface::Island)
                .child(
                    list(
                        "websockets-rep-rows",
                        ids.len(),
                        move |i| ids.get(i).copied().unwrap_or_default(),
                        move |a, c, i| log_row(a, c, i, size),
                    )
                    .w_full(),
                ),
        )
}

/// Resend: the target and its connection on one line, then the composer beside the session's
/// frames (under it in a compact pane).
pub fn view(app: &App, cx: &Cx, size: Size, width: f32) -> El<App> {
    let t = cx.theme();
    let tk = Tokens::of(t);
    let s = &app.websockets.repeater;

    let headers_valid = parse_header_lines(&s.headers).is_ok();
    let connect_label = cx.text(if s.connected {
        "websockets.rep.reconnect"
    } else {
        "websockets.rep.connect"
    });
    let disconnect_label = cx.text("websockets.rep.disconnect");
    let connect_btn = ui::button(
        cx,
        "websockets-rep-connect",
        connect_label,
        if s.connected {
            Kind::Quiet
        } else {
            Kind::Primary
        },
    )
    .disabled(s.busy || s.url.trim().is_empty() || !headers_valid)
    .on_press(|app: &mut App, _| connect(app))
    .build(cx);
    let status_text = s.session.as_ref().map(|sess| {
        if s.connected {
            cx.format(
                "websockets.rep.status_open",
                &[
                    ("id", &sess.connection_id),
                    ("status", &sess.handshake_status),
                ],
            )
        } else {
            cx.format(
                "websockets.rep.status_closed",
                &[("id", &sess.connection_id)],
            )
        }
    });
    let used = crate::panes::intercept::table::control_w(t, connect_label, false)
        + if s.connected {
            crate::panes::intercept::table::control_w(t, disconnect_label, false) + tk.gap
        } else {
            0.0
        }
        + status_text
            .as_deref()
            .map_or(0.0, |st| text_w(tk.text.label.size, st) + tk.gap);
    let url_w = (width - 2.0 * tk.inset - used - tk.gap).max(160.0);
    let mut target = row()
        .key("websockets-rep-bar")
        .w_full()
        .shrink(0.0)
        .pad_xy(tk.inset, tk.gap)
        .gap(tk.gap)
        .align(Align::Center)
        .child(
            ui::field(
                cx,
                "websockets-rep-url",
                cx.text("websockets.rep.url"),
                s.url.clone(),
            )
            .placeholder("wss://target.example/ws")
            .on_change(|app: &mut App, _, v| app.websockets.repeater.url = v)
            .on_submit(|app: &mut App, _| connect(app))
            .build(cx)
            .w(url_w)
            .shrink(1.0)
            .min_w(0.0),
        )
        .child(connect_btn.shrink(0.0));
    if s.connected {
        target = target.child(
            ui::button(
                cx,
                "websockets-rep-disconnect",
                disconnect_label,
                Kind::Danger,
            )
            .on_press(|app: &mut App, _| disconnect(app))
            .build(cx)
            .shrink(0.0),
        );
    }
    if let Some(st) = status_text {
        target = target.child(
            role::label(t, st)
                .key("websockets-rep-status")
                .color(if s.connected {
                    t.colors.text_strong
                } else {
                    t.colors.text_muted
                })
                .shrink(0.0),
        );
    }

    // The composer beside the session's frames (over them in a compact pane), the divider
    // moving the share.
    let compact = size == Size::Compact;
    let height = (app.body_box(cx, Pane::WebSockets).1 - tk.control_h - 2.0 * tk.gap).max(0.0);
    let split = ui::split(
        "websockets-rep-split",
        cx.text("websockets.rep.split"),
        &s.split,
        (width, height),
    )
    .stack(compact)
    .initial(if compact { 0.55 } else { 0.45 })
    .min(260.0, 260.0);
    let composer_w = split.layout().first.0;
    let body = split
        .build(
            cx,
            ui::part("websockets-rep-composer-part")
                .body([composer_panel(app, cx, size, composer_w)])
                .build(t),
            ui::part("websockets-rep-log-part")
                .body([log_panel(app, cx, size)])
                .build(t),
            |app| &mut app.websockets.repeater.split,
        )
        .grow(1.0)
        .h(0.0);

    col()
        .key("websockets-repeater")
        .w_full()
        .h_full()
        .child(target)
        .child(body)
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use std::time::{Duration, Instant};

    use policy::ScopePolicy;
    use weft::Runtime;

    use crate::App;

    #[test]
    fn a_connection_the_scope_closes_says_why_in_the_tab_and_the_list() {
        let temp = tempfile::tempdir().unwrap();
        let folder =
            crate::backend::workspace_catalog::create_workspace_dir(&temp.path().join("w"), "W")
                .unwrap();
        let app = App::new(&folder, true);
        let mut rt = Runtime::new(app, crate::view, (1280.0, 800.0), 1.0, false);
        crate::setup(&mut rt, true);
        let host = rt.state().host.clone().unwrap();
        let epoch = rt.state().workspace_epoch;
        crate::shell::stop::watch_signed_scope(&host, &rt.proxy(), epoch);

        let (lab, opened) = host.runtime().block_on(async {
            let lab = lab::start_practice_lab(0).await.unwrap();
            let allowed = vec![lab.addr.to_string()];
            *host.scope.lock().await = ScopePolicy::new(allowed, vec![], true);
            let url = format!("ws://{}/ws/chat", lab.addr);
            let opened = host
                .open_ws_repeater_session(url, domain::HeaderList::new(), None, None)
                .await
                .unwrap();
            (lab, opened)
        });
        let id = opened.connection_id;
        rt.update(|app, _| {
            app.websockets.repeater.session = Some(opened);
            app.websockets.repeater.connected = true;
        });
        let denied = vec![lab.addr.to_string()];
        *host.runtime().block_on(host.scope.lock()) =
            ScopePolicy::new(denied.clone(), denied, true);

        let why = "matches workspace denylist";
        let said = |app: &App| {
            let tab = &app.websockets.repeater;
            let mut notices = tab.frames.iter().filter(|f| f.opcode == "notice");
            !tab.connected
                && notices.any(|f| f.payload_preview.contains(why))
                && app.toasts.shown().iter().any(|t| t.text.contains(why))
        };
        let deadline = Instant::now() + Duration::from_secs(10);
        while !said(rt.state()) {
            assert!(Instant::now() < deadline, "the tab does not say why");
            rt.run_proxied();
            // The list may be read before the connection has written its last lines.
            rt.update(|app, _| super::refresh_frames(app));
            std::thread::sleep(Duration::from_millis(20));
        }
        let (frames, _) = host.runtime().block_on(host.ws_frames(Some(id))).unwrap();
        let notices = frames.iter().filter(|f| f.opcode == "notice").count();
        assert_eq!(notices, 1, "{frames:?}");
        lab.shutdown();
    }
}
