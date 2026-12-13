//! WS Repeater sub-tab of WebSockets: connect/disconnect via `penta_proxy::open_ws_repeater`
//! stored in `host.ws_sessions`, edit handshake headers, compose frames (Text/Binary/Ping/Pong),
//! and inspect the live frame log.

use std::sync::Arc;

use penta_core::WebSocketFrameRecord;
use penta_proxy::WsOpcode;
use weft::kit::{Banner, CodeEditor, Textarea, Tone};
use weft::{Align, Cx, El, col, el, list, row};

use super::host::{WsFrameDetail, WsPayload, WsRepeaterOpened};
use super::{
    PayloadViewMode, Tab, W, cell, control_w, data, decode_hex, direction_arrow, direction_label,
    fit, format_bytes, format_clock, format_frame_preview, format_header_lines, hex_error,
    hex_to_text, parse_header_lines, spaced_hex, table_head, table_row, text_to_hex,
};
use crate::App;
use crate::ui::{self, Item, Kind, Size, Tokens, grid, space, text as role, text_w};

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
    pub selected_frame: Option<i64>,
    pub detail: Option<WsFrameDetail>,
    pub detail_mode: PayloadViewMode,
    pub detail_mode_open: bool,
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
            selected_frame: None,
            detail: None,
            detail_mode: PayloadViewMode::Text,
            detail_mode_open: false,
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
                app.websockets.tab = Tab::Repeater;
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
                    Err(e) => app.toast(Tone::Danger, e),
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
        app.toast(Tone::Warning, "Enter a ws:// or wss:// target URL first.");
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
                    app.websockets.repeater.selected_frame = None;
                    app.websockets.repeater.detail = None;
                    app.toast(
                        Tone::Success,
                        format!("Connected WS Repeater #{conn_id} (HTTP {status})."),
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
            app.toast(Tone::Neutral, format!("Closed WS Repeater #{conn_id}."));
            refresh_frames(app);
        },
    );
}

fn send_frame(app: &mut App) {
    let Some(host) = app.host.clone() else { return };
    let s = &app.websockets.repeater;
    let Some(conn_id) = s.session.as_ref().map(|x| x.connection_id) else {
        app.toast(Tone::Warning, "Connect to a WebSocket endpoint first.");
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

fn select_frame(app: &mut App, frame_id: i64) {
    let Some(host) = app.host.clone() else { return };
    app.websockets.repeater.selected_frame = Some(frame_id);
    app.websockets.repeater.detail = None;
    app.spawn(host.ws_frame_detail(frame_id), move |app, _, res| {
        if app.websockets.repeater.selected_frame != Some(frame_id) {
            return;
        }
        match res {
            Ok(detail) => {
                let binary = detail.payload.as_ref().is_some_and(|p| p.text.is_none());
                app.websockets.repeater.detail_mode = if binary {
                    PayloadViewMode::Hex
                } else {
                    PayloadViewMode::Text
                };
                app.websockets.repeater.detail = Some(detail);
            }
            Err(e) => app.toast(Tone::Danger, e),
        }
    });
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
                app.toast(Tone::Warning, "Hex bytes are not valid UTF-8 text.");
            }
        }
    }
}

fn log_cols(ink: &grid::Ink, size: Size) -> Vec<(&'static str, W)> {
    if size == Size::Compact {
        return vec![
            ("Dir", fit(ink, 0, "→")),
            ("Type", fit(ink, 1, "binary")),
            ("Payload", W::Share(1.0)),
        ];
    }
    vec![
        ("Dir", fit(ink, 0, "→")),
        ("Type", fit(ink, 1, "binary")),
        ("Length", fit(ink, 2, "999.9 KB")),
        ("Time", fit(ink, 3, "00:00:00.000")),
        ("Payload", W::Share(1.0)),
    ]
}

fn log_row(app: &App, cx: &Cx, i: usize, size: Size) -> El<App> {
    let t = cx.theme();
    let ink = grid::Ink::of(t);
    let Some(f) = app.websockets.repeater.frames.get(i) else {
        return el();
    };
    let id = f.id;
    let selected = app.websockets.repeater.selected_frame == Some(id);
    let cols = log_cols(&ink, size);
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
                data(&ink, format_bytes(f.payload_len), ink.muted),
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
    table_row(format!("websockets-rep-frame-{id}"), &ink, selected, cells)
        .on_press(move |s: &mut App| select_frame(s, id))
}

fn composer_panel(app: &App, cx: &Cx, size: Size) -> El<App> {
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
        "Frame opcode",
        COMPOSER_OPCODES.iter().map(|(_, l)| *l),
    )
    .selected(Some(op_idx))
    .on_select(|app: &mut App, _, i| {
        app.websockets.repeater.opcode_open = false;
        if let Some((op, _)) = COMPOSER_OPCODES.get(i) {
            app.websockets.repeater.opcode = *op;
        }
    })
    .fold(size, s.opcode_open, |app: &mut App, open| {
        app.websockets.repeater.opcode_open = open;
    })
    .build(cx);

    let mode_idx = usize::from(s.payload_mode == PayloadViewMode::Hex);
    let mode_seg = ui::segmented("websockets-rep-mode", "Payload encoding", ["Text", "Hex"])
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

    let send_btn = ui::button(
        cx,
        "websockets-rep-send",
        "Send frame",
        if s.connected {
            Kind::Primary
        } else {
            Kind::Quiet
        },
    )
    .disabled(!s.connected || hex_err.is_some())
    .on_press(|app: &mut App, _| send_frame(app))
    .build(cx);

    let headers_hint = match s.source_connection_id {
        Some(id) => format!("Handshake headers (Name: value) · seeded from connection #{id}"),
        None => "Handshake headers (Name: value)".to_string(),
    };

    let mut out = col()
        .key("websockets-rep-composer")
        .w_full()
        .grow(1.0)
        .h(0.0)
        .scroll_y()
        .pad_xy(tk.inset, tk.block)
        .gap(tk.gap)
        .child(
            role::label(t, headers_hint.clone())
                .tooltip(headers_hint)
                .min_w(0.0),
        )
        .child(
            Textarea::new(
                "websockets-rep-headers",
                "Handshake headers",
                s.headers.clone(),
            )
            .placeholder("Origin: https://app.example\nCookie: sid=...")
            .min_height(tk.control_h * 3.0)
            .on_change(|app: &mut App, _, v| app.websockets.repeater.headers = v)
            .build(cx),
        );

    if let Some(err) = header_err {
        out = out.child(Banner::callout("websockets-rep-hdr-err", Tone::Danger, err).build(cx));
    }

    out = out
        .child(ui::divider(t))
        .child(role::body_strong(t, "Frame composer"))
        .child(
            row()
                .w_full()
                .gap(tk.gap)
                .align(Align::Center)
                .child(opcode_seg)
                .child(mode_seg),
        )
        .child(
            Textarea::new("websockets-rep-payload", "Frame payload", s.message.clone())
                .placeholder(if s.payload_mode == PayloadViewMode::Hex {
                    "48 65 6c 6c 6f"
                } else {
                    "{\"type\":\"ping\"}"
                })
                .min_height(tk.control_h * 4.0)
                .on_change(|app: &mut App, _, v| app.websockets.repeater.message = v)
                .build(cx),
        );

    if let Some(err) = hex_err {
        out = out.child(Banner::callout("websockets-rep-hex-err", Tone::Danger, err).build(cx));
    }

    out.child(row().w_full().align(Align::Center).child(send_btn))
}

fn log_panel(app: &App, cx: &Cx, size: Size) -> El<App> {
    let t = cx.theme();
    let ink = grid::Ink::of(t);
    let s = &app.websockets.repeater;

    let frames_list = if s.frames.is_empty() {
        ui::empty_state(
            cx,
            "websockets-rep-log-empty",
            "No frames exchanged",
            Some("Connect to a WebSocket endpoint and send a frame to see live traffic."),
            None,
        )
    } else {
        let ids: Vec<i64> = s.frames.iter().map(|f| f.id).collect();
        let cols = log_cols(&ink, size);
        col()
            .key("websockets-rep-log-table")
            .w_full()
            .grow(1.0)
            .h(0.0)
            .child(ui::section_header(
                cx,
                "websockets-rep-log-head",
                "Live frame log",
                [ui::tag(cx, s.frames.len().to_string(), Tone::Neutral)],
            ))
            .child(table_head("websockets-rep-table-head", cx, &ink, &cols))
            .child(
                col()
                    .key("websockets-rep-log-scroll")
                    .w_full()
                    .grow(1.0)
                    .h(0.0)
                    .scroll_y()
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
    };

    let detail_el = match &s.detail {
        None => ui::empty_state(
            cx,
            "websockets-rep-detail-empty",
            "No frame selected",
            Some("Select a frame above to inspect its text or hex dump."),
            None,
        ),
        Some(detail) => {
            let mode_idx = usize::from(s.detail_mode == PayloadViewMode::Hex);
            let mode_seg =
                ui::segmented("websockets-rep-detail-mode", "Frame view", ["Text", "Hex"])
                    .selected(Some(mode_idx))
                    .on_select(|app: &mut App, _, i| {
                        app.websockets.repeater.detail_mode_open = false;
                        app.websockets.repeater.detail_mode = if i == 1 {
                            PayloadViewMode::Hex
                        } else {
                            PayloadViewMode::Text
                        };
                    })
                    .fold(size, s.detail_mode_open, |app: &mut App, open| {
                        app.websockets.repeater.detail_mode_open = open;
                    })
                    .build(cx);
            let source = match &detail.payload {
                None => "Payload blob is no longer stored.".to_string(),
                Some(p) => match s.detail_mode {
                    PayloadViewMode::Hex => p.dump.clone(),
                    PayloadViewMode::Text => p
                        .text
                        .clone()
                        .unwrap_or_else(|| "Binary payload: switch to Hex.".to_string()),
                },
            };
            col()
                .w_full()
                .grow(1.0)
                .h(0.0)
                .child(ui::section_header(
                    cx,
                    "websockets-rep-detail-head",
                    "Selected frame",
                    [mode_seg],
                ))
                .child(ui::code_editor(
                    cx,
                    &format!("websockets-rep-detail-code-{}", detail.frame.id),
                    CodeEditor::new(
                        format!("websockets-rep-detail-view-{}", detail.frame.id),
                        "Repeater frame payload",
                        source,
                    )
                    .language("text")
                    .read_only(true),
                ))
        }
    };

    col()
        .key("websockets-rep-log-pane")
        .w_full()
        .grow(1.0)
        .h(0.0)
        .child(col().w_full().grow(0.55).h(0.0).child(frames_list))
        .child(ui::divider(t))
        .child(col().w_full().grow(0.45).h(0.0).child(detail_el))
}

pub fn view(app: &App, cx: &Cx, size: Size, width: f32) -> El<App> {
    let t = cx.theme();
    let tk = Tokens::of(t);
    let s = &app.websockets.repeater;

    let headers_valid = parse_header_lines(&s.headers).is_ok();
    let connect_label = if s.connected { "Reconnect" } else { "Connect" };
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

    let connect_w = control_w(t, connect_label, false);
    let disconnect_w = if s.connected {
        control_w(t, "Disconnect", false) + tk.gap
    } else {
        0.0
    };
    let status_text = s.session.as_ref().map(|sess| {
        if s.connected {
            format!("#{} open ({})", sess.connection_id, sess.handshake_status)
        } else {
            format!("#{} closed", sess.connection_id)
        }
    });
    let status_w = status_text.as_deref().map_or(0.0, |st| {
        text_w(tk.text.label.size, st) + space::LG + tk.gap
    });
    let url_w = (width - 2.0 * tk.inset - connect_w - disconnect_w - status_w - tk.gap).max(160.0);

    let url_field = ui::field(cx, "websockets-rep-url", "WebSocket URL", s.url.clone())
        .placeholder("wss://target.example/ws")
        .on_change(|app: &mut App, _, v| app.websockets.repeater.url = v)
        .build(cx)
        .w(url_w);

    let mut tb = ui::toolbar("websockets-rep-bar", width)
        .start(Item::new(url_field, url_w))
        .end(Item::new(connect_btn, connect_w));

    if s.connected {
        let disc_btn = ui::button(cx, "websockets-rep-disconnect", "Disconnect", Kind::Danger)
            .on_press(|app: &mut App, _| disconnect(app))
            .build(cx);
        tb = tb.end(Item::new(disc_btn, control_w(t, "Disconnect", false)));
    }
    if let Some(st) = status_text {
        let tag_w = text_w(tk.text.label.size, &st) + space::LG;
        let tag = ui::tag(
            cx,
            st,
            if s.connected {
                Tone::Success
            } else {
                Tone::Neutral
            },
        );
        tb = tb.end(Item::new(tag, tag_w));
    }

    let body = if size == Size::Compact {
        col()
            .w_full()
            .grow(1.0)
            .h(0.0)
            .child(
                col()
                    .w_full()
                    .grow(0.5)
                    .h(0.0)
                    .child(composer_panel(app, cx, size)),
            )
            .child(ui::divider(t))
            .child(
                col()
                    .w_full()
                    .grow(0.5)
                    .h(0.0)
                    .child(log_panel(app, cx, size)),
            )
    } else {
        row()
            .w_full()
            .grow(1.0)
            .h(0.0)
            .child(
                col()
                    .w(0.0)
                    .grow(0.45)
                    .h_full()
                    .child(composer_panel(app, cx, size)),
            )
            .child(ui::vdivider(t))
            .child(
                col()
                    .w(0.0)
                    .grow(0.55)
                    .h_full()
                    .child(log_panel(app, cx, size)),
            )
    };

    col()
        .key("websockets-repeater")
        .w_full()
        .grow(1.0)
        .h(0.0)
        .child(tb.build(app, cx))
        .child(ui::divider(t))
        .child(body)
}
