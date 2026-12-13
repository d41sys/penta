//! History sub-tab of WebSockets: captured connections, connection frames, frame payload
//! inspector (Text / Hex), passive WebSocket security findings, and Send to WS Repeater.

use std::sync::Arc;

use penta_core::{TrafficTool, WebSocketFrameRecord, WsConnectionRecord};
use penta_proxy::{WsSecurityFinding, WsSecuritySeverity};
use weft::kit::{Banner, CodeEditor, Tone};
use weft::{Align, Cx, El, col, el, list, row, wrap_row};

use super::host::{WsFrameDetail, WsPayload};
use super::{
    PayloadViewMode, W, cell, control_w, data, direction_arrow, direction_label, fit, format_bytes,
    format_clock, format_frame_preview, repeater, table_head, table_row, words,
};
use crate::App;
use crate::ui::{self, Item, Kind, Size, Tokens, grid, space, text as role};

#[derive(Default)]
pub struct State {
    pub connections: Vec<WsConnectionRecord>,
    pub selected_connection: Option<i64>,
    pub frames: Vec<WebSocketFrameRecord>,
    pub selected_frame: Option<i64>,
    pub detail: Option<WsFrameDetail>,
    pub detail_error: Option<String>,
    pub detail_mode: PayloadViewMode,
    pub detail_mode_open: bool,
    pub findings: Vec<WsSecurityFinding>,
    reading_conns: bool,
    again_conns: bool,
    reading_frames: bool,
    again_frames: bool,
    frame_gen: u64,
}

pub fn refresh_connections(app: &mut App) {
    let Some(host) = app.host.clone() else { return };
    let s = &mut app.websockets.history;
    if s.reading_conns {
        s.again_conns = true;
        return;
    }
    s.reading_conns = true;
    app.spawn(host.ws_connections(), |app, _, res| {
        app.websockets.history.reading_conns = false;
        match res {
            Ok(conns) => {
                app.websockets.history.connections = conns;
                if let Some(sel) = app.websockets.history.selected_connection
                    && !app
                        .websockets
                        .history
                        .connections
                        .iter()
                        .any(|c| c.id == sel)
                {
                    app.websockets.history.selected_connection = None;
                    app.websockets.history.frames.clear();
                    app.websockets.history.selected_frame = None;
                    app.websockets.history.detail = None;
                    app.websockets.history.findings.clear();
                }
            }
            Err(e) => app.toast(Tone::Danger, e),
        }
        if std::mem::take(&mut app.websockets.history.again_conns) {
            refresh_connections(app);
        }
    });
}

pub fn select_connection(app: &mut App, conn_id: i64) {
    let s = &mut app.websockets.history;
    s.selected_connection = Some(conn_id);
    s.selected_frame = None;
    s.detail = None;
    s.detail_error = None;
    s.frames.clear();
    s.findings.clear();
    s.frame_gen = s.frame_gen.wrapping_add(1);
    refresh_frames(app);
    refresh_security(app, conn_id);
}

pub fn refresh_frames(app: &mut App) {
    let Some(host) = app.host.clone() else { return };
    let Some(conn_id) = app.websockets.history.selected_connection else {
        return;
    };
    let s = &mut app.websockets.history;
    if s.reading_frames {
        s.again_frames = true;
        return;
    }
    s.reading_frames = true;
    let generation = s.frame_gen;
    app.spawn(host.ws_connection_frames(conn_id), move |app, _, res| {
        app.websockets.history.reading_frames = false;
        if app.websockets.history.selected_connection == Some(conn_id)
            && app.websockets.history.frame_gen == generation
        {
            match res {
                Ok(frames) => app.websockets.history.frames = frames,
                Err(e) => app.toast(Tone::Danger, e),
            }
        }
        if std::mem::take(&mut app.websockets.history.again_frames) {
            refresh_frames(app);
        }
    });
}

pub fn refresh_security(app: &mut App, conn_id: i64) {
    let Some(host) = app.host.clone() else { return };
    app.spawn(host.ws_connection_security(conn_id), move |app, _, res| {
        if app.websockets.history.selected_connection != Some(conn_id) {
            return;
        }
        if let Ok(findings) = res {
            app.websockets.history.findings = findings;
        }
    });
}

pub fn select_frame(app: &mut App, frame_id: i64) {
    let Some(host) = app.host.clone() else { return };
    let s = &mut app.websockets.history;
    s.selected_frame = Some(frame_id);
    s.detail = None;
    s.detail_error = None;
    app.spawn(host.ws_frame_detail(frame_id), move |app, _, res| {
        if app.websockets.history.selected_frame != Some(frame_id) {
            return;
        }
        match res {
            Ok(detail) => {
                let binary = detail.payload.as_ref().is_some_and(|p| p.text.is_none());
                app.websockets.history.detail_mode = if binary {
                    PayloadViewMode::Hex
                } else {
                    PayloadViewMode::Text
                };
                app.websockets.history.detail = Some(detail);
            }
            Err(e) => app.websockets.history.detail_error = Some(e),
        }
    });
}

fn send_to_repeater(app: &mut App, conn_id: i64, frame: Option<(String, Arc<WsPayload>)>) {
    repeater::seed_from_connection(app, conn_id, frame);
}

fn severity_tone(sev: WsSecuritySeverity) -> Tone {
    match sev {
        WsSecuritySeverity::Critical | WsSecuritySeverity::High => Tone::Danger,
        WsSecuritySeverity::Medium => Tone::Warning,
        WsSecuritySeverity::Low | WsSecuritySeverity::Info => Tone::Neutral,
    }
}

fn conn_cols(ink: &grid::Ink, size: Size) -> Vec<(&'static str, W)> {
    if size == Size::Compact {
        return vec![
            ("#", fit(ink, 0, "999")),
            ("URL", W::Share(1.0)),
            ("→/←", fit(ink, 2, "999/999")),
        ];
    }
    vec![
        ("#", fit(ink, 0, "999")),
        ("URL", W::Share(1.0)),
        ("Source", fit(ink, 2, "Repeater")),
        ("Opened", fit(ink, 3, "00:00:00.000")),
        ("State", fit(ink, 4, "00:00:00.000")),
        ("→", fit(ink, 5, "9999")),
        ("←", fit(ink, 6, "9999")),
    ]
}

fn frame_cols(ink: &grid::Ink, size: Size) -> Vec<(&'static str, W)> {
    if size == Size::Compact {
        return vec![
            ("Dir", fit(ink, 0, "→")),
            ("Type", fit(ink, 1, "binary")),
            ("Payload", W::Share(1.0)),
        ];
    }
    vec![
        ("Dir", fit(ink, 0, "→")),
        ("Type", fit(ink, 1, "continuation")),
        ("Length", fit(ink, 2, "999.9 KB")),
        ("Time", fit(ink, 3, "00:00:00.000")),
        ("Payload", W::Share(1.0)),
    ]
}

fn connection_row(app: &App, cx: &Cx, i: usize, size: Size) -> El<App> {
    let t = cx.theme();
    let ink = grid::Ink::of(t);
    let Some(c) = app.websockets.history.connections.get(i) else {
        return el();
    };
    let id = c.id;
    let selected = app.websockets.history.selected_connection == Some(id);
    let cols = conn_cols(&ink, size);
    let cells = if size == Size::Compact {
        vec![
            cell(&ink, 0, cols[0].1, data(&ink, id.to_string(), ink.muted)),
            cell(&ink, 1, cols[1].1, data(&ink, c.url.clone(), ink.body)),
            cell(
                &ink,
                2,
                cols[2].1,
                data(
                    &ink,
                    format!("{}/{}", c.frames_to_server, c.frames_to_client),
                    ink.muted,
                ),
            ),
        ]
    } else {
        let source = if c.tool == TrafficTool::Repeater {
            "Repeater"
        } else {
            "Proxy"
        };
        let state_el = match c.closed_ms {
            None => ui::tag(cx, "open", Tone::Success),
            Some(ms) => data(&ink, format_clock(ms), ink.muted),
        };
        vec![
            cell(&ink, 0, cols[0].1, data(&ink, id.to_string(), ink.muted)),
            cell(&ink, 1, cols[1].1, data(&ink, c.url.clone(), ink.body)),
            cell(&ink, 2, cols[2].1, words(&ink, source, ink.muted)),
            cell(
                &ink,
                3,
                cols[3].1,
                data(&ink, format_clock(c.opened_ms), ink.muted),
            ),
            cell(&ink, 4, cols[4].1, state_el),
            cell(
                &ink,
                5,
                cols[5].1,
                data(&ink, c.frames_to_server.to_string(), ink.body),
            ),
            cell(
                &ink,
                6,
                cols[6].1,
                data(&ink, c.frames_to_client.to_string(), ink.body),
            ),
        ]
    };
    table_row(format!("websockets-conn-{id}"), &ink, selected, cells)
        .on_press(move |s: &mut App| select_connection(s, id))
}

fn frame_row(app: &App, cx: &Cx, i: usize, size: Size) -> El<App> {
    let t = cx.theme();
    let ink = grid::Ink::of(t);
    let Some(f) = app.websockets.history.frames.get(i) else {
        return el();
    };
    let id = f.id;
    let selected = app.websockets.history.selected_frame == Some(id);
    let cols = frame_cols(&ink, size);
    let dir_el = data(&ink, direction_arrow(&f.direction), ink.strong)
        .tooltip(direction_label(&f.direction));
    let type_label = if f.edited {
        format!("{} (edited)", f.opcode)
    } else {
        f.opcode.clone()
    };
    let preview = format_frame_preview(&f.payload_preview, 120);
    let cells = if size == Size::Compact {
        vec![
            cell(&ink, 0, cols[0].1, dir_el),
            cell(&ink, 1, cols[1].1, data(&ink, type_label, ink.body)),
            cell(&ink, 2, cols[2].1, data(&ink, preview, ink.body)),
        ]
    } else {
        vec![
            cell(&ink, 0, cols[0].1, dir_el),
            cell(&ink, 1, cols[1].1, data(&ink, type_label, ink.body)),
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
    table_row(format!("websockets-frame-{id}"), &ink, selected, cells)
        .on_press(move |s: &mut App| select_frame(s, id))
}

fn security_strip(app: &App, cx: &Cx) -> Option<El<App>> {
    let s = &app.websockets.history;
    s.selected_connection?;
    let t = cx.theme();
    let tk = Tokens::of(t);
    if s.findings.is_empty() {
        return Some(
            row()
                .key("websockets-security-summary")
                .w_full()
                .shrink(0.0)
                .pad_xy(tk.inset, space::XS)
                .gap(tk.gap)
                .align(Align::Center)
                .child(ui::tag(cx, "0 security findings", Tone::Success))
                .child(
                    role::caption(t, "Passive handshake & frame audit passed")
                        .tooltip("Passive handshake & frame audit passed")
                        .min_w(0.0),
                ),
        );
    }
    let mut wrap = wrap_row()
        .key("websockets-security-summary")
        .w_full()
        .shrink(0.0)
        .pad_xy(tk.inset, space::SM)
        .gap(space::XS)
        .align(Align::Center);
    wrap = wrap.child(ui::tag(
        cx,
        format!(
            "{} security finding{}",
            s.findings.len(),
            if s.findings.len() == 1 { "" } else { "s" }
        ),
        Tone::Warning,
    ));
    for (idx, finding) in s.findings.iter().enumerate() {
        let label = format!("{} · {}", finding.cwe, finding.title);
        let tip = format!("{}\n{}", finding.evidence, finding.remediation);
        wrap = wrap.child(
            ui::tag(cx, label, severity_tone(finding.severity))
                .key(format!("websockets-finding-{idx}"))
                .tooltip(tip),
        );
    }
    Some(wrap)
}

fn detail_view(app: &App, cx: &Cx, size: Size) -> El<App> {
    let t = cx.theme();
    let tk = Tokens::of(t);
    let s = &app.websockets.history;
    let Some(frame_id) = s.selected_frame else {
        return ui::empty_state(
            cx,
            "websockets-detail-empty",
            "No frame selected",
            Some("Select a frame to inspect its payload."),
            None,
        );
    };
    if let Some(err) = &s.detail_error {
        return col()
            .key("websockets-detail-error")
            .w_full()
            .grow(1.0)
            .pad(tk.inset)
            .child(Banner::callout("websockets-detail-err", Tone::Danger, err.clone()).build(cx));
    }
    let Some(detail) = &s.detail else {
        return ui::empty_state(
            cx,
            "websockets-detail-loading",
            "Loading frame…",
            None,
            None,
        );
    };
    let mode_idx = usize::from(s.detail_mode == PayloadViewMode::Hex);
    let mode_seg = ui::segmented("websockets-detail-mode", "Frame view", ["Text", "Hex"])
        .selected(Some(mode_idx))
        .on_select(|app: &mut App, _, i| {
            app.websockets.history.detail_mode_open = false;
            app.websockets.history.detail_mode = if i == 1 {
                PayloadViewMode::Hex
            } else {
                PayloadViewMode::Text
            };
        })
        .fold(size, s.detail_mode_open, |app: &mut App, open| {
            app.websockets.history.detail_mode_open = open;
        })
        .build(cx);

    let meta = format!(
        "{} · {} · {}",
        direction_label(&detail.frame.direction),
        detail.frame.opcode,
        format_bytes(detail.frame.payload_len)
    );
    let mut trailing = vec![mode_seg];
    if let Some(conn_id) = detail.frame.connection_id.or(s.selected_connection) {
        let frame = detail
            .payload
            .clone()
            .map(|p| (detail.frame.opcode.clone(), p));
        trailing.push(
            ui::button(
                cx,
                "websockets-detail-to-repeater",
                "Send to WS Repeater",
                Kind::Quiet,
            )
            .on_press(move |app: &mut App, _| send_to_repeater(app, conn_id, frame.clone()))
            .build(cx),
        );
    }

    let body = match &detail.payload {
        None => col().w_full().grow(1.0).pad(tk.inset).child(
            Banner::callout(
                "websockets-detail-missing",
                Tone::Warning,
                "The payload of this frame is no longer stored.",
            )
            .build(cx),
        ),
        Some(payload) => {
            let (source, lang) = match s.detail_mode {
                PayloadViewMode::Hex => (payload.dump.clone(), "text"),
                PayloadViewMode::Text => match &payload.text {
                    Some(text) => {
                        let trimmed = text.trim_start();
                        let lang = if trimmed.starts_with('{') || trimmed.starts_with('[') {
                            "json"
                        } else {
                            "text"
                        };
                        (text.clone(), lang)
                    }
                    None => (
                        "Binary payload: switch to Hex to view it.".to_string(),
                        "text",
                    ),
                },
            };
            ui::code_editor(
                cx,
                &format!("websockets-frame-editor-{frame_id}"),
                CodeEditor::new(
                    format!("websockets-frame-code-{frame_id}"),
                    "Frame payload",
                    source,
                )
                .language(lang)
                .read_only(true),
            )
        }
    };

    col()
        .key("websockets-frame-detail")
        .w_full()
        .grow(1.0)
        .h(0.0)
        .child(ui::section_header(
            cx,
            "websockets-detail-head",
            "Frame detail",
            trailing,
        ))
        .child(
            row()
                .w_full()
                .shrink(0.0)
                .pad_xy(tk.inset, space::XS)
                .child(
                    role::data_muted(t, meta.clone())
                        .tooltip(meta)
                        .min_w(0.0)
                        .grow(1.0),
                ),
        )
        .child(ui::divider(t))
        .child(body)
}

pub fn view(app: &App, cx: &Cx, size: Size, width: f32) -> El<App> {
    let t = cx.theme();
    let ink = grid::Ink::of(t);
    let s = &app.websockets.history;

    let refresh_btn = ui::button(cx, "websockets-history-refresh", "Refresh", Kind::Quiet)
        .on_press(|app: &mut App, _| {
            refresh_connections(app);
            refresh_frames(app);
        })
        .build(cx);

    let mut tb = ui::toolbar("websockets-history-bar", width).start(Item::new(
        role::label(
            t,
            format!(
                "{} connection{}",
                s.connections.len(),
                if s.connections.len() == 1 { "" } else { "s" }
            ),
        ),
        120.0,
    ));
    if let Some(conn_id) = s.selected_connection {
        let to_rep = ui::button(
            cx,
            "websockets-history-to-repeater",
            "Send to WS Repeater",
            Kind::Quiet,
        )
        .on_press(move |app: &mut App, _| send_to_repeater(app, conn_id, None))
        .build(cx);
        tb = tb.end(Item::new(
            to_rep,
            control_w(t, "Send to WS Repeater", false),
        ));
    }
    tb = tb.end(Item::new(refresh_btn, control_w(t, "Refresh", false)));

    let conns_panel = if s.connections.is_empty() {
        ui::empty_state(
            cx,
            "websockets-conns-empty",
            "No WebSocket connections yet",
            Some("Connections opened through the proxy or WS Repeater appear here."),
            None,
        )
    } else {
        let ids: Vec<i64> = s.connections.iter().map(|c| c.id).collect();
        let cols = conn_cols(&ink, size);
        col()
            .key("websockets-conns-table")
            .w_full()
            .grow(1.0)
            .h(0.0)
            .child(table_head("websockets-conns-head", cx, &ink, &cols))
            .child(
                col()
                    .key("websockets-conns-scroll")
                    .w_full()
                    .grow(1.0)
                    .h(0.0)
                    .scroll_y()
                    .child(
                        list(
                            "websockets-conns-rows",
                            ids.len(),
                            move |i| ids.get(i).copied().unwrap_or_default(),
                            move |a, c, i| connection_row(a, c, i, size),
                        )
                        .w_full(),
                    ),
            )
    };

    let frames_panel = match s.selected_connection {
        None => ui::empty_state(
            cx,
            "websockets-frames-none",
            "No connection selected",
            Some("Select a WebSocket connection above to list its frames."),
            None,
        ),
        Some(_) if s.frames.is_empty() => ui::empty_state(
            cx,
            "websockets-frames-empty",
            "No frames recorded",
            Some("Frames exchanged on this connection appear here live."),
            None,
        ),
        Some(_) => {
            let ids: Vec<i64> = s.frames.iter().map(|f| f.id).collect();
            let cols = frame_cols(&ink, size);
            col()
                .key("websockets-frames-table")
                .w_full()
                .grow(1.0)
                .h(0.0)
                .child(ui::section_header(
                    cx,
                    "websockets-frames-section",
                    "Frames",
                    [ui::tag(cx, s.frames.len().to_string(), Tone::Neutral)],
                ))
                .child(table_head("websockets-frames-head", cx, &ink, &cols))
                .child(
                    col()
                        .key("websockets-frames-scroll")
                        .w_full()
                        .grow(1.0)
                        .h(0.0)
                        .scroll_y()
                        .child(
                            list(
                                "websockets-frames-rows",
                                ids.len(),
                                move |i| ids.get(i).copied().unwrap_or_default(),
                                move |a, c, i| frame_row(a, c, i, size),
                            )
                            .w_full(),
                        ),
                )
        }
    };

    let detail_panel = detail_view(app, cx, size);
    let bottom = if size == Size::Compact {
        col()
            .key("websockets-history-bottom")
            .w_full()
            .grow(1.0)
            .h(0.0)
            .child(frames_panel)
            .child(ui::divider(t))
            .child(detail_panel)
    } else {
        row()
            .key("websockets-history-bottom")
            .w_full()
            .grow(1.0)
            .h(0.0)
            .child(col().w(0.0).grow(1.0).h_full().child(frames_panel))
            .child(ui::vdivider(t))
            .child(col().w(0.0).grow(1.0).h_full().child(detail_panel))
    };

    let mut out = col()
        .key("websockets-history")
        .w_full()
        .grow(1.0)
        .h(0.0)
        .child(tb.build(app, cx))
        .child(ui::divider(t))
        .child(col().w_full().grow(0.45).h(0.0).child(conns_panel))
        .child(ui::divider(t));
    if let Some(sec) = security_strip(app, cx) {
        out = out.child(sec).child(ui::divider(t));
    }
    out.child(col().w_full().grow(0.55).h(0.0).child(bottom))
}
