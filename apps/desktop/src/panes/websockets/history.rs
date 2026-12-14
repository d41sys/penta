//! The WebSockets tables and detail: captured connections, the chosen connection's frames
//! (searched and filtered), and the selected frame's detail: its payload as text or hex, Resend
//! (the WS Repeater) and the connection's passive security findings.

use std::sync::Arc;

use penta_core::{TrafficTool, WebSocketFrameRecord, WsConnectionRecord};
use penta_proxy::{WsSecurityFinding, WsSecuritySeverity};
use weft::kit::{CodeEditor, Tone};
use weft::{Align, Cx, El, Role, col, el, list, row};

use super::host::{WsFrameDetail, WsPayload};
use super::{
    direction_arrow, direction_label, format_bytes, format_clock, format_frame_preview, repeater,
};
use crate::App;
use crate::panes::intercept::table::{W, cell, data, empty, fit, head, note, num, row_of, words};
use crate::ui::{self, FadeScroll, Kind, Size, Tokens, grid, space, text as role};

/// What the detail area shows.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum DetailView {
    #[default]
    Text,
    Hex,
    /// The WS Repeater: connect, compose and send frames.
    Resend,
    /// The selected connection's passive security findings.
    Security,
}

impl DetailView {
    const ALL: [DetailView; 4] = [
        DetailView::Text,
        DetailView::Hex,
        DetailView::Resend,
        DetailView::Security,
    ];
}

#[derive(Default)]
pub struct State {
    pub connections: Vec<WsConnectionRecord>,
    pub selected_connection: Option<i64>,
    pub frames: Vec<WebSocketFrameRecord>,
    pub selected_frame: Option<i64>,
    pub detail: Option<WsFrameDetail>,
    pub detail_error: Option<String>,
    pub view: DetailView,
    pub view_open: bool,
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
                app.websockets.history.view = if binary {
                    DetailView::Hex
                } else {
                    DetailView::Text
                };
                app.websockets.history.detail = Some(detail);
            }
            Err(e) => app.websockets.history.detail_error = Some(e),
        }
    });
}

/// Show frame `frame_id` of connection `conn_id` in the tables and the detail (a Resend log
/// row was pressed).
pub fn show_frame(app: &mut App, conn_id: i64, frame_id: i64) {
    if app.websockets.history.selected_connection != Some(conn_id) {
        select_connection(app, conn_id);
    }
    select_frame(app, frame_id);
}

fn resend(app: &mut App, conn_id: i64, frame: Option<(String, Arc<WsPayload>)>) {
    repeater::seed_from_connection(app, conn_id, frame);
}

fn severity_tone(sev: WsSecuritySeverity) -> Tone {
    match sev {
        WsSecuritySeverity::Critical | WsSecuritySeverity::High => Tone::Danger,
        WsSecuritySeverity::Medium => Tone::Warning,
        WsSecuritySeverity::Low | WsSecuritySeverity::Info => Tone::Neutral,
    }
}

fn severity_word(sev: WsSecuritySeverity) -> &'static str {
    match sev {
        WsSecuritySeverity::Critical => "Critical",
        WsSecuritySeverity::High => "High",
        WsSecuritySeverity::Medium => "Medium",
        WsSecuritySeverity::Low => "Low",
        WsSecuritySeverity::Info => "Info",
    }
}

fn conn_cols(ink: &grid::Ink, size: Size) -> Vec<(&'static str, W)> {
    if size == Size::Compact {
        return vec![
            ("#", fit(ink, 0, "999")),
            ("URL", W::Share(1.0)),
            ("Frames", fit(ink, 2, "999/999")),
        ];
    }
    vec![
        ("#", fit(ink, 0, "999")),
        ("URL", W::Share(1.0)),
        ("Source", fit(ink, 2, "Repeater")),
        ("Opened", fit(ink, 3, "00:00:00.000")),
        ("Closed", fit(ink, 4, "00:00:00.000")),
        ("Sent", fit(ink, 5, "9999")),
        ("Received", fit(ink, 6, "Received")),
    ]
}

/// The frame columns: Length and Time when Table settings shows them and the pane is wide.
fn frame_cols(app: &App, ink: &grid::Ink, size: Size) -> Vec<(&'static str, W)> {
    let c = app.websockets.columns;
    let mut out = vec![
        ("Dir", fit(ink, 0, "Dir")),
        ("Type", fit(ink, 1, "continuation")),
    ];
    if size != Size::Compact {
        if c.length {
            let n = out.len();
            out.push(("Length", fit(ink, n, "999.9 KB")));
        }
        if c.time {
            let n = out.len();
            out.push(("Time", fit(ink, n, "00:00:00.000")));
        }
    }
    out.push(("Payload", W::Share(1.0)));
    out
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
            cell(&ink, 0, cols[0].1, num(&ink, id.to_string(), ink.muted)),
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
        let closed = match c.closed_ms {
            None => words(&ink, "Open", ink.body),
            Some(ms) => data(&ink, format_clock(ms), ink.muted),
        };
        vec![
            cell(&ink, 0, cols[0].1, num(&ink, id.to_string(), ink.muted)),
            cell(&ink, 1, cols[1].1, data(&ink, c.url.clone(), ink.body)),
            cell(&ink, 2, cols[2].1, words(&ink, source, ink.muted)),
            cell(
                &ink,
                3,
                cols[3].1,
                data(&ink, format_clock(c.opened_ms), ink.muted),
            ),
            cell(&ink, 4, cols[4].1, closed),
            cell(
                &ink,
                5,
                cols[5].1,
                num(&ink, c.frames_to_server.to_string(), ink.body),
            ),
            cell(
                &ink,
                6,
                cols[6].1,
                num(&ink, c.frames_to_client.to_string(), ink.body),
            ),
        ]
    };
    row_of(format!("websockets-conn-{id}"), &ink, selected, cells)
        .on_press(move |s: &mut App| select_connection(s, id))
}

fn frame_row(app: &App, cx: &Cx, f: &WebSocketFrameRecord, size: Size) -> El<App> {
    let t = cx.theme();
    let ink = grid::Ink::of(t);
    let id = f.id;
    let selected = app.websockets.history.selected_frame == Some(id);
    let type_label = if f.edited {
        format!("{} (edited)", f.opcode)
    } else {
        f.opcode.clone()
    };
    let cells = frame_cols(app, &ink, size)
        .into_iter()
        .enumerate()
        .map(|(i, (title, w))| {
            let inner = match title {
                "Dir" => data(&ink, direction_arrow(&f.direction), ink.strong)
                    .tooltip(direction_label(&f.direction)),
                "Type" => data(&ink, type_label.clone(), ink.body),
                "Length" => num(&ink, format_bytes(f.payload_len), ink.muted),
                "Time" => data(&ink, format_clock(f.timestamp_ms), ink.muted),
                _ => data(
                    &ink,
                    format_frame_preview(&f.payload_preview, 120),
                    ink.body,
                ),
            };
            cell(&ink, i, w, inner)
        })
        .collect::<Vec<_>>();
    row_of(format!("websockets-frame-{id}"), &ink, selected, cells)
        .on_press(move |s: &mut App| select_frame(s, id))
}

/// The frames that pass the search and the Filter panel, in the order they were captured.
fn shown_frames(app: &App) -> Vec<&WebSocketFrameRecord> {
    let ws = &app.websockets;
    let q = ws.search.trim().to_lowercase();
    ws.history
        .frames
        .iter()
        .filter(|f| ws.filter.passes(&f.direction, &f.opcode))
        .filter(|f| q.is_empty() || f.payload_preview.to_lowercase().contains(&q))
        .collect()
}

fn connections(app: &App, cx: &Cx, size: Size) -> El<App> {
    let t = cx.theme();
    let ink = grid::Ink::of(t);
    let s = &app.websockets.history;
    if s.connections.is_empty() {
        if s.reading_conns {
            return empty(
                "websockets-conns-loading",
                "Loading connections",
                "Reading the captured WebSocket connections.",
                cx,
                None,
            );
        }
        return empty(
            "websockets-conns-empty",
            "No WebSocket connections yet",
            "Browse a site that uses WebSockets through the proxy, or connect one from Resend.",
            cx,
            None,
        );
    }
    let ids: Vec<i64> = s.connections.iter().map(|c| c.id).collect();
    col()
        .key("websockets-conns-table")
        .w_full()
        .h_full()
        .child(head(
            "websockets-conns-head",
            cx,
            &ink,
            &conn_cols(&ink, size),
        ))
        .child(
            col()
                .w_full()
                .grow(1.0)
                .h(0.0)
                .fade_scroll_y(cx, "websockets-conns-scroll", ui::Surface::Island)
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
}

fn frames(app: &App, cx: &Cx, size: Size) -> El<App> {
    let t = cx.theme();
    let ink = grid::Ink::of(t);
    let s = &app.websockets.history;
    if s.selected_connection.is_none() {
        return empty(
            "websockets-frames-none",
            "No connection selected",
            "Select a connection to list its frames.",
            cx,
            None,
        );
    }
    if s.frames.is_empty() {
        if s.reading_frames {
            return empty(
                "websockets-frames-loading",
                "Loading frames",
                "Reading the frames of this connection.",
                cx,
                None,
            );
        }
        return empty(
            "websockets-frames-empty",
            "No frames recorded",
            "Frames exchanged on this connection appear here live.",
            cx,
            None,
        );
    }
    let shown = shown_frames(app);
    if shown.is_empty() {
        return empty(
            "websockets-frames-hidden",
            "No frame matches",
            "Clear the search or reset the Filter panel to see every frame.",
            cx,
            None,
        );
    }
    let ids: Vec<i64> = shown.iter().map(|f| f.id).collect();
    let rows_ids = ids.clone();
    col()
        .key("websockets-frames-table")
        .w_full()
        .h_full()
        .child(head(
            "websockets-frames-head",
            cx,
            &ink,
            &frame_cols(app, &ink, size),
        ))
        .child(
            col()
                .w_full()
                .grow(1.0)
                .h(0.0)
                .fade_scroll_y(cx, "websockets-frames-scroll", ui::Surface::Island)
                .child(
                    list(
                        "websockets-frames-rows",
                        ids.len(),
                        move |i| ids.get(i).copied().unwrap_or_default(),
                        move |a: &App, c: &Cx, i: usize| {
                            let id = rows_ids.get(i).copied();
                            match a
                                .websockets
                                .history
                                .frames
                                .iter()
                                .find(|f| Some(f.id) == id)
                            {
                                Some(f) => frame_row(a, c, f, size),
                                None => el(),
                            }
                        },
                    )
                    .w_full(),
                ),
        )
}

/// The connections beside the chosen connection's frames.
pub fn tables(app: &App, cx: &Cx, size: Size) -> El<App> {
    let t = cx.theme();
    let (conns, frames_share) = if size == Size::Compact {
        (0.45, 0.55)
    } else {
        (0.42, 0.58)
    };
    row()
        .key("websockets-tables")
        .w_full()
        .h_full()
        .child(
            col()
                .key("websockets-conns")
                .role(Role::Region)
                .label("Connections")
                .w(0.0)
                .grow(conns)
                .h_full()
                .child(connections(app, cx, size)),
        )
        .child(ui::vdivider(t))
        .child(
            col()
                .key("websockets-frames")
                .role(Role::Region)
                .label("Frames")
                .w(0.0)
                .grow(frames_share)
                .h_full()
                .child(frames(app, cx, size)),
        )
}

fn payload(app: &App, cx: &Cx) -> El<App> {
    let t = cx.theme();
    let s = &app.websockets.history;
    let Some(frame_id) = s.selected_frame else {
        return empty(
            "websockets-detail-empty",
            "No frame selected",
            "Select a frame to read its payload.",
            cx,
            None,
        );
    };
    if let Some(err) = &s.detail_error {
        return empty(
            "websockets-detail-error",
            "The frame could not be read",
            err,
            cx,
            None,
        );
    }
    let Some(detail) = &s.detail else {
        return empty(
            "websockets-detail-loading",
            "Loading frame",
            "Reading the payload of this frame.",
            cx,
            None,
        );
    };
    let meta = format!(
        "{}, {}, {}",
        direction_label(&detail.frame.direction),
        detail.frame.opcode,
        format_bytes(detail.frame.payload_len)
    );
    let body = match &detail.payload {
        None => empty(
            "websockets-detail-missing",
            "Payload not stored",
            "The payload of this frame is no longer stored.",
            cx,
            None,
        ),
        Some(payload) => {
            let (source, lang) = match s.view {
                DetailView::Hex => (payload.dump.clone(), "text"),
                _ => match &payload.text {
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
                        "Binary payload: switch to Hex to read it.".to_string(),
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
        .h_full()
        .child(note(
            cx,
            "websockets-detail-meta",
            meta,
            t.colors.text_muted,
        ))
        .child(body)
}

fn security(app: &App, cx: &Cx) -> El<App> {
    let t = cx.theme();
    let tk = Tokens::of(t);
    let s = &app.websockets.history;
    if s.selected_connection.is_none() {
        return empty(
            "websockets-security-none",
            "No connection selected",
            "Select a connection to read its passive security audit.",
            cx,
            None,
        );
    }
    if s.findings.is_empty() {
        return empty(
            "websockets-security-summary",
            "No security findings",
            "The passive audit of the handshake and frames found nothing.",
            cx,
            None,
        );
    }
    let mut list = col()
        .key("websockets-security-summary")
        .w_full()
        .pad_xy(tk.inset, tk.block)
        .gap(tk.block);
    for (idx, finding) in s.findings.iter().enumerate() {
        list = list.child(
            col()
                .key(format!("websockets-finding-{idx}"))
                .w_full()
                .gap(space::XXS)
                .child(
                    row()
                        .w_full()
                        .gap(tk.gap)
                        .align(Align::Center)
                        .child(ui::tag(
                            cx,
                            severity_word(finding.severity),
                            severity_tone(finding.severity),
                        ))
                        .child(
                            role::body_strong(t, finding.title.clone())
                                .min_w(0.0)
                                .grow(1.0),
                        )
                        .child(role::data_muted(t, finding.cwe.clone())),
                )
                .child(role::body(t, finding.evidence.clone()).color(t.colors.text_body))
                .child(role::body(t, finding.remediation.clone()).color(t.colors.text_muted)),
        );
    }
    col()
        .w_full()
        .h_full()
        .fade_scroll_y(cx, "websockets-security-scroll", ui::Surface::Island)
        .child(list)
}

/// The detail area: its header (the view, and Resend for the shown frame), then the view.
pub fn detail(app: &App, cx: &Cx, size: Size, width: f32) -> El<App> {
    let s = &app.websockets.history;
    let labels = DetailView::ALL.map(|v| match v {
        DetailView::Text => "Text".to_string(),
        DetailView::Hex => "Hex".to_string(),
        DetailView::Resend => "Resend".to_string(),
        DetailView::Security if !s.findings.is_empty() => {
            format!("Security {}", s.findings.len())
        }
        DetailView::Security => "Security".to_string(),
    });
    let at = DetailView::ALL.iter().position(|v| *v == s.view);
    let views = ui::segmented("websockets-detail-mode", "Detail view", labels)
        .selected(at)
        .on_select(|s: &mut App, _, i| {
            let h = &mut s.websockets.history;
            h.view_open = false;
            if let Some(v) = DetailView::ALL.get(i) {
                h.view = *v;
            }
        })
        .fold(size, s.view_open, |s: &mut App, open| {
            s.websockets.history.view_open = open;
        })
        .build(cx);
    let mut trailing = vec![views];
    if matches!(s.view, DetailView::Text | DetailView::Hex)
        && let Some(detail) = &s.detail
        && let Some(conn_id) = detail.frame.connection_id.or(s.selected_connection)
    {
        let frame = detail
            .payload
            .clone()
            .map(|p| (detail.frame.opcode.clone(), p));
        trailing.push(
            ui::button(cx, "websockets-detail-to-repeater", "Resend", Kind::Quiet)
                .on_press(move |app: &mut App, _| resend(app, conn_id, frame.clone()))
                .build(cx)
                .tooltip("Open this frame in Resend, on a copy of its connection"),
        );
    }
    let title = match s.view {
        DetailView::Text | DetailView::Hex => "Frame",
        DetailView::Resend => "Resend",
        DetailView::Security => "Security",
    };
    let body = match s.view {
        DetailView::Text | DetailView::Hex => payload(app, cx),
        DetailView::Resend => repeater::view(app, cx, size, width),
        DetailView::Security => security(app, cx),
    };
    col()
        .key("websockets-detail")
        .role(Role::Region)
        .w_full()
        .h_full()
        .child(ui::section_header(
            cx,
            "websockets-detail-head",
            title,
            trailing,
        ))
        .child(col().w_full().grow(1.0).h(0.0).child(body))
}
