//! The WebSockets tables and detail: captured connections, the chosen connection's frames
//! (searched and filtered), and the selected frame's detail: its payload as text or hex, Resend
//! (the WS Repeater) and the connection's passive security findings.

use std::collections::HashMap;
use std::sync::Arc;

use penta_core::store::WsFrameAnnotation;
use penta_core::{TrafficTool, WebSocketFrameRecord, WsConnectionRecord};
use penta_proxy::{WsSecurityFinding, WsSecuritySeverity};
use weft::kit::{CodeEditor, ContextMenu, ContextMenuModel, Dialog, MenuOption, Tone};
use weft::{Act, Align, ContextEvent, Cx, El, Role, col, el, list, row};

use super::host::{WsFrameDetail, WsPayload};
use super::{
    direction_arrow, direction_label, format_bytes, format_clock, format_frame_preview, repeater,
    search_matcher,
};
use crate::App;
use crate::panes::Pane;
use crate::panes::intercept::table::{W, cell, data, empty, fit, head, note, num, row_of, words};
use crate::panes::message::{self, Message, Part};
use crate::theme;
use crate::ui::{self, FadeScroll, Kind, Size, Tokens, grid, space, text as role};

/// The tool frames sent elsewhere come from.
const SOURCE: &str = "WebSockets";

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
    /// The "No connection" entry is chosen: the frames that belong to no connection.
    pub no_connection: bool,
    /// How many frames belong to no connection.
    pub unowned: u64,
    /// The shown frames' notes and highlights, by frame id.
    pub notes: HashMap<i64, WsFrameAnnotation>,
    /// The frame row menu and the frame it was opened on.
    pub menu: ContextMenuModel,
    menu_frame: Option<i64>,
    /// The note being written: the frame and the text so far.
    note_edit: Option<(i64, String)>,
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
    app.spawn(host.ws_unowned_count(), |app, _, res| {
        if let Ok(n) = res {
            app.websockets.history.unowned = n;
        }
    });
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
    select_entry(app, Some(conn_id));
    refresh_security(app, conn_id);
}

/// The "No connection" entry: frames captured without a connection.
fn select_unowned(app: &mut App) {
    select_entry(app, None);
}

fn select_entry(app: &mut App, conn: Option<i64>) {
    let s = &mut app.websockets.history;
    s.selected_connection = conn;
    s.no_connection = conn.is_none();
    s.notes.clear();
    s.selected_frame = None;
    s.detail = None;
    s.detail_error = None;
    s.frames.clear();
    s.findings.clear();
    s.frame_gen = s.frame_gen.wrapping_add(1);
    refresh_frames(app);
}

pub fn refresh_frames(app: &mut App) {
    let Some(host) = app.host.clone() else { return };
    let s = &mut app.websockets.history;
    let conn_id = s.selected_connection;
    if conn_id.is_none() && !s.no_connection {
        return;
    }
    if s.reading_frames {
        s.again_frames = true;
        return;
    }
    s.reading_frames = true;
    let generation = s.frame_gen;
    app.spawn(host.ws_frames(conn_id), move |app, _, res| {
        app.websockets.history.reading_frames = false;
        if app.websockets.history.selected_connection == conn_id
            && app.websockets.history.frame_gen == generation
        {
            match res {
                Ok((frames, notes)) => {
                    app.websockets.history.frames = frames;
                    app.websockets.history.notes = notes;
                }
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

/// The connection frame `f` belongs to, when it is listed.
fn connection_of<'a>(app: &'a App, f: &WebSocketFrameRecord) -> Option<&'a WsConnectionRecord> {
    let id = f.connection_id?;
    app.websockets
        .history
        .connections
        .iter()
        .find(|c| c.id == id)
}

/// `host[:port]` of a `ws://` or `wss://` URL, as scope rules name hosts.
fn url_authority(url: &str) -> &str {
    let rest = url.split_once("://").map_or(url, |(_, r)| r);
    let end = rest.find(['/', '?', '#']).unwrap_or(rest.len());
    rest[..end]
        .rsplit_once('@')
        .map_or(&rest[..end], |(_, h)| h)
}

/// Whether connection URL `url` is in the workspace scope (`true` when the scope cannot be
/// read, so nothing hides by accident).
fn url_in_scope(app: &App, url: &str) -> bool {
    let Some(host) = app.host.as_ref() else {
        return true;
    };
    host.scope
        .try_lock()
        .map_or(true, |policy| policy.url_in_scope(url))
}

/// Read frame `id` in full, then act on it.
fn with_frame(
    app: &mut App,
    id: i64,
    then: impl FnOnce(&mut App, &mut Act, WsFrameDetail) + Send + 'static,
) {
    let Some(host) = app.host.clone() else { return };
    app.spawn(host.ws_frame_detail(id), move |app, act, res| match res {
        Ok(d) => then(app, act, d),
        Err(e) => app.toast(Tone::Danger, e),
    });
}

/// A frame's payload as text: its UTF-8, or its hex dump.
fn payload_text(d: &WsFrameDetail) -> String {
    d.payload
        .as_ref()
        .map(|p| p.text.clone().unwrap_or_else(|| p.dump.clone()))
        .unwrap_or_default()
}

/// Send frame `id`'s payload to Comparer or Decoder.
fn send_payload(app: &mut App, id: i64, to: Pane) {
    let url = app
        .websockets
        .history
        .frames
        .iter()
        .find(|f| f.id == id)
        .and_then(|f| connection_of(app, f))
        .map(|c| c.url.clone())
        .unwrap_or_default();
    with_frame(app, id, move |app, act, d| {
        let msg = Message::from_raw(&url, payload_text(&d), None, SOURCE);
        message::send(app, act, to, &msg, Part::Request);
    });
}

fn patch(app: &mut App, id: i64, note: Option<String>, color: Option<String>) {
    let Some(host) = app.host.clone() else { return };
    app.spawn(
        host.patch_ws_frames(vec![id], note, color),
        |app, _, res| {
            if let Err(e) = res {
                app.toast(
                    Tone::Danger,
                    format!("Could not save the frame's note: {e}"),
                );
            }
            refresh_frames(app);
        },
    );
}

fn delete_frame(app: &mut App, id: i64) {
    let Some(host) = app.host.clone() else { return };
    app.spawn(host.delete_ws_frames(vec![id]), move |app, _, res| {
        match res {
            Ok(gone) => {
                crate::panes::history::actions::report_deletion(app, &gone, "frame", "frames");
                let s = &mut app.websockets.history;
                if gone.deleted > 0 && s.selected_frame == Some(id) {
                    s.selected_frame = None;
                    s.detail = None;
                }
            }
            Err(e) => app.toast(Tone::Danger, format!("Could not delete frame #{id}: {e}")),
        }
        refresh_connections(app);
        refresh_frames(app);
    });
}

fn save_frame(app: &mut App, id: i64) {
    let Some(host) = app.host.clone() else { return };
    app.spawn(host.save_ws_frame(id), |app, _, res| match res {
        Ok(path) => app.toast(
            Tone::Neutral,
            format!("Saved to {path}, with secrets redacted."),
        ),
        Err(e) => app.toast(Tone::Danger, format!("Could not save: {e}")),
    });
}

/// The menu of the frame row it was opened on.
fn frame_menu(app: &App) -> Vec<MenuOption<App>> {
    let s = &app.websockets.history;
    let Some(f) = s
        .menu_frame
        .and_then(|id| s.frames.iter().find(|f| f.id == id))
    else {
        return Vec::new();
    };
    let id = f.id;
    let conn = connection_of(app, f);
    let conn_id = f.connection_id;
    let url = conn.map(|c| c.url.clone());
    let note = s.notes.get(&id);
    let current = note.map(|n| n.color.clone()).unwrap_or_default();
    let has_note = note.is_some_and(|n| !n.note.is_empty());
    let mut colors = vec![
        MenuOption::new("None")
            .checked(current.is_empty())
            .on_press(move |s: &mut App, _| patch(s, id, None, Some(String::new()))),
    ];
    for name in theme::HIGHLIGHTS {
        let mut title = name.to_string();
        if let Some(first) = title.get_mut(0..1) {
            first.make_ascii_uppercase();
        }
        colors.push(
            MenuOption::new(title)
                .checked(current == name)
                .on_press(move |s: &mut App, _| patch(s, id, None, Some(name.to_string()))),
        );
    }
    let mut items = vec![
        MenuOption::heading(format!("Frame #{id}")),
        MenuOption::new("Send to WS Repeater")
            .disabled(conn_id.is_none())
            .on_press(move |s: &mut App, _| {
                let Some(conn_id) = conn_id else { return };
                with_frame(s, id, move |s, _, d| {
                    let frame = d.payload.map(|p| (d.frame.opcode.clone(), p));
                    resend(s, conn_id, frame);
                });
            }),
        MenuOption::new("Send to Comparer")
            .on_press(move |s: &mut App, _| send_payload(s, id, Pane::Comparer)),
        MenuOption::new("Send to Decoder")
            .on_press(move |s: &mut App, _| send_payload(s, id, Pane::Decoder)),
        MenuOption::separator(),
        MenuOption::new(if has_note {
            "Edit note…"
        } else {
            "Add note…"
        })
        .on_press(move |s: &mut App, a| {
            let text = s
                .websockets
                .history
                .notes
                .get(&id)
                .map(|n| n.note.clone())
                .unwrap_or_default();
            s.websockets.history.note_edit = Some((id, text));
            a.focus("websockets-note-input:input");
        }),
        MenuOption::new("Highlight").submenu(colors),
        MenuOption::separator(),
        MenuOption::new("Copy").on_press(move |s: &mut App, _| {
            with_frame(s, id, |_, act, d| act.copy(payload_text(&d)));
        }),
        MenuOption::new("Copy URL")
            .disabled(url.is_none())
            .on_press(move |_: &mut App, act| {
                if let Some(url) = &url {
                    act.copy(url.clone());
                }
            }),
        MenuOption::new("Save").on_press(move |s: &mut App, _| save_frame(s, id)),
    ];
    if let Some(scope) = conn.and_then(|c| message::scope_option(app, url_authority(&c.url))) {
        items.push(scope);
    }
    items.push(MenuOption::separator());
    items.push(
        MenuOption::new("Delete")
            .danger(true)
            .on_press(move |s: &mut App, _| delete_frame(s, id)),
    );
    items
}

/// The note dialog, while a note is being written.
pub fn overlays(app: &App, cx: &Cx) -> Vec<El<App>> {
    let Some((id, text)) = &app.websockets.history.note_edit else {
        return Vec::new();
    };
    let id = *id;
    let t = cx.theme();
    let tk = Tokens::of(t);
    let field = ui::field(cx, "websockets-note-input", "Note", text.clone())
        .placeholder("A note on this frame")
        .on_change(|s: &mut App, _, v| {
            if let Some((_, text)) = &mut s.websockets.history.note_edit {
                *text = v;
            }
        })
        .on_submit(move |s: &mut App, _| save_note(s, id))
        .build(cx)
        .w_full();
    let buttons = row()
        .w_full()
        .gap(tk.gap)
        .child(el().grow(1.0))
        .child(
            ui::button(cx, "websockets-note-cancel", "Cancel", Kind::Ghost)
                .on_press(|s: &mut App, _| s.websockets.history.note_edit = None)
                .build(cx),
        )
        .child(
            ui::button(cx, "websockets-note-save", "Save note", Kind::Primary)
                .on_press(move |s: &mut App, _| save_note(s, id))
                .build(cx),
        );
    Dialog::new("websockets-note-dialog", format!("Note on frame #{id}"))
        .size(NOTE_W)
        .close_label("Close the note")
        .child(col().w_full().gap(tk.block).child(field).child(buttons))
        .on_dismiss(|s: &mut App, _| s.websockets.history.note_edit = None)
        .build(cx)
        .into()
}

/// The note dialog's width.
const NOTE_W: f32 = 420.0;

fn save_note(app: &mut App, id: i64) {
    let Some((_, text)) = app.websockets.history.note_edit.take() else {
        return;
    };
    patch(app, id, Some(text.trim().to_string()), None);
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

/// Every column only while the pane is wide: the connections take two fifths of it.
fn conn_cols(ink: &grid::Ink, size: Size) -> Vec<(&'static str, W)> {
    if size != Size::Wide {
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

/// The frame columns: those Table settings shows, then the payload. Length and Time need a
/// pane wider than compact, the rest a wide one, so the payload keeps its room.
fn frame_cols(app: &App, ink: &grid::Ink, size: Size) -> Vec<(&'static str, W)> {
    let c = app.websockets.columns;
    let mut out = Vec::new();
    let mut push = |title: &'static str, widest: &str| {
        let n = out.len();
        out.push((title, fit(ink, n, widest)));
    };
    if c.direction {
        push("Dir", "Dir");
    }
    push("Type", "continuation");
    let wide = size == Size::Wide;
    if size != Size::Compact {
        for (on, title, widest) in [
            (c.connection && wide, "Conn", "Conn"),
            (c.length, "Length", "999.9 KB"),
            (c.time, "Time", "00:00:00.000"),
            (c.edited && wide, "Edited", "Edited"),
            (c.tls && wide, "TLS", "TLS"),
            (c.notes && wide, "Notes", "A short note here"),
        ] {
            if on {
                push(title, widest);
            }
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
    let cells = if size != Size::Wide {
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
    let annotation = app.websockets.history.notes.get(&id);
    let tls = connection_of(app, f).is_some_and(|c| c.url.starts_with("wss:"));
    let cells = frame_cols(app, &ink, size)
        .into_iter()
        .enumerate()
        .map(|(i, (title, w))| {
            let inner = match title {
                "Dir" => data(&ink, direction_arrow(&f.direction), ink.strong)
                    .tooltip(direction_label(&f.direction)),
                "Type" => data(&ink, type_label.clone(), ink.body),
                "Conn" => num(
                    &ink,
                    f.connection_id.map_or_else(String::new, |c| c.to_string()),
                    ink.muted,
                ),
                "Length" => num(&ink, format_bytes(f.payload_len), ink.muted),
                "Time" => data(&ink, format_clock(f.timestamp_ms), ink.muted),
                "Edited" => words(&ink, if f.edited { "yes" } else { "" }, ink.body),
                "TLS" => words(&ink, if tls { "yes" } else { "" }, ink.body),
                "Notes" => words(
                    &ink,
                    annotation.map(|n| n.note.clone()).unwrap_or_default(),
                    ink.body,
                ),
                _ => data(
                    &ink,
                    format_frame_preview(&f.payload_preview, 120),
                    ink.body,
                ),
            };
            cell(&ink, i, w, inner)
        })
        .collect::<Vec<_>>();
    let mut out = row_of(format!("websockets-frame-{id}"), &ink, selected, cells);
    if let Some(c) = annotation.and_then(|n| theme::highlight_color(t, &n.color)) {
        out = out.fill(theme::highlight_tint(c, selected));
    }
    out.on_press(move |s: &mut App| select_frame(s, id))
        .on_context_menu_with(move |s: &mut App, _, ev: ContextEvent| {
            select_frame(s, id);
            s.websockets.history.menu_frame = Some(id);
            s.websockets.history.menu.open_at(ev.at);
        })
}

/// The frames that pass the search and the Filter panel, in the order they were captured, or
/// why the search expression does not compile.
fn shown_frames(app: &App) -> Result<Vec<&WebSocketFrameRecord>, String> {
    let ws = &app.websockets;
    let f = ws.filter;
    let matches = search_matcher(&ws.search, f.regex, f.case_sensitive)?;
    let notes = &ws.history.notes;
    Ok(ws
        .history
        .frames
        .iter()
        .filter(|fr| f.passes(&fr.direction, &fr.opcode))
        .filter(|fr| !f.with_notes || notes.get(&fr.id).is_some_and(|n| !n.note.is_empty()))
        .filter(|fr| !f.highlighted || notes.get(&fr.id).is_some_and(|n| !n.color.is_empty()))
        .filter(|fr| {
            !f.in_scope_only || connection_of(app, fr).is_some_and(|c| url_in_scope(app, &c.url))
        })
        .filter(|fr| matches(&fr.payload_preview))
        .collect())
}

/// The connections the list shows: in scope only when the filter asks.
fn shown_connections(app: &App) -> Vec<i64> {
    let s = &app.websockets.history;
    s.connections
        .iter()
        .filter(|c| !app.websockets.filter.in_scope_only || url_in_scope(app, &c.url))
        .map(|c| c.id)
        .collect()
}

/// The "No connection" row under the connections.
fn unowned_row(app: &App, cx: &Cx, size: Size) -> El<App> {
    let ink = grid::Ink::of(cx.theme());
    let s = &app.websockets.history;
    let cols = conn_cols(&ink, size);
    let mut cells = vec![
        cell(&ink, 0, cols[0].1, num(&ink, "", ink.muted)),
        cell(&ink, 1, cols[1].1, words(&ink, "No connection", ink.body)),
    ];
    let count = format!("{} frames", s.unowned);
    if size != Size::Wide {
        cells.push(cell(&ink, 2, cols[2].1, data(&ink, count, ink.muted)));
    } else {
        cells.push(cell(&ink, 2, cols[2].1, words(&ink, "Proxy", ink.muted)));
        for (i, w) in cols.iter().enumerate().skip(3) {
            let inner = if i == 5 {
                data(&ink, count.clone(), ink.muted)
            } else {
                data(&ink, "", ink.muted)
            };
            cells.push(cell(&ink, i, w.1, inner));
        }
    }
    row_of("websockets-conn-none", &ink, s.no_connection, cells)
        .tooltip("Frames captured without a stored connection")
        .on_press(select_unowned)
}

fn connections(app: &App, cx: &Cx, size: Size) -> El<App> {
    let t = cx.theme();
    let ink = grid::Ink::of(t);
    let s = &app.websockets.history;
    if s.connections.is_empty() && s.unowned == 0 {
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
    let ids = shown_connections(app);
    if ids.is_empty() && s.unowned == 0 {
        return empty(
            "websockets-conns-hidden",
            "No connection in scope",
            "Turn off In scope only in the Filter panel to see every connection.",
            cx,
            None,
        );
    }
    let unowned = s.unowned > 0;
    let rows = ids.len() + usize::from(unowned);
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
                        rows,
                        {
                            let ids = ids.clone();
                            move |i| {
                                ids.get(i).map_or_else(
                                    || "ws-conn-none".to_string(),
                                    |id| format!("ws-conn-{id}"),
                                )
                            }
                        },
                        move |a: &App, c: &Cx, i: usize| match ids.get(i) {
                            Some(&id) => match a
                                .websockets
                                .history
                                .connections
                                .iter()
                                .position(|conn| conn.id == id)
                            {
                                Some(at) => connection_row(a, c, at, size),
                                None => el(),
                            },
                            None if unowned => unowned_row(a, c, size),
                            None => el(),
                        },
                    )
                    .w_full(),
                ),
        )
}

fn frames(app: &App, cx: &Cx, size: Size) -> El<App> {
    let t = cx.theme();
    let ink = grid::Ink::of(t);
    let s = &app.websockets.history;
    if s.selected_connection.is_none() && !s.no_connection {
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
    let shown = match shown_frames(app) {
        Ok(shown) => shown,
        Err(e) => {
            return empty(
                "websockets-frames-bad-search",
                "The search is not a valid regex",
                &e,
                cx,
                None,
            );
        }
    };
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
    let table = col()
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
                        move |i| format!("ws-frame-{}", ids.get(i).copied().unwrap_or_default()),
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
        );
    ContextMenu::new("websockets-frame-menu", table)
        .items(frame_menu(app))
        .bind(&app.websockets.history.menu, |s: &mut App| {
            &mut s.websockets.history.menu
        })
        .build(cx)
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
