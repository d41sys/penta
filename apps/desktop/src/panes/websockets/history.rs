//! The WebSockets parts: captured connections and the chosen connection's frames (searched and
//! filtered) side by side, and under them the detail, hidden until a frame is chosen: its
//! payload as text or hex in the message viewer, Resend (the WS Repeater) and the connection's
//! passive security findings.

use std::collections::HashMap;
use std::sync::Arc;

use domain::store::WsFrameAnnotation;
use domain::{TrafficTool, WebSocketFrameRecord, WsConnectionRecord};
use proxy::{WsSecurityFinding, WsSecuritySeverity};
use weft::kit::{ContextMenu, ContextMenuModel, MenuOption, Tone};
use weft::{Act, Align, Builtin, ContextEvent, Cx, El, Role, TextAlign, col, el, list, row};

use super::host::{WsFrameDetail, WsPayload};
use super::{
    direction_arrow, direction_label, format_bytes, format_clock, format_frame_preview, repeater,
    search_matcher,
};
use crate::App;
use crate::host::Host;
use crate::panes::Pane;
use crate::panes::editor::view::{self as message_view, DetailView as PayloadView, Keys, Mode};
use crate::panes::message::{self, Message, Part};
use ui::grid::{self, Col, Table};
use ui::theme;
use ui::{self, FadeScroll, Kind, Size, Tokens, space, text as role};

/// The setting that holds whether messages wrap: the message viewer's, shared by every tool.
const WRAP_KEY: &str = "message.wrap";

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
    /// The detail shows: a frame was chosen (or Resend or Security was asked for). Hide closes it.
    pub open: bool,
    /// The chosen frame's payload laid out for the viewer, with the frame it belongs to.
    payload_view: Option<(i64, Arc<PayloadView>)>,
    /// The payload wraps its lines (the setting every message viewer shares).
    pub wrap: bool,
    /// Why the connections or the frames could not be read.
    conns_error: Option<String>,
    frames_error: Option<String>,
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
    app.spawn(host.ws_unowned_count(), |app, _, res| match res {
        Ok(n) => app.websockets.history.unowned = n,
        Err(_) => app.read_failed(),
    });
    app.spawn(host.ws_connections(), |app, _, res| {
        app.websockets.history.reading_conns = false;
        match res {
            Ok(conns) => {
                app.websockets.history.conns_error = None;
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
                    app.websockets.history.open = false;
                    app.websockets.history.findings.clear();
                }
            }
            Err(e) => {
                app.websockets.history.conns_error = Some(e);
                app.read_failed();
            }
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
    s.open = false;
    s.frames_error = None;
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
                    app.websockets.history.frames_error = None;
                    app.websockets.history.frames = frames;
                    app.websockets.history.notes = notes;
                }
                Err(e) => {
                    app.websockets.history.frames_error = Some(e);
                    app.read_failed();
                }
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
        match res {
            Ok(findings) => app.websockets.history.findings = findings,
            Err(_) => app.read_failed(),
        }
    });
}

pub fn select_frame(app: &mut App, frame_id: i64) {
    let Some(host) = app.host.clone() else { return };
    let s = &mut app.websockets.history;
    s.selected_frame = Some(frame_id);
    s.open = true;
    if matches!(s.view, DetailView::Resend | DetailView::Security) {
        s.view = DetailView::Text;
    }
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
                app.websockets.history.payload_view = detail
                    .payload
                    .as_deref()
                    .map(|p| (frame_id, Arc::new(payload_view(p))));
                app.websockets.history.detail = Some(detail);
            }
            Err(e) => app.websockets.history.detail_error = Some(e),
        }
    });
}

/// Open the detail on the chosen connection's security findings.
pub fn show_security(app: &mut App) {
    let s = &mut app.websockets.history;
    s.view = DetailView::Security;
    s.open = true;
}

/// Hide the detail and clear the chosen frame.
fn hide_detail(app: &mut App) {
    let s = &mut app.websockets.history;
    s.open = false;
    s.selected_frame = None;
    s.detail = None;
    s.detail_error = None;
    s.payload_view = None;
    s.view_open = false;
}

/// Read the saved wrap setting: call when the pane opens.
pub fn load_wrap(app: &mut App) {
    let Some(host) = app.host.clone() else { return };
    app.spawn(
        Host::history_setting(&host, WRAP_KEY.to_string()),
        |app, _, saved| {
            if let Ok(Some(raw)) = saved {
                app.websockets.history.wrap = raw == "true";
            }
        },
    );
}

fn set_wrap(app: &mut App, on: bool) {
    app.websockets.history.wrap = on;
    let Some(host) = app.host.clone() else { return };
    app.spawn(
        Host::save_history_setting(&host, WRAP_KEY.to_string(), on.to_string()),
        |app, _, res| {
            if let Err(e) = res {
                app.toast(
                    Tone::Danger,
                    app.format("websockets.wrap_not_saved", &[("error", &e)]),
                );
            }
        },
    );
}

/// A payload laid out as the message viewer's one side: Raw is its text, Hex its dump.
fn payload_view(p: &WsPayload) -> PayloadView {
    let raw: Vec<String> = p
        .text
        .as_deref()
        .map(|t| t.lines().map(str::to_string).collect())
        .unwrap_or_default();
    let hex: Vec<String> = p.dump.lines().map(str::to_string).collect();
    let longest = |lines: &[String]| {
        lines
            .iter()
            .max_by_key(|l| l.chars().count())
            .cloned()
            .unwrap_or_default()
    };
    let note = match &p.text {
        None => Some(crate::i18n::text("websockets.payload.binary")),
        Some(t) if t.is_empty() => Some(crate::i18n::text("websockets.payload.empty")),
        Some(_) => None,
    };
    PayloadView {
        request: message_view::SideView {
            empty: false,
            widest: [String::new(), longest(&raw), longest(&hex)],
            raw,
            hex,
            binary_note: note,
            ..message_view::SideView::default()
        },
        response: message_view::SideView::default(),
    }
}

/// Lay the chosen frame's payload out again: its note is worded in the language of now.
pub fn reword_payload(app: &mut App) {
    let s = &mut app.websockets.history;
    if let Some(d) = &s.detail
        && let Some(p) = d.payload.as_deref()
    {
        s.payload_view = Some((d.frame.id, Arc::new(payload_view(p))));
    }
}

/// Show frame `frame_id` of connection `conn_id` in the tables and the detail (a Resend log
/// row was pressed).
pub fn show_frame(app: &mut App, conn_id: i64, frame_id: i64) {
    if app.websockets.history.selected_connection != Some(conn_id) {
        select_connection(app, conn_id);
    }
    select_frame(app, frame_id);
}

fn resend(app: &mut App, conn_id: i64, d: &WsFrameDetail) {
    if let Some(cut) = cut_words(&d.frame) {
        app.toast(
            Tone::Neutral,
            app.format("websockets.resend_cut", &[("cut", &cut)]),
        );
    }
    let frame = d.payload.clone().map(|p| (d.frame.opcode.clone(), p));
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

/// What a compressed frame's stored payload lacks: its message unpacked to more than is kept.
fn cut_words(f: &WebSocketFrameRecord) -> Option<String> {
    let kept = i64::try_from(proxy::MAX_WS_FRAME_PAYLOAD_BYTES).ok()?;
    (f.compressed_len.is_some() && f.payload_len? > kept).then(|| {
        crate::i18n::format(
            "websockets.cut",
            &[
                ("kept", &format_bytes(Some(kept))),
                ("total", &format_bytes(f.payload_len)),
            ],
        )
    })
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

/// A payload as text: its UTF-8, or its hex dump.
fn payload_text(p: &WsPayload) -> String {
    p.text.clone().unwrap_or_else(|| p.dump.clone())
}

/// Frame `d`'s payload as text given to `then`, or a toast when it is not stored.
fn with_payload_text(app: &mut App, d: &WsFrameDetail, then: impl FnOnce(&mut App, String)) {
    match &d.payload {
        Some(p) => then(app, payload_text(p)),
        None => app.toast(Tone::Danger, unstored(d.frame.id)),
    }
}

fn unstored(id: i64) -> String {
    crate::i18n::format("websockets.unstored", &[("id", &id)])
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
        with_payload_text(app, &d, |app, text| {
            let msg = Message::from_raw(&url, text, None, SOURCE);
            message::send(app, act, to, &msg, Part::Request);
        });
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
                    app.format("websockets.note_not_saved", &[("error", &e)]),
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
                crate::panes::history::actions::report_deletion(
                    app,
                    &gone,
                    crate::panes::history::actions::Deleted::Frames,
                );
                if gone.deleted > 0 {
                    app.toast(Tone::Neutral, app.text("settings.backups.keep_note"));
                }
                let s = &mut app.websockets.history;
                if gone.deleted > 0 && s.selected_frame == Some(id) {
                    s.selected_frame = None;
                    s.detail = None;
                    s.open = false;
                }
            }
            Err(e) => app.toast(
                Tone::Danger,
                app.format("websockets.delete_failed", &[("id", &id), ("error", &e)]),
            ),
        }
        refresh_connections(app);
        refresh_frames(app);
    });
}

fn save_frame(app: &mut App, id: i64) {
    let Some(host) = app.host.clone() else { return };
    let frames = &app.websockets.history.frames;
    let cut = frames.iter().find(|f| f.id == id).and_then(cut_words);
    app.spawn(host.save_ws_frame(id), move |app, _, res| match res {
        Ok(path) => {
            let words = match &cut {
                Some(cut) => app.format("websockets.saved_cut", &[("cut", cut), ("path", &path)]),
                None => app.format("websockets.saved", &[("path", &path)]),
            };
            app.toast(Tone::Neutral, words);
        }
        Err(e) => app.toast(
            Tone::Danger,
            app.format("websockets.save_failed", &[("error", &e)]),
        ),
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
        MenuOption::new(app.text("ui.none"))
            .checked(current.is_empty())
            .on_press(move |s: &mut App, _| patch(s, id, None, Some(String::new()))),
    ];
    for name in theme::HIGHLIGHTS {
        colors.push(
            MenuOption::new(app.text(message::highlight_key(name)))
                .checked(current == name)
                .on_press(move |s: &mut App, _| patch(s, id, None, Some(name.to_string()))),
        );
    }
    let mut items = vec![
        MenuOption::heading(format!("Frame #{id}")),
        MenuOption::new(app.text("websockets.menu.to_repeater"))
            .disabled(conn_id.is_none())
            .on_press(move |s: &mut App, _| {
                let Some(conn_id) = conn_id else { return };
                with_frame(s, id, move |s, _, d| {
                    if d.payload.is_none() {
                        s.toast(Tone::Danger, unstored(id));
                        return;
                    }
                    resend(s, conn_id, &d);
                });
            }),
        MenuOption::new(app.text("websockets.menu.to_comparer"))
            .on_press(move |s: &mut App, _| send_payload(s, id, Pane::Comparer)),
        MenuOption::new(app.text("websockets.menu.to_decoder"))
            .on_press(move |s: &mut App, _| send_payload(s, id, Pane::Decoder)),
        MenuOption::separator(),
        MenuOption::new(app.text(if has_note {
            "websockets.menu.edit_note"
        } else {
            "websockets.menu.add_note"
        }))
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
        MenuOption::new(app.text("websockets.menu.highlight")).submenu(colors),
        MenuOption::separator(),
        MenuOption::new(app.text("ui.copy")).on_press(move |s: &mut App, _| {
            with_frame(s, id, |s, act, d| {
                with_payload_text(s, &d, |_, text| act.copy(text));
            });
        }),
        MenuOption::new(app.text("websockets.menu.copy_url"))
            .disabled(url.is_none())
            .on_press(move |_: &mut App, act| {
                if let Some(url) = &url {
                    act.copy(url.clone());
                }
            }),
        MenuOption::new(app.text("ui.save")).on_press(move |s: &mut App, _| save_frame(s, id)),
    ];
    if let Some(scope) = conn.and_then(|c| message::scope_option(app, url_authority(&c.url))) {
        items.push(scope);
    }
    items.push(MenuOption::separator());
    items.push(
        MenuOption::new(app.text("ui.delete"))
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
    let field = ui::field(
        cx,
        "websockets-note-input",
        cx.text("ui.note"),
        text.clone(),
    )
    .placeholder(cx.text("websockets.note.placeholder"))
    .on_change(|s: &mut App, _, v| {
        if let Some((_, text)) = &mut s.websockets.history.note_edit {
            *text = v;
        }
    })
    .on_submit(move |s: &mut App, _| save_note(s, id))
    .build(cx)
    .w_full();
    ui::dialog(
        "websockets-note-dialog",
        cx.format("websockets.note.title", &[("id", &id)]),
    )
    .width(NOTE_W)
    .field(field)
    .focus("websockets-note-input:input")
    .primary(cx.text("websockets.note.save"), move |s: &mut App, _| {
        save_note(s, id)
    })
    .on_dismiss(|s: &mut App, _| s.websockets.history.note_edit = None)
    .build(cx)
}

/// The note dialog's width.
const NOTE_W: f32 = 420.0;

fn save_note(app: &mut App, id: i64) {
    let Some((_, text)) = app.websockets.history.note_edit.take() else {
        return;
    };
    patch(app, id, Some(text.trim().to_string()), None);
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

/// The message key of a severity; [`severity_word`] stays English, the colour is chosen by it.
fn severity_key(sev: WsSecuritySeverity) -> &'static str {
    match sev {
        WsSecuritySeverity::Critical => "websockets.severity.critical",
        WsSecuritySeverity::High => "websockets.severity.high",
        WsSecuritySeverity::Medium => "websockets.severity.medium",
        WsSecuritySeverity::Low => "websockets.severity.low",
        WsSecuritySeverity::Info => "websockets.severity.info",
    }
}

/// [`empty`] in place of a table: no strip of column names to head it.
fn empty_part(key: &str, title: &str, words: &str, cx: &Cx) -> (Option<El<App>>, El<App>) {
    (None, empty(key, title, words, cx))
}

/// An empty region: what belongs here and what to do next.
fn empty(key: &str, title: &str, words: &str, cx: &Cx) -> El<App> {
    ui::empty_state(cx, key, title, Some(words), None)
        .role(Role::Status)
        .label(title.to_string())
}

/// The width of a column whose widest words are `widest`.
fn col_w(ink: &grid::Ink, widest: &str) -> f32 {
    ui::data_w(ink.size, widest) + ink.inset + ink.pad + space::XS
}

/// The connection columns; the narrower the part, the more leave (Opened, Source, Closed).
fn conn_cols<'a>(cx: &'a Cx, ink: &grid::Ink) -> [Col<'a>; 6] {
    [
        Col::num("#", col_w(ink, "999")),
        Col::fill("URL", 96.0),
        Col::text(cx.text("websockets.col.frames"), col_w(ink, "↑999 ↓999")),
        Col::text(cx.text("websockets.col.source"), col_w(ink, "Repeater")).drops(2),
        Col::text(cx.text("websockets.col.opened"), col_w(ink, "00:00:00.000")).drops(3),
        Col::text(cx.text("websockets.col.closed"), col_w(ink, "00:00:00.000")).drops(1),
    ]
}

/// The frame columns, each with its id: those Table settings shows, then the payload. A narrow
/// part drops the optional ones, the last of the settings' list first, so the payload keeps its
/// room.
fn frame_cols<'a>(app: &App, cx: &'a Cx, ink: &grid::Ink) -> (Vec<&'static str>, Vec<Col<'a>>) {
    let c = app.websockets.columns;
    // As wide as the column's usual words, and no narrower than its title.
    let width = |title: &str, widest: &str| col_w(ink, title).max(col_w(ink, widest));
    let mut ids = Vec::new();
    let mut out = Vec::new();
    if c.direction {
        let title = cx.text("websockets.col.dir");
        ids.push("dir");
        out.push(Col::text(title, width(title, "→")));
    }
    let title = cx.text("ui.type");
    ids.push("type");
    out.push(Col::text(title, width(title, "continuation")));
    for (on, id, title, widest, drop) in [
        (c.connection, "conn", "websockets.col.conn", "999", 4),
        (c.length, "length", "websockets.col.length", "999.9 KB", 2),
        (c.time, "time", "ui.time", "00:00:00.000", 3),
        (c.edited, "edited", "websockets.col.edited", "yes", 5),
        (c.tls, "tls", "websockets.col.tls", "yes", 6),
        (
            c.notes,
            "notes",
            "websockets.col.notes",
            "A short note here",
            7,
        ),
    ] {
        if on {
            let title = cx.text(title);
            let w = width(title, widest);
            let col = if id == "length" || id == "conn" {
                Col::num(title, w)
            } else {
                Col::text(title, w)
            };
            ids.push(id);
            out.push(col.drops(drop));
        }
    }
    ids.push("payload");
    out.push(Col::fill("Payload", 160.0));
    (ids, out)
}

fn number(ink: &grid::Ink, s: impl Into<String>, color: weft::Color) -> El<App> {
    grid::mono(ink, s, color).text_align(TextAlign::End)
}

fn connection_row(app: &App, cx: &Cx, i: usize, width: f32) -> El<App> {
    let ink = grid::Ink::of(cx.theme());
    let Some(c) = app.websockets.history.connections.get(i) else {
        return el();
    };
    let id = c.id;
    let selected = app.websockets.history.selected_connection == Some(id);
    let source = if c.tool == TrafficTool::Repeater {
        "Repeater"
    } else {
        "Proxy"
    };
    let closed = match c.closed_ms {
        None => grid::words(&ink, "—", ink.muted),
        Some(ms) => grid::mono(&ink, format_clock(ms), ink.muted),
    };
    let cols = conn_cols(cx, &ink);
    Table::new(&ink, &cols)
        .fit(width)
        .row(
            selected,
            [
                Some(number(&ink, id.to_string(), ink.muted)),
                Some(grid::mono(&ink, c.url.clone(), ink.body)),
                Some(
                    grid::mono(
                        &ink,
                        format!("↑{} ↓{}", c.frames_to_server, c.frames_to_client),
                        ink.muted,
                    )
                    .tooltip(cx.text("websockets.counts_tip")),
                ),
                Some(grid::words(&ink, source, ink.muted)),
                Some(grid::mono(&ink, format_clock(c.opened_ms), ink.muted)),
                Some(closed),
            ],
        )
        .key(format!("websockets-conn-{id}"))
        .on_press(move |s: &mut App| select_connection(s, id))
}

fn frame_row(app: &App, cx: &Cx, f: &WebSocketFrameRecord, width: f32) -> El<App> {
    let t = cx.theme();
    let ink = grid::Ink::of(t);
    let id = f.id;
    let selected = app.websockets.history.selected_frame == Some(id);
    let type_label = if f.edited {
        cx.format("websockets.type_edited", &[("opcode", &f.opcode)])
    } else {
        f.opcode.clone()
    };
    let annotation = app.websockets.history.notes.get(&id);
    let tls = connection_of(app, f).is_some_and(|c| c.url.starts_with("wss:"));
    let (ids, cols) = frame_cols(app, cx, &ink);
    let yes = |on: bool| if on { cx.text("ui.yes") } else { "" };
    let cells: Vec<Option<El<App>>> = ids
        .iter()
        .map(|&col| {
            Some(match col {
                "dir" => grid::mono(&ink, direction_arrow(&f.direction), ink.strong)
                    .tooltip(direction_label(&f.direction)),
                "type" => grid::mono(&ink, type_label.clone(), ink.body),
                "conn" => number(
                    &ink,
                    f.connection_id.map_or_else(String::new, |c| c.to_string()),
                    ink.muted,
                ),
                "length" => number(&ink, format_bytes(f.payload_len), ink.muted),
                "time" => grid::mono(&ink, format_clock(f.timestamp_ms), ink.muted),
                "edited" => grid::words(&ink, yes(f.edited), ink.body),
                "tls" => grid::words(&ink, yes(tls), ink.body),
                "notes" => grid::words(
                    &ink,
                    annotation.map(|n| n.note.clone()).unwrap_or_default(),
                    ink.body,
                ),
                _ => grid::mono(
                    &ink,
                    format_frame_preview(&f.payload_preview, 120),
                    ink.body,
                ),
            })
        })
        .collect();
    let mut out = Table::new(&ink, &cols)
        .fit(width)
        .row(selected, cells)
        .key(format!("websockets-frame-{id}"));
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
fn unowned_row(app: &App, cx: &Cx, width: f32) -> El<App> {
    let ink = grid::Ink::of(cx.theme());
    let s = &app.websockets.history;
    let cols = conn_cols(cx, &ink);
    Table::new(&ink, &cols)
        .fit(width)
        .row(
            s.no_connection,
            [
                Some(number(&ink, "", ink.muted)),
                Some(grid::words(&ink, cx.text("websockets.unlinked"), ink.body)),
                Some(
                    grid::mono(&ink, s.unowned.to_string(), ink.muted)
                        .tooltip(cx.text("websockets.unlinked_tip")),
                ),
                Some(grid::words(&ink, "Proxy", ink.muted)),
            ],
        )
        .key("websockets-conn-none")
        .on_press(select_unowned)
}

/// The rows, scrolling, `note` (how many) closing them; their head is the part's strip.
fn table_list(
    cx: &Cx,
    key: &str,
    rows: usize,
    note: String,
    key_of: impl Fn(usize) -> String + 'static,
    row_of: impl Fn(&App, &Cx, usize) -> El<App> + 'static,
) -> El<App> {
    col().key(format!("{key}-table")).w_full().h_full().child(
        col()
            .w_full()
            .grow(1.0)
            .h(0.0)
            .fade_scroll_y(cx, &format!("{key}-scroll"), ui::Surface::Island)
            .child(list(format!("{key}-rows"), rows, key_of, row_of).w_full())
            .child(grid::note(cx, note)),
    )
}

/// The connections' strip (their column names) and body; no strip when an empty state stands in.
fn connections(app: &App, cx: &Cx, width: f32) -> (Option<El<App>>, El<App>) {
    let ink = grid::Ink::under_strip(cx.theme(), ui::Surface::Island);
    let s = &app.websockets.history;
    if let Some(e) = &s.conns_error {
        return empty_part(
            "websockets-conns-error",
            cx.text("websockets.conns.unreadable"),
            e,
            cx,
        );
    }
    if s.connections.is_empty() && s.unowned == 0 {
        if s.reading_conns {
            return empty_part(
                "websockets-conns-loading",
                cx.text("websockets.conns.loading"),
                cx.text("websockets.conns.loading_body"),
                cx,
            );
        }
        return empty_part(
            "websockets-conns-empty",
            cx.text("websockets.conns.none_yet"),
            cx.text("websockets.conns.none_yet_body"),
            cx,
        );
    }
    let ids = shown_connections(app);
    if ids.is_empty() && s.unowned == 0 {
        return empty_part(
            "websockets-conns-hidden",
            cx.text("websockets.conns.hidden"),
            cx.text("websockets.conns.hidden_body"),
            cx,
        );
    }
    let unowned = s.unowned > 0;
    let rows = ids.len() + usize::from(unowned);
    let cols = conn_cols(cx, &ink);
    let strip = Table::new(&ink, &cols)
        .fit(width)
        .strip(cx.theme(), "websockets-conns-strip");
    let key_ids = ids.clone();
    let body = table_list(
        cx,
        "websockets-conns",
        rows,
        cx.plural("websockets.conn_count", rows as f64, &[("count", &rows)]),
        move |i| {
            key_ids
                .get(i)
                .map_or_else(|| "ws-conn-none".to_string(), |id| format!("ws-conn-{id}"))
        },
        move |a, c, i| match ids.get(i) {
            Some(&id) => match a
                .websockets
                .history
                .connections
                .iter()
                .position(|conn| conn.id == id)
            {
                Some(at) => connection_row(a, c, at, width),
                None => el(),
            },
            None if unowned => unowned_row(a, c, width),
            None => el(),
        },
    );
    (Some(strip), body)
}

/// The frames' strip (their column names) and body; no strip when an empty state stands in.
fn frames(app: &App, cx: &Cx, width: f32) -> (Option<El<App>>, El<App>) {
    let ink = grid::Ink::under_strip(cx.theme(), ui::Surface::Island);
    let s = &app.websockets.history;
    if s.selected_connection.is_none() && !s.no_connection {
        return empty_part(
            "websockets-frames-none",
            cx.text("websockets.no_conn"),
            cx.text("websockets.frames.pick"),
            cx,
        );
    }
    if let Some(e) = &s.frames_error {
        return empty_part(
            "websockets-frames-error",
            cx.text("websockets.frames.unreadable"),
            e,
            cx,
        );
    }
    if s.frames.is_empty() {
        if s.reading_frames {
            return empty_part(
                "websockets-frames-loading",
                cx.text("websockets.frames.loading"),
                cx.text("websockets.frames.loading_body"),
                cx,
            );
        }
        return empty_part(
            "websockets-frames-empty",
            cx.text("websockets.frames.none"),
            cx.text("websockets.frames.none_body"),
            cx,
        );
    }
    let shown = match shown_frames(app) {
        Ok(shown) => shown,
        Err(e) => {
            return empty_part(
                "websockets-frames-bad-search",
                cx.text("websockets.frames.bad_search"),
                e.lines()
                    .rev()
                    .find_map(|line| line.strip_prefix("error: "))
                    .unwrap_or(&e),
                cx,
            );
        }
    };
    if shown.is_empty() {
        return empty_part(
            "websockets-frames-hidden",
            cx.text("websockets.frames.hidden"),
            cx.text("websockets.frames.hidden_body"),
            cx,
        );
    }
    let ids: Vec<i64> = shown.iter().map(|f| f.id).collect();
    let rows_ids = ids.clone();
    let (_, cols) = frame_cols(app, cx, &ink);
    let strip = Table::new(&ink, &cols)
        .fit(width)
        .strip(cx.theme(), "websockets-frames-strip");
    let total = s.frames.len();
    let count = cx.plural(
        "websockets.frames_shown",
        total as f64,
        &[("shown", &ids.len()), ("count", &total)],
    );
    let table = table_list(
        cx,
        "websockets-frames",
        ids.len(),
        count,
        move |i| format!("ws-frame-{}", ids.get(i).copied().unwrap_or_default()),
        move |a, c, i| {
            let id = rows_ids.get(i).copied();
            match a
                .websockets
                .history
                .frames
                .iter()
                .find(|f| Some(f.id) == id)
            {
                Some(f) => frame_row(a, c, f, width),
                None => el(),
            }
        },
    );
    let body = ContextMenu::new("websockets-frame-menu", table)
        .items(frame_menu(app))
        .bind(&app.websockets.history.menu, |s: &mut App| {
            &mut s.websockets.history.menu
        })
        .build(cx);
    (Some(strip), body)
}

/// A part's title strip, for the empty state that has no columns to name.
fn title(key: &str, words: &str, t: &weft::Theme) -> El<App> {
    ui::part::title_strip(t, key, Some(words), None, None, [])
}

/// The connections beside the chosen connection's frames, each a part.
pub fn tables(app: &App, cx: &Cx, size: Size, span: (f32, f32)) -> El<App> {
    let t = cx.theme();
    let s = &app.websockets;
    let split = ui::split(
        "websockets-tables",
        cx.text("websockets.split_tables"),
        &s.tables_split,
        span,
    )
    .initial(0.42)
    .bounds(0.2, 0.8)
    .stack(size == Size::Compact);
    let layout = split.layout();
    let (conns_strip, conns_body) = connections(app, cx, layout.first.0);
    let conns = ui::part("websockets-conns")
        .bar(conns_strip.unwrap_or_else(|| {
            title(
                "websockets-conns-strip",
                cx.text("websockets.connections"),
                t,
            )
        }))
        .body([conns_body])
        .build(t);
    let (frames_strip, frames_body) = frames(app, cx, layout.second.0);
    let frames = ui::part("websockets-frames")
        .bar(frames_strip.unwrap_or_else(|| {
            title(
                "websockets-frames-strip",
                cx.text("websockets.col.frames"),
                t,
            )
        }))
        .body([frames_body])
        .build(t);
    split.build(cx, conns, frames, |s| &mut s.websockets.tables_split)
}

/// The chosen frame's payload in the message viewer: Text is its raw lines, Hex its dump.
fn payload(app: &App, cx: &Cx) -> El<App> {
    let s = &app.websockets.history;
    let Some(frame_id) = s.selected_frame else {
        return empty(
            "websockets-detail-empty",
            cx.text("websockets.detail.none"),
            cx.text("websockets.detail.none_body"),
            cx,
        );
    };
    if let Some(err) = &s.detail_error {
        return empty(
            "websockets-detail-error",
            cx.text("websockets.detail.unreadable"),
            err,
            cx,
        );
    }
    let Some(detail) = &s.detail else {
        return empty(
            "websockets-detail-loading",
            cx.text("websockets.detail.loading"),
            cx.text("websockets.detail.loading_body"),
            cx,
        );
    };
    let Some((_, view)) = s.payload_view.as_ref().filter(|(id, _)| *id == frame_id) else {
        return empty(
            "websockets-detail-missing",
            cx.text("websockets.detail.missing"),
            cx.text("websockets.detail.missing_body"),
            cx,
        );
    };
    let mode = if s.view == DetailView::Hex {
        Mode::Hex
    } else {
        Mode::Raw
    };
    let well = "websockets-frame-view".to_string();
    let keys = Keys {
        scroll: format!("{well}-scroll"),
        list: format!("{well}-lines"),
        row: format!("{well}-l"),
        text: "websockets-frame-t".to_string(),
        memo: "websockets-frame-m".to_string(),
        well,
    };
    let rev = u64::try_from(detail.frame.id).unwrap_or_default();
    let version = message_view::version(rev, mode, s.wrap, cx.theme());
    message_view::message(
        cx,
        keys,
        Arc::clone(view),
        true,
        (mode, s.wrap, version),
        None,
        None,
    )
}

fn security(app: &App, cx: &Cx) -> El<App> {
    let t = cx.theme();
    let tk = Tokens::of(t);
    let s = &app.websockets.history;
    if s.selected_connection.is_none() {
        return empty(
            "websockets-security-none",
            cx.text("websockets.no_conn"),
            cx.text("websockets.security.pick"),
            cx,
        );
    }
    if s.findings.is_empty() {
        return empty(
            "websockets-security-summary",
            cx.text("websockets.security.none"),
            cx.text("websockets.security.none_body"),
            cx,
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
                            cx.text(severity_key(finding.severity)),
                            ui::tool::severity_tone(severity_word(finding.severity)),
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

/// The detail part: the view, Resend, Wrap, Copy and Hide in its strip, then the view.
pub fn detail(app: &App, cx: &Cx, size: Size, width: f32) -> El<App> {
    let t = cx.theme();
    let s = &app.websockets.history;
    let labels = DetailView::ALL.map(|v| match v {
        DetailView::Text => cx.text("websockets.text").to_string(),
        DetailView::Hex => "Hex".to_string(),
        DetailView::Resend => cx.text("websockets.resend").to_string(),
        DetailView::Security if !s.findings.is_empty() => cx.format(
            "websockets.security.tab_count",
            &[("count", &s.findings.len())],
        ),
        DetailView::Security => cx.text("websockets.security.tab").to_string(),
    });
    let at = DetailView::ALL.iter().position(|v| *v == s.view);
    let views = ui::segmented(
        "websockets-detail-mode",
        cx.text("websockets.detail.view"),
        labels,
    )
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
    let reading = matches!(s.view, DetailView::Text | DetailView::Hex);
    let mut actions = vec![views];
    if reading
        && let Some(detail) = &s.detail
        && let Some(conn_id) = detail.frame.connection_id.or(s.selected_connection)
    {
        let detail = detail.clone();
        let to_resend = move |app: &mut App, _: &mut Act| resend(app, conn_id, &detail);
        actions.push(if size == Size::Compact {
            ui::icon_button(
                cx,
                "websockets-detail-to-repeater",
                cx.text("websockets.edit_resend"),
                Builtin::Send,
            )
            .on_press(to_resend)
            .build(cx)
            .shrink(0.0)
        } else {
            ui::button(
                cx,
                "websockets-detail-to-repeater",
                cx.text("websockets.edit_resend"),
                Kind::Quiet,
            )
            .on_press(to_resend)
            .build(cx)
            .tooltip(cx.text("websockets.edit_resend_tip"))
        });
    }
    if reading {
        actions.push(ui::wrap_toggle(
            cx,
            "websockets-frame-wrap",
            s.wrap,
            |s: &mut App, _, on| {
                set_wrap(s, on);
            },
        ));
        if let Some(payload) = s.detail.as_ref().and_then(|d| d.payload.as_deref()) {
            let text = payload_text(payload);
            actions.push(
                ui::icon_button(
                    cx,
                    "websockets-frame-copy",
                    cx.text("websockets.copy_payload"),
                    Builtin::Copy,
                )
                .on_press(move |s: &mut App, act| {
                    act.copy(text.clone());
                    s.toast(Tone::Neutral, s.text("websockets.copied"));
                })
                .build(cx)
                .shrink(0.0),
            );
        }
    }
    actions.push(
        ui::icon_button(
            cx,
            "websockets-detail-hide",
            cx.text("websockets.hide_detail"),
            Builtin::Close,
        )
        .on_press(|s: &mut App, _| hide_detail(s))
        .build(cx)
        .shrink(0.0),
    );
    let title = "Frame";
    let meta = s.detail.as_ref().filter(|_| reading).and_then(|d| {
        let cut = cut_words(&d.frame);
        if size != Size::Wide {
            return cut;
        }
        Some(format!(
            "{}, {}, {}",
            direction_label(&d.frame.direction),
            d.frame.opcode,
            cut.unwrap_or_else(|| format_bytes(d.frame.payload_len))
        ))
    });
    let bar = ui::part::title_strip(
        t,
        "websockets-detail-strip",
        Some(title),
        meta.as_deref(),
        None,
        actions,
    );
    let part = ui::part("websockets-detail").bar(bar);
    match s.view {
        DetailView::Text | DetailView::Hex => part.well(payload(app, cx)),
        DetailView::Resend => part.body([repeater::view(app, cx, size, width)]),
        DetailView::Security => part.body([security(app, cx)]),
    }
    .build(t)
}
