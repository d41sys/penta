//! WebSockets pane: one toolbar (search, Filter, Table settings, WebSocket or SSE, More), the
//! captured connections beside the chosen connection's frames, and the selected frame's
//! detail below: its payload as text or hex, Resend (the WS Repeater, seeded from the
//! connection and frame), and the passive security findings of its connection. Holding frames
//! is Intercept's queue; rewriting them is Match and replace.

mod history;
pub(crate) mod host;
mod repeater;
mod sse;

use std::fmt::Write as _;

use domain::{EventKind, HeaderList, WorkspaceEvent};
use weft::kit::MenuOption;
use weft::{Act, Builtin, Cx, El, Role, col};

use crate::App;
use crate::panes::Pane;
use crate::panes::intercept::table::segmented_w;
use ui::{self, Column, Size};

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum PayloadViewMode {
    #[default]
    Text,
    Hex,
}

/// What the pane lists: WebSocket connections and frames, or server-sent events.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum Mode {
    #[default]
    WebSocket,
    Sse,
}

const MODES: [&str; 2] = ["WebSocket", "SSE"];

/// Which frames the frame table shows (the Filter panel); everything by default.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Filter {
    pub to_server: bool,
    pub to_client: bool,
    pub text: bool,
    pub binary: bool,
    /// Ping, pong and close.
    pub control: bool,
    pub continuation: bool,
    /// Only connections whose URL is in the workspace scope.
    pub in_scope_only: bool,
    /// Only frames with a note, and only highlighted frames.
    pub with_notes: bool,
    pub highlighted: bool,
    /// The search is a regular expression, and case-sensitive.
    pub regex: bool,
    pub case_sensitive: bool,
}

impl Default for Filter {
    fn default() -> Self {
        Filter {
            to_server: true,
            to_client: true,
            text: true,
            binary: true,
            control: true,
            continuation: true,
            in_scope_only: false,
            with_notes: false,
            highlighted: false,
            regex: false,
            case_sensitive: false,
        }
    }
}

/// A payload search: whether a payload matches.
pub type Matcher = Box<dyn Fn(&str) -> bool>;

/// The search as a test over a payload: words (case-folded unless case-sensitive) or a
/// regular expression. `Err` holds why the expression does not compile.
pub fn search_matcher(query: &str, regex: bool, case_sensitive: bool) -> Result<Matcher, String> {
    let q = query.trim();
    if q.is_empty() {
        return Ok(Box::new(|_| true));
    }
    if regex {
        let re = regex::RegexBuilder::new(q)
            .case_insensitive(!case_sensitive)
            .size_limit(1 << 20)
            .build()
            .map_err(|e| e.to_string())?;
        return Ok(Box::new(move |s| re.is_match(s)));
    }
    if case_sensitive {
        let q = q.to_string();
        Ok(Box::new(move |s| s.contains(&q)))
    } else {
        let q = q.to_lowercase();
        Ok(Box::new(move |s| s.to_lowercase().contains(&q)))
    }
}

impl Filter {
    /// How many filters are in force, for the Filter button's count.
    fn active(self) -> usize {
        let hidden = [
            self.to_server,
            self.to_client,
            self.text,
            self.binary,
            self.control,
            self.continuation,
        ]
        .iter()
        .filter(|on| !**on)
        .count();
        let narrowing = [
            self.in_scope_only,
            self.with_notes,
            self.highlighted,
            self.regex,
            self.case_sensitive,
        ]
        .iter()
        .filter(|on| **on)
        .count();
        hidden + narrowing
    }

    /// Whether a frame of `direction` and `opcode` (as the store words them) passes.
    pub fn passes(self, direction: &str, opcode: &str) -> bool {
        let dir = if direction == "server_to_client" {
            self.to_client
        } else {
            self.to_server
        };
        let kind = match opcode {
            "text" => self.text,
            "binary" => self.binary,
            "continuation" => self.continuation,
            _ => self.control,
        };
        dir && kind
    }
}

/// The frame table's optional columns (Table settings).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Columns {
    pub direction: bool,
    pub length: bool,
    pub time: bool,
    pub edited: bool,
    pub notes: bool,
    pub tls: bool,
    pub connection: bool,
}

impl Default for Columns {
    fn default() -> Self {
        Columns {
            direction: true,
            length: true,
            time: true,
            edited: false,
            notes: false,
            tls: false,
            connection: false,
        }
    }
}

impl Columns {
    /// The optional columns in Table settings order: id, the key of its title, shown.
    fn list(self) -> [(&'static str, &'static str, bool); 7] {
        [
            ("direction", "websockets.col.direction", self.direction),
            ("length", "websockets.col.length", self.length),
            ("time", "ui.time", self.time),
            ("edited", "websockets.col.edited", self.edited),
            ("notes", "websockets.col.notes", self.notes),
            ("tls", "websockets.col.tls", self.tls),
            (
                "connection",
                "websockets.col.connection_id",
                self.connection,
            ),
        ]
    }

    fn toggle(&mut self, i: usize) {
        let flag = match i {
            0 => &mut self.direction,
            1 => &mut self.length,
            2 => &mut self.time,
            3 => &mut self.edited,
            4 => &mut self.notes,
            5 => &mut self.tls,
            _ => &mut self.connection,
        };
        *flag = !*flag;
    }
}

/// The detail area's share of the body when nothing was dragged.
const SPLIT: f32 = 0.5;

pub struct State {
    pub mode: Mode,
    /// Searched words over the frames' payloads (and the SSE events in SSE mode).
    pub search: String,
    pub filter: Filter,
    pub filter_open: bool,
    pub columns: Columns,
    pub columns_open: bool,
    pub mode_open: bool,
    /// The tables' share of the body, as last dragged.
    pub split: ui::SplitState,
    /// The connections' share of the tables, as last dragged.
    pub tables_split: ui::SplitState,
    pub history: history::State,
    pub repeater: repeater::State,
    pub sse: sse::State,
}

impl Default for State {
    fn default() -> Self {
        State {
            mode: Mode::default(),
            search: String::new(),
            filter: Filter::default(),
            filter_open: false,
            columns: Columns::default(),
            columns_open: false,
            mode_open: false,
            split: ui::SplitState::new(SPLIT),
            tables_split: ui::SplitState::default(),
            history: history::State::default(),
            repeater: repeater::State::default(),
            sse: sse::State::default(),
        }
    }
}

fn refresh(app: &mut App) {
    history::refresh_connections(app);
    history::refresh_frames(app);
    if let Some(conn_id) = app.websockets.history.selected_connection {
        history::refresh_security(app, conn_id);
    }
    repeater::refresh_frames(app);
    sse::load(app);
}

pub fn opened(app: &mut App, act: &mut Act) {
    // The language may have changed since the payload was laid out.
    history::reword_payload(app);
    refresh(app);
    history::load_wrap(app);
    if app.shell.in_front(Pane::WebSockets) {
        act.focus("websockets-search:input");
    }
}

/// The proxy started or stopped: Intercept's held frames follow it.
pub fn refresh_proxy(app: &mut App) {
    crate::panes::intercept::refresh_frames(app);
}

pub fn on_event(app: &mut App, _act: &mut Act, ev: &WorkspaceEvent) {
    if ev.kind == EventKind::WebSocketFrameCaptured {
        history::refresh_connections(app);
        history::refresh_frames(app);
        if let Some(conn_id) = app.websockets.history.selected_connection {
            history::refresh_security(app, conn_id);
        }
        repeater::refresh_frames(app);
    }
}

fn filter_panel(app: &App, cx: &Cx) -> El<App> {
    let f = app.websockets.filter;
    ui::popover_panel(
        "websockets-filter-panel",
        "websockets-filter",
        cx.text("websockets.filter.title"),
    )
    .child(
        ui::option_list("websockets-filter-show", cx.text("websockets.filter.show"))
            .option(
                "websockets-filter-scope",
                cx.text("websockets.filter.scope"),
                cx.text("websockets.filter.scope_tip"),
                f.in_scope_only,
            )
            .option(
                "websockets-filter-notes",
                cx.text("websockets.filter.notes"),
                cx.text("websockets.filter.notes_tip"),
                f.with_notes,
            )
            .option(
                "websockets-filter-highlighted",
                cx.text("websockets.filter.highlighted"),
                cx.text("websockets.filter.highlighted_tip"),
                f.highlighted,
            )
            .on_toggle(|s: &mut App, _, i, on| {
                let f = &mut s.websockets.filter;
                match i {
                    0 => f.in_scope_only = on,
                    1 => f.with_notes = on,
                    _ => f.highlighted = on,
                }
            })
            .build(cx),
    )
    .child(
        ui::option_list("websockets-filter-search", cx.text("ui.search"))
            .option(
                "websockets-filter-regex",
                "Regex",
                cx.text("websockets.filter.regex_tip"),
                f.regex,
            )
            .option(
                "websockets-filter-case",
                cx.text("websockets.filter.case"),
                cx.text("websockets.filter.case_tip"),
                f.case_sensitive,
            )
            .on_toggle(|s: &mut App, _, i, on| {
                let f = &mut s.websockets.filter;
                if i == 0 {
                    f.regex = on;
                } else {
                    f.case_sensitive = on;
                }
            })
            .build(cx),
    )
    .child(
        ui::option_list("websockets-filter-dir", cx.text("websockets.col.direction"))
            .option(
                "websockets-filter-c2s",
                cx.text("websockets.filter.to_server"),
                cx.text("websockets.filter.to_server_tip"),
                f.to_server,
            )
            .option(
                "websockets-filter-s2c",
                cx.text("websockets.filter.to_client"),
                cx.text("websockets.filter.to_client_tip"),
                f.to_client,
            )
            .on_toggle(|s: &mut App, _, i, on| {
                let f = &mut s.websockets.filter;
                if i == 0 {
                    f.to_server = on;
                } else {
                    f.to_client = on;
                }
            })
            .build(cx),
    )
    .child(
        ui::option_list("websockets-filter-type", cx.text("ui.type"))
            .option(
                "websockets-filter-text",
                cx.text("websockets.text"),
                cx.text("websockets.filter.text_tip"),
                f.text,
            )
            .option(
                "websockets-filter-binary",
                cx.text("websockets.binary"),
                cx.text("websockets.filter.binary_tip"),
                f.binary,
            )
            .option(
                "websockets-filter-control",
                cx.text("websockets.filter.control"),
                cx.text("websockets.filter.control_tip"),
                f.control,
            )
            .option(
                "websockets-filter-continuation",
                cx.text("websockets.filter.continuation"),
                cx.text("websockets.filter.continuation_tip"),
                f.continuation,
            )
            .on_toggle(|s: &mut App, _, i, on| {
                let f = &mut s.websockets.filter;
                match i {
                    0 => f.text = on,
                    1 => f.binary = on,
                    2 => f.control = on,
                    _ => f.continuation = on,
                }
            })
            .build(cx),
    )
    .on_reset(f != Filter::default(), |s: &mut App, _| {
        s.websockets.filter = Filter::default();
    })
    .on_close(|s: &mut App, _| s.websockets.filter_open = false)
    .build(cx)
}

fn columns_panel(app: &App, cx: &Cx) -> El<App> {
    let c = app.websockets.columns;
    ui::popover_panel(
        "websockets-columns-panel",
        "websockets-columns",
        cx.text("websockets.table_settings"),
    )
    .child(ui::table_settings(
        cx,
        "websockets-columns-list",
        &c.list().map(|(id, title, shown)| Column {
            id,
            title: cx.text(title),
            shown,
        }),
        |s: &mut App, _, i| s.websockets.columns.toggle(i),
    ))
    .on_reset(c != Columns::default(), |s: &mut App, _| {
        s.websockets.columns = Columns::default();
    })
    .on_close(|s: &mut App, _| s.websockets.columns_open = false)
    .build(cx)
}

/// The island header's tools: the stream kind, search, Filter and Table settings for frames,
/// and More.
pub fn header_actions(app: &App, cx: &Cx) -> ui::HeaderTools<App> {
    let t = cx.theme();
    let s = &app.websockets;
    let ws = s.mode == Mode::WebSocket;
    let size = Size::of(app.pane_width(cx, Pane::WebSockets));
    let modes_w = if size == Size::Compact {
        ui::control_w(t, MODES[0], true)
    } else {
        segmented_w(t, &MODES)
    };
    let mode = ui::segmented("websockets-mode", cx.text("websockets.stream_kind"), MODES)
        .chrome()
        .selected(Some(s.mode as usize))
        .on_select(|s: &mut App, _, i| {
            s.websockets.mode = if i == 1 { Mode::Sse } else { Mode::WebSocket };
            s.websockets.mode_open = false;
        })
        .fold(size, s.mode_open, |s: &mut App, open| {
            s.websockets.mode_open = open
        })
        .build(cx);
    let mut bar = ui::header_tools("websockets-toolbar")
        .control(mode, modes_w)
        .search(
            "websockets-search",
            cx.text(if ws {
                "websockets.search_frames"
            } else {
                "websockets.search_events"
            }),
            &s.search,
            |s: &mut App, v| s.websockets.search = v,
        );
    if ws {
        bar = bar
            .filter(
                "websockets-filter",
                s.filter.active(),
                |s: &mut App, open| s.websockets.filter_open = open,
                s.filter_open.then(|| filter_panel(app, cx)),
            )
            .table_settings(
                "websockets-columns",
                |s: &mut App, open| s.websockets.columns_open = open,
                s.columns_open.then(|| columns_panel(app, cx)),
            );
    }
    let conn = s.history.selected_connection;
    bar.more(
        MenuOption::new(cx.text("ui.refresh"))
            .icon(Builtin::Refresh)
            .on_press(|s: &mut App, _| s.refreshing(refresh)),
    )
    .more(
        MenuOption::new(cx.text("websockets.security_findings"))
            .disabled(conn.is_none() || !ws)
            .on_press(|s: &mut App, _| history::show_security(s)),
    )
    .more(
        MenuOption::new(cx.text("websockets.resend_conn"))
            .disabled(conn.is_none() || !ws)
            .on_press(move |s: &mut App, _| {
                if let Some(id) = conn {
                    repeater::seed_from_connection(s, id, None);
                }
            }),
    )
}

pub fn view(app: &App, cx: &Cx) -> El<App> {
    let width = app.pane_width(cx, Pane::WebSockets);
    let size = Size::of(width);
    let s = &app.websockets;
    let body = match s.mode {
        Mode::Sse => sse::view(app, cx, size),
        Mode::WebSocket => {
            let height = app.body_box(cx, Pane::WebSockets).1;
            // The tables take the whole body until a frame (or Resend, or Security) is chosen.
            if s.history.open {
                let split = ui::split(
                    "websockets-split",
                    cx.text("websockets.split_detail"),
                    &s.split,
                    (width, height),
                )
                .over(SPLIT);
                let top = split.layout().first;
                split.build(
                    cx,
                    ui::part("websockets-tables")
                        .body([history::tables(app, cx, size, top)])
                        .build(cx.theme()),
                    history::detail(app, cx, size, width),
                    |s| &mut s.websockets.split,
                )
            } else {
                history::tables(app, cx, size, (width, height))
            }
        }
    };
    col()
        .key("websockets-pane")
        .w_full()
        .h_full()
        .child(
            col()
                .key(match s.mode {
                    Mode::WebSocket => "websockets-body-history",
                    Mode::Sse => "websockets-body-sse",
                })
                .role(Role::Region)
                .w_full()
                .grow(1.0)
                .h(0.0)
                .child(body),
        )
        .children(history::overlays(app, cx))
}

// ---- Shared formatting helpers -----------------------------------------------------------

pub(super) fn direction_arrow(dir: &str) -> &'static str {
    if dir == "server_to_client" {
        "←"
    } else {
        "→"
    }
}

pub(super) fn direction_label(dir: &str) -> &'static str {
    if dir == "server_to_client" {
        "Server → client"
    } else {
        "Client → server"
    }
}

/// Format a single-line frame payload preview: collapses control characters/newlines and caps length.
pub(super) fn format_frame_preview(raw: &str, max_chars: usize) -> String {
    if raw.is_empty() {
        return crate::i18n::text("websockets.empty_preview");
    }
    let mut out = String::new();
    let mut truncated = false;
    for (count, ch) in raw.chars().enumerate() {
        if count >= max_chars {
            truncated = true;
            break;
        }
        if ch == '\n' || ch == '\r' || ch == '\t' {
            out.push(' ');
        } else if ch.is_control() {
            out.push('.');
        } else {
            out.push(ch);
        }
    }
    if truncated {
        out.push('…');
    }
    out
}

pub(super) fn format_bytes(len: Option<i64>) -> String {
    let Some(n) = len.filter(|&v| v >= 0) else {
        return "—".to_string();
    };
    if n < 1024 {
        format!("{n} B")
    } else if n < 1024 * 1024 {
        format!("{:.1} KB", n as f64 / 1024.0)
    } else {
        format!("{:.1} MB", n as f64 / (1024.0 * 1024.0))
    }
}

/// The UTC time of day to the millisecond.
pub(super) fn format_clock(ms: i64) -> String {
    format!("{}.{:03}", ui::clock(ms), ms.rem_euclid(1000))
}

/// Classic 16-byte-per-row hex dump: offset, two 8-byte hex groups, printable ASCII.
pub(super) fn format_hex_dump(bytes: &[u8]) -> String {
    if bytes.is_empty() {
        return "(empty)".to_string();
    }
    let mut rows = Vec::new();
    for (row_idx, chunk) in bytes.chunks(16).enumerate() {
        let offset = row_idx * 16;
        let mut hex_col = String::with_capacity(50);
        let mut ascii = String::with_capacity(16);
        for (i, &b) in chunk.iter().enumerate() {
            if i == 8 {
                hex_col.push(' ');
            }
            if i > 0 {
                hex_col.push(' ');
            }
            let _ = write!(hex_col, "{b:02x}");
            ascii.push(if (0x20..0x7f).contains(&b) {
                char::from(b)
            } else {
                '.'
            });
        }
        rows.push(format!("{offset:08x}  {hex_col:<48} |{ascii}|"));
    }
    rows.join("\n")
}

pub(crate) fn spaced_hex(hex: &str) -> String {
    let digits: Vec<u8> = hex.bytes().filter(|b| b.is_ascii_hexdigit()).collect();
    let mut out = String::new();
    for (i, pair) in digits.chunks(2).enumerate() {
        if i > 0 {
            out.push(' ');
        }
        if let Ok(s) = std::str::from_utf8(pair) {
            out.push_str(&s.to_ascii_lowercase());
        }
    }
    out
}

pub(crate) fn text_to_hex(text: &str) -> String {
    let mut out = String::with_capacity(text.len() * 2);
    for b in text.as_bytes() {
        let _ = write!(out, "{b:02x}");
    }
    out
}

pub(crate) fn hex_error(input: &str) -> Option<String> {
    let digits: Vec<u8> = input.bytes().filter(|b| !b.is_ascii_whitespace()).collect();
    if digits.iter().any(|b| !b.is_ascii_hexdigit()) {
        return Some(crate::i18n::text("websockets.hex.chars"));
    }
    if !digits.len().is_multiple_of(2) {
        return Some(crate::i18n::text("websockets.hex.even"));
    }
    None
}

pub(crate) fn decode_hex(input: &str) -> Result<Vec<u8>, String> {
    if let Some(err) = hex_error(input) {
        return Err(err);
    }
    let digits: Vec<u8> = input.bytes().filter(|b| !b.is_ascii_whitespace()).collect();
    digits
        .as_chunks::<2>()
        .0
        .iter()
        .map(|pair| {
            std::str::from_utf8(pair)
                .ok()
                .and_then(|s| u8::from_str_radix(s, 16).ok())
                .ok_or_else(|| {
                    crate::i18n::format(
                        "websockets.hex.byte",
                        &[("byte", &String::from_utf8_lossy(pair))],
                    )
                })
        })
        .collect()
}

pub(crate) fn hex_to_text(input: &str) -> Option<String> {
    let bytes = decode_hex(input).ok()?;
    String::from_utf8(bytes).ok()
}

pub(super) fn parse_header_lines(text: &str) -> Result<HeaderList, String> {
    let mut headers = HeaderList::new();
    for (idx, line) in text.lines().enumerate() {
        if line.trim().is_empty() {
            continue;
        }
        let Some((name, val)) = line.split_once(':') else {
            return Err(crate::i18n::format(
                "websockets.headers.form",
                &[("line", &(idx + 1))],
            ));
        };
        let name = name.trim();
        if name.is_empty() {
            return Err(crate::i18n::format(
                "websockets.headers.name",
                &[("line", &(idx + 1))],
            ));
        }
        headers.push(name, val.trim());
    }
    Ok(headers)
}

pub(super) fn format_header_lines(headers: &HeaderList) -> String {
    headers
        .iter()
        .map(|(k, v)| format!("{k}: {v}"))
        .collect::<Vec<_>>()
        .join("\n")
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use domain::WorkspaceStore;
    use proxy::{
        WsHandshakeAudit, WsMatchKind, WsRewriteRule, WsRuleDirection, analyze_ws_security,
        load_ws_rewrite_rules, save_ws_rewrite_rules,
    };

    use super::*;

    #[test]
    fn the_search_has_the_cursor_when_the_pane_opens_but_not_from_a_dock() {
        let temp = tempfile::tempdir().unwrap();
        let dir =
            crate::backend::workspace_catalog::create_workspace_dir(&temp.path().join("w"), "W")
                .unwrap();
        let app = App::new(&dir, true);
        let mut rt = weft::Runtime::new(app, crate::view, (1600.0, 900.0), 1.0, false);
        crate::setup(&mut rt, true);
        rt.update(|app, act| app.open_pane(act, Pane::WebSockets));
        rt.advance(0.1);
        assert_eq!(rt.focused(), Some("websockets-search:input".into()));

        rt.update(|app, act| app.dock_focused_pane(act, ::workspace::Edge::Bottom));
        rt.advance(0.1);
        rt.blur();
        rt.update(|app, act| app.open_pane(act, Pane::Decoder));
        rt.advance(0.1);
        assert!(rt.rect_of("websockets-search:input").is_some(), "in view");
        assert_ne!(rt.focused(), Some("websockets-search:input".into()));
    }

    #[test]
    fn ws_rewrite_rules_validate_and_round_trip_through_store() {
        let store = WorkspaceStore::open_in_memory().unwrap();
        let valid = vec![
            WsRewriteRule {
                id: "r1".to_string(),
                enabled: true,
                direction: WsRuleDirection::ClientToServer,
                kind: WsMatchKind::Literal,
                pattern: "guest".to_string(),
                replacement: "admin".to_string(),
                comment: "role swap".to_string(),
                in_scope_only: false,
            },
            WsRewriteRule {
                id: "r2".to_string(),
                enabled: false,
                direction: WsRuleDirection::Both,
                kind: WsMatchKind::Regex,
                pattern: r"token=([a-z0-9]+)".to_string(),
                replacement: "token=redacted".to_string(),
                comment: String::new(),
                in_scope_only: true,
            },
        ];
        save_ws_rewrite_rules(&store, &valid).unwrap();
        assert_eq!(load_ws_rewrite_rules(&store), valid);

        let empty_pat = vec![WsRewriteRule {
            id: "bad-empty".to_string(),
            enabled: true,
            direction: WsRuleDirection::Both,
            kind: WsMatchKind::Literal,
            pattern: String::new(),
            replacement: "x".to_string(),
            comment: String::new(),
            in_scope_only: false,
        }];
        assert!(save_ws_rewrite_rules(&store, &empty_pat).is_err());

        let bad_regex = vec![WsRewriteRule {
            id: "bad-re".to_string(),
            enabled: true,
            direction: WsRuleDirection::ClientToServer,
            kind: WsMatchKind::Regex,
            pattern: "[unclosed".to_string(),
            replacement: String::new(),
            comment: String::new(),
            in_scope_only: false,
        }];
        assert!(save_ws_rewrite_rules(&store, &bad_regex).is_err());
    }

    #[test]
    fn frame_search_honours_regex_and_case() {
        let words = search_matcher("Token", false, false).unwrap();
        assert!(words("a token=1") && !words("nothing"));
        let cased = search_matcher("Token", false, true).unwrap();
        assert!(!cased("a token=1") && cased("Token"));
        let re = search_matcher(r"id=\d+", true, false).unwrap();
        assert!(re("ID=42") && !re("id=x"));
        assert!(search_matcher("(", true, false).is_err());
        assert!(search_matcher("  ", true, false).unwrap()("anything"));
        let f = Filter {
            regex: true,
            with_notes: true,
            to_client: false,
            ..Filter::default()
        };
        assert_eq!(f.active(), 3);
    }

    #[test]
    fn frame_preview_and_hex_formatting_work_cleanly() {
        assert_eq!(format_frame_preview("", 40), "(empty)");
        assert_eq!(
            format_frame_preview("line1\nline2\t\x07end", 40),
            "line1 line2 .end"
        );
        assert_eq!(format_frame_preview("abcdefghij", 5), "abcde…");

        let hex = text_to_hex("Hi!");
        assert_eq!(hex, "486921");
        assert_eq!(spaced_hex(&hex), "48 69 21");
        assert_eq!(hex_to_text("48 69 21").as_deref(), Some("Hi!"));
        assert!(hex_error("zz").is_some());
        assert!(hex_error("abc").is_some());

        let dump = format_hex_dump(b"Hi!\0");
        assert!(dump.contains("00000000"));
        assert!(dump.contains("48 69 21 00"));
        assert!(dump.contains("|Hi!.|"));
    }

    #[test]
    fn a_recorded_frame_replays_with_its_opcode_and_bytes() {
        use super::host::WsPayload;
        use super::repeater::composer_seed;
        use proxy::WsOpcode;

        // A binary frame is replayed as the same bytes, binary: not as the composer's last text.
        let png = WsPayload::from_bytes(&[0x89, b'P', b'N', b'G', 0xff]);
        assert_eq!(
            composer_seed("binary", &png),
            (
                WsOpcode::Binary,
                PayloadViewMode::Hex,
                "89 50 4e 47 ff".to_string()
            )
        );
        let ping = WsPayload::from_bytes(b"hb");
        assert_eq!(
            composer_seed("ping", &ping),
            (WsOpcode::Ping, PayloadViewMode::Text, "hb".to_string())
        );
        let text = WsPayload::from_bytes(b"{\"op\":1}");
        assert_eq!(
            composer_seed("text", &text),
            (
                WsOpcode::Text,
                PayloadViewMode::Text,
                "{\"op\":1}".to_string()
            )
        );
    }

    #[test]
    fn header_lines_round_trip_and_reject_malformed_lines() {
        let parsed = parse_header_lines("Origin: https://app.example\n\nX-Token: abc:123").unwrap();
        assert_eq!(parsed.len(), 2);
        assert_eq!(
            format_header_lines(&parsed),
            "Origin: https://app.example\nX-Token: abc:123"
        );
        assert!(parse_header_lines("missing-colon").is_err());
        assert!(parse_header_lines(": empty-name").is_err());
    }

    #[test]
    fn passive_ws_security_flags_cleartext_and_query_tokens() {
        let audit = WsHandshakeAudit {
            url: "ws://app.example/socket?access_token=secret123".to_string(),
            request_headers: HeaderList::new(),
            response_status: 101,
            response_headers: HeaderList::new(),
        };
        let findings = analyze_ws_security(&audit, &[]);
        assert!(findings.iter().any(|f| f.cwe == "CWE-319"));
        assert!(findings.iter().any(|f| f.cwe == "CWE-598"));
    }
}
