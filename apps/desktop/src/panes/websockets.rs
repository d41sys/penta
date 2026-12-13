//! WebSockets pane: History, Intercept, Rewrite Rules, and WS Repeater with live backend wiring
//! into `penta-core`, `penta-policy`, and `penta-proxy`.

mod history;
mod host;
mod intercept;
mod repeater;
mod rules;

use std::fmt::Write as _;

use penta_core::{EventKind, HeaderList, WorkspaceEvent};
use weft::{Act, Align, Cx, El, Family, Theme, col, row};

use crate::App;
use crate::panes::Pane;
use crate::ui::{self, Item, Size, Tokens, grid, space, text_w};

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum Tab {
    #[default]
    History,
    Intercept,
    Rules,
    Repeater,
}

impl Tab {
    const ALL: [Tab; 4] = [Tab::History, Tab::Intercept, Tab::Rules, Tab::Repeater];

    fn id(self) -> &'static str {
        match self {
            Tab::History => "history",
            Tab::Intercept => "intercept",
            Tab::Rules => "rules",
            Tab::Repeater => "repeater",
        }
    }

    fn label(self) -> &'static str {
        match self {
            Tab::History => "History",
            Tab::Intercept => "Intercept",
            Tab::Rules => "Rewrite Rules",
            Tab::Repeater => "WS Repeater",
        }
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum PayloadViewMode {
    #[default]
    Text,
    Hex,
}

#[derive(Default)]
pub struct State {
    pub tab: Tab,
    pub tabs_open: bool,
    pub history: history::State,
    pub intercept: intercept::State,
    pub rules: rules::State,
    pub repeater: repeater::State,
}

pub fn opened(app: &mut App, _act: &mut Act) {
    history::refresh_connections(app);
    history::refresh_frames(app);
    intercept::refresh(app);
    rules::load(app);
    repeater::refresh_frames(app);
}

pub fn refresh_proxy(app: &mut App) {
    intercept::refresh(app);
}

pub fn on_event(app: &mut App, _act: &mut Act, ev: &WorkspaceEvent) {
    match ev.kind {
        EventKind::WebSocketFrameCaptured => {
            history::refresh_connections(app);
            history::refresh_frames(app);
            if let Some(conn_id) = app.websockets.history.selected_connection {
                history::refresh_security(app, conn_id);
            }
            intercept::refresh(app);
            repeater::refresh_frames(app);
        }
        EventKind::TrafficInterceptPaused | EventKind::TrafficInterceptResolved => {
            intercept::refresh(app);
        }
        _ => {}
    }
}

fn set_tab(app: &mut App, tab: Tab) {
    app.websockets.tab = tab;
    match tab {
        Tab::History => {
            history::refresh_connections(app);
            history::refresh_frames(app);
        }
        Tab::Intercept => intercept::refresh(app),
        Tab::Rules => rules::load(app),
        Tab::Repeater => repeater::refresh_frames(app),
    }
}

pub fn view(app: &App, cx: &Cx) -> El<App> {
    let t = cx.theme();
    let tk = Tokens::of(t);
    let width = app.pane_width(cx, Pane::WebSockets);
    let size = Size::of(width);

    let tab_idx = Tab::ALL
        .iter()
        .position(|&x| x == app.websockets.tab)
        .unwrap_or(0);
    let labels = Tab::ALL.map(|tab| match tab {
        Tab::Intercept if !app.websockets.intercept.held.is_empty() => {
            format!("{} ({})", tab.label(), app.websockets.intercept.held.len())
        }
        _ => tab.label().to_string(),
    });
    let full_tabs_w: f32 = labels
        .iter()
        .map(|l| text_w(tk.text.label.size, l) + 2.0 * space::MD + space::XXS)
        .sum::<f32>()
        + space::SM;
    let tabs_size = if full_tabs_w > (width - 2.0 * tk.inset).max(0.0) {
        Size::Compact
    } else {
        size
    };
    let tabs_w = if tabs_size == Size::Compact {
        160.0
    } else {
        full_tabs_w
    };
    let tabs = ui::segmented("websockets-tabs", "WebSockets view", labels)
        .selected(Some(tab_idx))
        .on_select(|s: &mut App, _, i| {
            s.websockets.tabs_open = false;
            if let Some(&tab) = Tab::ALL.get(i) {
                set_tab(s, tab);
            }
        })
        .fold(tabs_size, app.websockets.tabs_open, |s: &mut App, open| {
            s.websockets.tabs_open = open;
        })
        .build(cx);

    let header = ui::toolbar("websockets-toolbar", width)
        .start(Item::new(tabs, tabs_w))
        .build(app, cx);

    let body = match app.websockets.tab {
        Tab::History => history::view(app, cx, size, width),
        Tab::Intercept => intercept::view(app, cx, size, width),
        Tab::Rules => rules::view(app, cx, size, width),
        Tab::Repeater => repeater::view(app, cx, size, width),
    };

    col()
        .key("websockets-pane")
        .w_full()
        .h_full()
        .child(header)
        .child(ui::divider(t))
        .child(
            col()
                .key(format!("websockets-body-{}", app.websockets.tab.id()))
                .w_full()
                .grow(1.0)
                .h(0.0)
                .child(body),
        )
}

// ---- Shared formatting & grid helpers ----------------------------------------------------

pub(super) fn control_w(t: &Theme, label: &str, icon: bool) -> f32 {
    let tk = Tokens::of(t);
    let glyph = if icon { tk.icon + space::SM } else { 0.0 };
    text_w(tk.text.body.size, label) + 2.0 * space::MD + glyph
}

#[derive(Clone, Copy, Debug, PartialEq)]
pub(super) enum W {
    Px(f32),
    Share(f32),
}

pub(super) fn fit(ink: &grid::Ink, column: usize, widest: &str) -> W {
    let before = if column == 0 { ink.inset } else { ink.pad };
    W::Px(ui::data_w(ink.size, widest) + before + ink.pad + space::XS)
}

fn sized(el: El<App>, w: W) -> El<App> {
    match w {
        W::Px(px) => el.w(px).shrink(0.0),
        W::Share(share) => el.w(0.0).grow(share).min_w(0.0),
    }
}

fn px(w: W) -> f32 {
    match w {
        W::Px(px) => px,
        W::Share(_) => 0.0,
    }
}

pub(super) fn table_head(key: &str, cx: &Cx, ink: &grid::Ink, cols: &[(&str, W)]) -> El<App> {
    col()
        .key(key.to_string())
        .w_full()
        .shrink(0.0)
        .child(
            row().w_full().h(ink.row_h).align(Align::Center).children(
                cols.iter().enumerate().map(|(i, (label, w))| {
                    sized(grid::header_cell(ink, i, px(*w), label, false), *w)
                }),
            ),
        )
        .child(ui::divider(cx.theme()))
}

pub(super) fn cell(ink: &grid::Ink, column: usize, w: W, inner: El<App>) -> El<App> {
    sized(grid::cell(ink, column, px(w), Some(inner)), w)
}

pub(super) fn table_row(
    key: impl Into<String>,
    ink: &grid::Ink,
    selected: bool,
    cells: impl IntoIterator<Item = El<App>>,
) -> El<App> {
    grid::row_of(ink, selected, None, 0.0, cells).key(key.into())
}

pub(super) fn words(ink: &grid::Ink, s: impl Into<String>, color: weft::Color) -> El<App> {
    let s = s.into();
    grid::data(ink, s.clone(), color)
        .family(Family::Text)
        .tooltip(s)
}

pub(super) fn data(ink: &grid::Ink, s: impl Into<String>, color: weft::Color) -> El<App> {
    let s = s.into();
    grid::data(ink, s.clone(), color).tooltip(s)
}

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
        return "(empty)".to_string();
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
            out.push('·');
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

pub(super) fn format_clock(ms: i64) -> String {
    let total_secs = ms.div_euclid(1000).rem_euclid(86_400);
    let rem_ms = ms.rem_euclid(1000);
    format!(
        "{:02}:{:02}:{:02}.{:03}",
        total_secs / 3600,
        (total_secs / 60) % 60,
        total_secs % 60,
        rem_ms
    )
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

pub(super) fn spaced_hex(hex: &str) -> String {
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

pub(super) fn text_to_hex(text: &str) -> String {
    let mut out = String::with_capacity(text.len() * 2);
    for b in text.as_bytes() {
        let _ = write!(out, "{b:02x}");
    }
    out
}

pub(super) fn hex_error(input: &str) -> Option<String> {
    let digits: Vec<u8> = input.bytes().filter(|b| !b.is_ascii_whitespace()).collect();
    if digits.iter().any(|b| !b.is_ascii_hexdigit()) {
        return Some("Hex may only contain 0-9 and a-f.".to_string());
    }
    if !digits.len().is_multiple_of(2) {
        return Some("Hex needs an even number of digits.".to_string());
    }
    None
}

pub(super) fn decode_hex(input: &str) -> Result<Vec<u8>, String> {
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
                .ok_or_else(|| format!("'{}' is not a hex byte.", String::from_utf8_lossy(pair)))
        })
        .collect()
}

pub(super) fn hex_to_text(input: &str) -> Option<String> {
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
            return Err(format!("Line {} needs the form \"Name: value\".", idx + 1));
        };
        let name = name.trim();
        if name.is_empty() {
            return Err(format!("Line {} needs a header name before ':'.", idx + 1));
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
    use penta_core::WorkspaceStore;
    use penta_proxy::{
        WsHandshakeAudit, WsMatchKind, WsRewriteRule, WsRuleDirection, analyze_ws_security,
        load_ws_rewrite_rules, save_ws_rewrite_rules,
    };

    use super::*;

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
            },
            WsRewriteRule {
                id: "r2".to_string(),
                enabled: false,
                direction: WsRuleDirection::Both,
                kind: WsMatchKind::Regex,
                pattern: r"token=([a-z0-9]+)".to_string(),
                replacement: "token=redacted".to_string(),
                comment: String::new(),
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
        }];
        assert!(save_ws_rewrite_rules(&store, &bad_regex).is_err());
    }

    #[test]
    fn frame_preview_and_hex_formatting_work_cleanly() {
        assert_eq!(format_frame_preview("", 40), "(empty)");
        assert_eq!(
            format_frame_preview("line1\nline2\t\x07end", 40),
            "line1 line2 ·end"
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
        use penta_proxy::WsOpcode;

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
