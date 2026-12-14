//! The request and response under the grid, as React's `HttpMessageView` shows them: Pretty
//! (the message highlighted, a JSON body indented), Headers (start line and a name/value
//! table), Raw (the text as it is) and Hex (offset, 16 bytes, ASCII, from the real bytes).
//!
//! Every view of both sides is laid out once, off the UI thread, when the exchange is read
//! ([`DetailView::new`]); the view then builds only the lines in sight, each behind a `memo`.

use std::sync::Arc;

use weft::kit::{ContextMenu, ContextMenuModel, Tone};
use weft::{Align, Color, Cx, El, Family, Theme, col, el, list, memo, rich, row, span, text};

use super::host::HistoryDetail;
use super::{Open, State};
use crate::App;
use crate::panes::Pane;
use crate::theme::{self, Syntax};
use crate::ui::{self, FadeScroll, Size, Tokens};

/// Bytes the Hex view dumps at most (`MAX_HEX_DUMP_BYTES`).
const MAX_HEX_BYTES: usize = 16_384;

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum Mode {
    #[default]
    Pretty,
    Headers,
    Raw,
    Hex,
}

impl Mode {
    pub const ALL: [Mode; 4] = [Mode::Pretty, Mode::Headers, Mode::Raw, Mode::Hex];

    pub fn label(self) -> &'static str {
        match self {
            Mode::Pretty => "Pretty",
            Mode::Headers => "Headers",
            Mode::Raw => "Raw",
            Mode::Hex => "Hex",
        }
    }
}

/// A run of a highlighted line.
pub type Run = (String, Syntax);

/// One side of an exchange, laid out for each view.
#[derive(Default)]
pub struct SideView {
    /// No message on this side (no response).
    pub empty: bool,
    pub pretty: Vec<Vec<Run>>,
    pub raw: Vec<String>,
    pub start_line: String,
    pub headers: Vec<(String, String)>,
    pub hex: Vec<String>,
    /// "Showing 16384 / 90000 bytes" when the dump stops early.
    pub hex_note: Option<String>,
    /// "Binary body, N bytes. Switch to Hex to see it." for a body the text views cannot show.
    pub binary_note: Option<String>,
    /// The longest line of Pretty, Raw and Hex: what the lines' scroller must reach sideways.
    pub widest: [String; 3],
}

pub struct DetailView {
    pub request: SideView,
    pub response: SideView,
}

impl DetailView {
    pub fn new(d: &crate::host::Detail, response_body: &[u8]) -> DetailView {
        DetailView {
            request: SideView::new(&d.request_text, &d.request_body, d.request_binary),
            response: SideView::new(&d.response_text, response_body, d.response_binary),
        }
    }
}

impl SideView {
    /// `text` is the message as the host rebuilt it (head, blank line, body as text); `body`
    /// the stored body bytes; `binary` when the text carries a size note instead of the body.
    pub fn new(text: &str, body: &[u8], binary: bool) -> SideView {
        if text.is_empty() {
            return SideView {
                empty: true,
                ..SideView::default()
            };
        }
        let (head, body_text) = match text.find("\n\n") {
            Some(at) => (&text[..at], &text[at + 2..]),
            None => (text, ""),
        };
        let shown = if binary { "" } else { body_text };
        let raw_text = format!("{head}\n\n{shown}");
        let mut lines = head.lines();
        let start_line = lines.next().unwrap_or_default().to_string();
        let headers: Vec<(String, String)> = lines
            .filter_map(|l| {
                let colon = l.find(':').filter(|&c| c > 0)?;
                Some((
                    l[..colon].trim().to_string(),
                    l[colon + 1..].trim().to_string(),
                ))
            })
            .collect();

        let mut pretty = Vec::with_capacity(headers.len() + 8);
        pretty.push(start_runs(&start_line));
        for (k, v) in &headers {
            pretty.push(vec![
                (k.clone(), Syntax::Key),
                (": ".to_string(), Syntax::Punct),
                (v.clone(), Syntax::Val),
            ]);
        }
        if !shown.trim().is_empty() {
            pretty.push(Vec::new());
            match pretty_json(shown) {
                Some(json) => pretty.extend(json),
                None => pretty.extend(shown.lines().map(|l| vec![(l.to_string(), Syntax::Val)])),
            }
        }

        let mut bytes = Vec::with_capacity(head.len() + 2 + body.len());
        bytes.extend_from_slice(head.as_bytes());
        bytes.extend_from_slice(b"\n\n");
        bytes.extend_from_slice(body);
        let (hex, hex_note) = hex_dump(&bytes);
        let raw: Vec<String> = raw_text.lines().map(str::to_string).collect();
        let longest = |lines: &mut dyn Iterator<Item = String>| {
            lines.max_by_key(|l| l.chars().count()).unwrap_or_default()
        };
        let widest = [
            longest(
                &mut pretty
                    .iter()
                    .map(|runs| runs.iter().map(|(s, _)| s.as_str()).collect()),
            ),
            longest(&mut raw.iter().cloned()),
            hex.first().cloned().unwrap_or_default(),
        ];

        SideView {
            empty: false,
            pretty,
            raw,
            start_line,
            headers,
            hex,
            hex_note,
            binary_note: binary.then(|| {
                format!(
                    "Binary body, {} bytes. Switch to Hex to see it.",
                    body.len()
                )
            }),
            widest,
        }
    }

    pub fn lines(&self, mode: Mode) -> usize {
        match mode {
            Mode::Pretty => self.pretty.len(),
            Mode::Raw => self.raw.len(),
            Mode::Hex => self.hex.len(),
            Mode::Headers => self.headers.len() + 2,
        }
    }

    /// The longest line of `mode`; empty for Headers, whose table fits the width it has.
    fn widest(&self, mode: Mode) -> &str {
        match mode {
            Mode::Pretty => &self.widest[0],
            Mode::Raw => &self.widest[1],
            Mode::Hex => &self.widest[2],
            Mode::Headers => "",
        }
    }
}

/// `highlightHttpLines`' start line: method (or version) as a command, the target as a URL
/// (or the code as a number), the rest as a comment.
fn start_runs(line: &str) -> Vec<Run> {
    let mut parts = line.splitn(3, ' ');
    let first = parts.next().unwrap_or_default();
    let response = first.starts_with("HTTP");
    let mut runs = vec![(
        first.to_string(),
        if response { Syntax::Kw } else { Syntax::Cmd },
    )];
    if let Some(second) = parts.next() {
        runs.push((
            format!(" {second}"),
            if response { Syntax::Num } else { Syntax::Url },
        ));
    }
    if let Some(rest) = parts.next() {
        runs.push((format!(" {rest}"), Syntax::Comment));
    }
    runs
}

/// A JSON text indented by two spaces with its keys in their order (`JSON.stringify(v, null,
/// 2)`), highlighted as `highlightJsonLine` does; `None` when the text is not JSON.
pub fn pretty_json(src: &str) -> Option<Vec<Vec<Run>>> {
    let src = src.trim();
    if !(src.starts_with('{') || src.starts_with('[')) {
        return None;
    }
    serde_json::from_str::<serde::de::IgnoredAny>(src).ok()?;
    let chars: Vec<char> = src.chars().collect();
    let mut out: Vec<Vec<Run>> = vec![Vec::new()];
    let mut depth = 0usize;
    let mut i = 0;
    let next_solid = |from: usize| chars[from..].iter().copied().find(|c| !c.is_whitespace());
    fn push(out: &mut [Vec<Run>], s: String, syn: Syntax) {
        if let Some(line) = out.last_mut() {
            line.push((s, syn));
        }
    }
    let newline = |out: &mut Vec<Vec<Run>>, depth: usize| {
        out.push(Vec::new());
        if depth > 0 {
            push(out, "  ".repeat(depth), Syntax::Punct);
        }
    };
    while i < chars.len() {
        let c = chars[i];
        match c {
            c if c.is_whitespace() => i += 1,
            '{' | '[' => {
                let close = if c == '{' { '}' } else { ']' };
                if next_solid(i + 1) == Some(close) {
                    push(&mut out, format!("{c}{close}"), Syntax::Punct);
                    i += 1;
                    while chars[i] != close {
                        i += 1;
                    }
                    i += 1;
                } else {
                    push(&mut out, c.to_string(), Syntax::Punct);
                    depth += 1;
                    newline(&mut out, depth);
                    i += 1;
                }
            }
            '}' | ']' => {
                depth = depth.saturating_sub(1);
                newline(&mut out, depth);
                push(&mut out, c.to_string(), Syntax::Punct);
                i += 1;
            }
            ',' => {
                push(&mut out, ",".to_string(), Syntax::Punct);
                newline(&mut out, depth);
                i += 1;
            }
            ':' => {
                push(&mut out, ": ".to_string(), Syntax::Punct);
                i += 1;
            }
            '"' => {
                let start = i;
                i += 1;
                while i < chars.len() && chars[i] != '"' {
                    i += if chars[i] == '\\' { 2 } else { 1 };
                }
                i = (i + 1).min(chars.len());
                let s: String = chars[start..i].iter().collect();
                let key = next_solid(i) == Some(':');
                push(&mut out, s, if key { Syntax::Key } else { Syntax::Str });
            }
            _ => {
                let start = i;
                while i < chars.len()
                    && !matches!(chars[i], ',' | '}' | ']' | ':')
                    && !chars[i].is_whitespace()
                {
                    i += 1;
                }
                let s: String = chars[start..i].iter().collect();
                let syn = if matches!(s.as_str(), "true" | "false" | "null") {
                    Syntax::Kw
                } else {
                    Syntax::Num
                };
                push(&mut out, s, syn);
            }
        }
    }
    Some(out)
}

/// `formatHexDump`: `offset  8 bytes  8 bytes  |ascii|` lines of at most [`MAX_HEX_BYTES`].
fn hex_dump(bytes: &[u8]) -> (Vec<String>, Option<String>) {
    use std::fmt::Write as _;
    let shown = &bytes[..bytes.len().min(MAX_HEX_BYTES)];
    let lines = shown
        .chunks(16)
        .enumerate()
        .map(|(n, chunk)| {
            let mut line = String::with_capacity(80);
            let _ = write!(line, "{:08x}  ", n * 16);
            for i in 0..16 {
                match chunk.get(i) {
                    Some(b) => {
                        let _ = write!(line, "{b:02x}");
                    }
                    None => line.push_str("  "),
                }
                line.push_str(match i {
                    7 => "  ",
                    15 => "",
                    _ => " ",
                });
            }
            line.push_str("  |");
            line.extend(chunk.iter().map(|&b| {
                if (0x20..=0x7e).contains(&b) {
                    b as char
                } else {
                    '.'
                }
            }));
            line.push('|');
            line
        })
        .collect();
    let note = (bytes.len() > shown.len()).then(|| {
        format!(
            "Hex view truncated ({} / {} bytes)",
            shown.len(),
            bytes.len()
        )
    });
    (lines, note)
}

const SYNTAX: [Syntax; 10] = [
    Syntax::Key,
    Syntax::Val,
    Syntax::Str,
    Syntax::Num,
    Syntax::Kw,
    Syntax::Cmd,
    Syntax::Flag,
    Syntax::Url,
    Syntax::Punct,
    Syntax::Comment,
];

/// The colours a line needs, copied out of the theme so a `memo` can own them.
#[derive(Clone, Copy)]
struct Ink {
    syn: [Color; 10],
    body: Color,
    muted: Color,
    line: Color,
    size: f32,
    /// A text line's height, and the room either side of a code line and a table row.
    line_h: f32,
    lead: f32,
    row_lead: f32,
    inset: f32,
    gap: f32,
    semibold: u16,
}

impl Ink {
    fn of(t: &Theme) -> Ink {
        let tk = Tokens::of(t);
        Ink {
            syn: SYNTAX.map(|k| theme::syntax_color(t, k)),
            body: t.colors.text_body,
            muted: t.colors.text_muted,
            line: ui::color::hairline(t),
            size: tk.text.label.size,
            line_h: tk.text.label.line,
            lead: ui::space::XXS,
            row_lead: ui::space::XS,
            inset: tk.inset,
            gap: tk.block,
            semibold: t.text.weight.semibold,
        }
    }

    fn of_syntax(&self, s: Syntax) -> Color {
        self.syn[SYNTAX.iter().position(|&k| k == s).unwrap_or(1)]
    }

    fn set(&self, e: El<App>) -> El<App> {
        e.family(Family::Mono)
            .font_size(self.size)
            .line_height(self.line_h)
            .max_lines(1)
    }

    fn mono(&self, s: impl Into<String>) -> El<App> {
        self.set(text(s)).color(self.body)
    }
}

/// Line `i` of `side` in `mode`, find's `marks` on it (relative to the line's start).
fn line(
    t: &Theme,
    side: &SideView,
    mode: Mode,
    i: usize,
    ink: Ink,
    key: String,
    marks: &[(std::ops::Range<usize>, bool)],
) -> El<App> {
    let base = row()
        .h(ink.line_h + 2.0 * ink.lead)
        .align(Align::Center)
        .pad_xy(ink.inset, 0.0);
    // A plain line with marks over it: the runs split at the marks.
    let marked = |words: &str| ink.set(rich(ui::marked_spans(t, [(words, ink.body)], marks)));
    match mode {
        Mode::Pretty => {
            let runs = side.pretty.get(i).map(Vec::as_slice).unwrap_or_default();
            let body = if runs.is_empty() {
                ink.mono(" ")
            } else if !marks.is_empty() {
                ink.set(rich(ui::marked_spans(
                    t,
                    runs.iter().map(|(s, k)| (s.as_str(), ink.of_syntax(*k))),
                    marks,
                )))
            } else {
                ink.set(rich(runs.iter().map(|(s, k)| {
                    let sp = span(s.clone()).color(ink.of_syntax(*k));
                    if *k == Syntax::Cmd {
                        sp.weight(ink.semibold)
                    } else {
                        sp
                    }
                })))
            };
            base.child(body.key(key))
        }
        Mode::Raw | Mode::Hex if !marks.is_empty() => {
            let words = match mode {
                Mode::Raw => side.raw.get(i),
                _ => side.hex.get(i),
            };
            base.child(marked(words.map_or("", String::as_str)).key(key))
        }
        Mode::Raw => base.child(
            ink.mono(side.raw.get(i).cloned().unwrap_or_default())
                .key(key),
        ),
        Mode::Hex => base.child(
            ink.mono(side.hex.get(i).cloned().unwrap_or_default())
                .key(key),
        ),
        Mode::Headers => {
            let (name, value, name_ink, head) = match i {
                0 => ("Header".to_string(), "Value".to_string(), ink.muted, true),
                1 => (
                    "Start line".to_string(),
                    side.start_line.clone(),
                    ink.of_syntax(Syntax::Kw),
                    false,
                ),
                n => match side.headers.get(n - 2) {
                    Some((k, v)) => (k.clone(), v.clone(), ink.of_syntax(Syntax::Key), false),
                    None => (String::new(), String::new(), ink.body, false),
                },
            };
            // A cell's words end in an ellipsis where they do not fit, all of them in a tooltip.
            let cell = |s: String, c: Color| {
                let e = ink
                    .set(text(s.clone()))
                    .family(if head { Family::Text } else { Family::Mono })
                    .color(c)
                    .w_full();
                if head { e } else { e.tooltip(s) }
            };
            row()
                .h(ink.line_h + 2.0 * ink.row_lead)
                .w_full()
                .align(Align::Center)
                .pad_xy(ink.inset, 0.0)
                .gap(ink.gap)
                .child(
                    el().absolute()
                        .left(0.0)
                        .right(0.0)
                        .bottom(0.0)
                        .h(1.0)
                        .fill(ink.line),
                )
                .child(
                    row()
                        .w(0.0)
                        .grow(36.0)
                        .clip()
                        .child(cell(name, name_ink).key(format!("{key}-n"))),
                )
                .child(row().w(0.0).grow(64.0).clip().child(
                    cell(value, if head { ink.muted } else { ink.body }).key(format!("{key}-v")),
                ))
        }
    }
}

/// The keys a message's lines take: the well (its note `{well}-note`), the scroller and the
/// list, and line `i`'s row `{row}{i}`, text `{text}{i}` and memo `{memo}{i}`.
pub struct Keys {
    pub well: String,
    pub scroll: String,
    pub list: String,
    pub row: String,
    pub text: String,
    pub memo: String,
}

/// One side's lines in `mode` in a well, built as they come into sight: the note (a binary
/// body, a cut dump) on top, the lines scrolling both ways under it, find's `marks` (over
/// [`SideView::find_text`]) on them. `version` moves when the view, the mode or the appearance
/// does. The Headers table takes no marks: its cells are cut to their columns.
pub fn message(
    cx: &Cx,
    keys: Keys,
    view: Arc<DetailView>,
    request: bool,
    mode: Mode,
    version: u64,
    marks: Option<ui::Marks>,
) -> El<App> {
    let t = cx.theme();
    let side = if request {
        &view.request
    } else {
        &view.response
    };
    // Where each line starts in the text find searched.
    let marks = marks.filter(|_| mode != Mode::Headers).map(|m| {
        let lens: Vec<usize> = (0..side.lines(mode))
            .map(|i| match mode {
                Mode::Pretty => side.pretty[i].iter().map(|(s, _)| s.len()).sum(),
                Mode::Raw => side.raw[i].len(),
                _ => side.hex[i].len(),
            })
            .collect();
        (
            std::rc::Rc::new(m),
            std::rc::Rc::<[_]>::from(ui::line_ranges(lens)),
        )
    });
    let ink = Ink::of(t);
    let tk = Tokens::of(t);
    let count = side.lines(mode);
    let widest = side.widest(mode);
    let content_w = if widest.is_empty() {
        0.0
    } else {
        ui::data_w(ink.size, widest) + 2.0 * ink.inset
    };
    let note = match mode {
        Mode::Hex => side.hex_note.clone(),
        Mode::Pretty | Mode::Raw => side.binary_note.clone(),
        Mode::Headers => None,
    };
    let mut out = col()
        .key(keys.well.clone())
        .w_full()
        .grow(1.0)
        .h(0.0)
        .fill(ui::color::well(t));
    if let Some(note) = note {
        out = out.child(
            row()
                .key(format!("{}-note", keys.well))
                .pad_xy(tk.inset, tk.gap)
                .child(ui::text::caption(t, note.clone()).tooltip(note)),
        );
    }
    let Keys {
        scroll,
        list: list_key,
        row: row_key,
        text: text_key,
        memo: memo_key,
        ..
    } = keys;
    let theme = t.clone();
    out.child(
        col()
            .w_full()
            .grow(1.0)
            .h(0.0)
            .fade_scroll(cx, &scroll, ui::Surface::Well)
            .pad_xy(0.0, tk.gap)
            .child(
                list(
                    list_key,
                    count,
                    move |i| format!("{row_key}{i}"),
                    move |_: &App, _: &Cx, i| {
                        let view = Arc::clone(&view);
                        let text_key = format!("{text_key}{i}");
                        let on = marks
                            .as_ref()
                            .and_then(|(m, lines)| lines.get(i).map(|r| m.within(r.clone())))
                            .unwrap_or_default();
                        let theme = theme.clone();
                        memo(
                            format!("{memo_key}{i}"),
                            version ^ ui::marks_version(&on),
                            move || {
                                let side = if request {
                                    &view.request
                                } else {
                                    &view.response
                                };
                                line(&theme, side, mode, i, ink, text_key, &on)
                            },
                        )
                    },
                )
                .min_w(content_w),
            ),
    )
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Which {
    Request,
    Response,
}

impl Which {
    fn id(self) -> &'static str {
        match self {
            Which::Request => "request",
            Which::Response => "response",
        }
    }
}

/// The lines of one side, built as they come into sight.
fn body(app: &App, cx: &Cx, which: Which) -> El<App> {
    let h = &app.history;
    let key = format!("history-{}-view", which.id());
    let empty_text = match which {
        Which::Request => "Select an exchange to inspect its request.",
        Which::Response => "Select an exchange to inspect its response.",
    };
    let t = cx.theme();
    let shown = h.detail.as_ref().filter(|_| h.selected().is_some());
    let Some(view) = shown.map(|d| Arc::clone(&d.view)) else {
        return empty(t, &key, empty_text);
    };
    let side = match which {
        Which::Request => &view.request,
        Which::Response => &view.response,
    };
    if side.empty {
        return empty(t, &key, empty_text);
    }
    let mode = match which {
        Which::Request => h.request_mode,
        Which::Response => h.response_mode,
    };
    let version = version(h.detail_rev, mode, t);
    let id = which.id();
    let keys = Keys {
        scroll: format!("{key}-scroll"),
        list: format!("{key}-lines"),
        row: format!("{key}-l"),
        text: format!("history-{id}-t"),
        memo: format!("history-{id}-m"),
        well: key,
    };
    let marks =
        crate::shell::find::marks(app, Pane::History, usize::from(which == Which::Response));
    message(
        cx,
        keys,
        view,
        which == Which::Request,
        mode,
        version,
        marks,
    )
}

/// A message's memo version from the detail's revision, the mode and the appearance.
pub fn version(rev: u64, mode: Mode, t: &Theme) -> u64 {
    rev.wrapping_mul(16) + (mode as u64) * 2 + u64::from(t.scheme == weft::Scheme::Dark)
}

pub fn empty(t: &Theme, key: &str, words: &str) -> El<App> {
    col()
        .key(key.to_string())
        .w_full()
        .grow(1.0)
        .h(0.0)
        .pad(Tokens::of(t).inset)
        .fill(ui::color::well(t))
        .center()
        .child(
            ui::text::body(t, words.to_string())
                .key(format!("{key}-empty"))
                .w_full()
                .color(t.colors.text_muted)
                .text_align(weft::TextAlign::Center),
        )
}

/// A side's header, one compact row: its title, the response's status, and its view tabs (a
/// menu when the side is `size` compact).
fn header(app: &App, cx: &Cx, which: Which, size: Size) -> El<App> {
    let t = cx.theme();
    let tk = Tokens::of(t);
    let h = &app.history;
    let mut head = row()
        .key(format!("history-{}-head", which.id()))
        .w_full()
        .shrink(0.0)
        .h(tk.control_h + 2.0 * ui::space::XS)
        .pad_xy(tk.inset, 0.0)
        .gap(tk.gap)
        .align(Align::Center)
        .child(
            ui::text::body_strong(
                t,
                match which {
                    Which::Request => "Request",
                    Which::Response => "Response",
                },
            )
            .shrink(0.0),
        );
    // The one text that may be long (a failure's reason) takes the room left and is cut.
    let mut grows = false;
    let record = h.selected_row().map(|r| &r.record);
    if let (Which::Response, Some(r)) = (which, record) {
        if r.status_code > 0 {
            let tone = match r.status_code {
                500.. => Tone::Danger,
                400..=499 => Tone::Warning,
                300..=399 => Tone::Accent,
                _ => Tone::Success,
            };
            let status = format!("HTTP {}", r.status_code);
            head = head.child(
                ui::tag(cx, status.clone(), tone)
                    .key("history-response-status")
                    .label(status)
                    .shrink(0.0),
            );
        }
        let state = match r.state {
            penta_core::TrafficState::Pending => {
                Some("pending: waiting for the response".to_string())
            }
            penta_core::TrafficState::Complete if r.status_code == 0 => {
                Some("no response".to_string())
            }
            penta_core::TrafficState::Complete => None,
            s if r.state_reason.is_empty() => Some(s.as_db_str().to_string()),
            s => Some(format!("{}: {}", s.as_db_str(), r.state_reason)),
        };
        if let Some(state) = state {
            grows = true;
            head = head.child(
                ui::text::data_muted(t, state.clone())
                    .key("history-response-state")
                    .tooltip(state)
                    .w(0.0)
                    .grow(1.0),
            );
        }
    }
    if !grows {
        head = head.child(el().grow(1.0));
    }
    let (key, label, mode, open, set): (_, _, _, _, fn(&mut State, Mode)) = match which {
        Which::Request => (
            "history-request-mode",
            "Request view",
            h.request_mode,
            Open::RequestMode,
            |s, m| s.request_mode = m,
        ),
        Which::Response => (
            "history-response-mode",
            "Response view",
            h.response_mode,
            Open::ResponseMode,
            |s, m| s.response_mode = m,
        ),
    };
    head.child(
        ui::segmented(key, label, Mode::ALL.map(Mode::label))
            .selected(Mode::ALL.iter().position(|&m| m == mode))
            .on_select(move |s: &mut App, _, i| {
                s.history.open = None;
                if let Some(&m) = Mode::ALL.get(i) {
                    set(&mut s.history, m);
                }
            })
            .fold(size, h.open == Some(open), move |s: &mut App, on| {
                s.history.open = on.then_some(open);
            })
            .build(cx)
            .shrink(0.0),
    )
}

/// One side: header over its lines; `size` is the side's own width class.
pub fn side(app: &App, cx: &Cx, request: bool, size: Size) -> El<App> {
    let which = if request {
        Which::Request
    } else {
        Which::Response
    };
    let h = &app.history;
    let (model, get): (_, fn(&mut App) -> &mut ContextMenuModel) = match which {
        Which::Request => (&h.request_menu, |s| &mut s.history.request_menu),
        Which::Response => (&h.response_menu, |s| &mut s.history.response_menu),
    };
    // The shown exchange's message menu, built only while it is open.
    let shown = h
        .detail
        .as_ref()
        .filter(|_| h.selected().is_some())
        .map(|d| d.detail.record.id);
    let items = match shown.filter(|_| model.is_open()) {
        Some(id) => super::actions::menu(app, cx, id),
        None => Vec::new(),
    };
    let mut lines = body(app, cx, which);
    if shown.is_some() {
        lines = ContextMenu::new(format!("history-{}-menu", which.id()), lines)
            .items(items)
            .bind(model, get)
            .build(cx);
    }
    col()
        .key(format!("history-{}", which.id()))
        .w_full()
        .h_full()
        .child(header(app, cx, which, size))
        .child(ui::divider(cx.theme()))
        .child(lines)
}

/// The detail just read becomes the shown one.
pub fn show(app: &mut App, d: HistoryDetail) {
    let h = &mut app.history;
    h.detail_rev = h.detail_rev.wrapping_add(1);
    h.detail = Some(d);
}

impl SideView {
    /// The side as find reads it in `mode`: one line per line of the list [`message`] shows,
    /// so line `n` is the list's row `n` (the Headers table's head row is an empty line).
    pub fn find_text(&self, mode: Mode) -> String {
        match mode {
            Mode::Pretty => self
                .pretty
                .iter()
                .map(|runs| runs.iter().map(|(s, _)| s.as_str()).collect::<String>())
                .collect::<Vec<_>>()
                .join("\n"),
            Mode::Raw => self.raw.join("\n"),
            Mode::Hex => self.hex.join("\n"),
            Mode::Headers => ["", self.start_line.as_str()]
                .into_iter()
                .map(str::to_string)
                .chain(self.headers.iter().map(|(k, v)| format!("{k}: {v}")))
                .collect::<Vec<_>>()
                .join("\n"),
        }
    }
}

/// The shown request or response as find reads it, built when called; `None` while there is
/// none.
pub(crate) fn find_text(app: &App, request: bool) -> Option<impl Fn() -> String + '_> {
    let h = &app.history;
    let d = h.detail.as_ref().filter(|_| h.selected().is_some())?;
    let (side, mode) = if request {
        (&d.view.request, h.request_mode)
    } else {
        (&d.view.response, h.response_mode)
    };
    (!side.empty).then_some(move || side.find_text(mode))
}
