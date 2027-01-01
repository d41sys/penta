//! One side of an HTTP message, as React's `HttpMessageView` shows it: Pretty (the message
//! highlighted, a JSON body indented), Headers (start line and the shared headers table, see
//! [`super::headers`]), Raw (the text as it is) and Hex (offset, 16 bytes, ASCII, from the real
//! bytes).
//!
//! Every view of both sides is laid out once, off the UI thread, when the exchange is read
//! ([`DetailView::new`]); the view then builds only the lines in sight, each behind a `memo`.
//! With wrap on, Pretty and Raw lines and the Headers values break at the viewer's width
//! instead of scrolling sideways; Hex never wraps, its columns would no longer line up.

use std::sync::Arc;

use weft::{Align, Color, Cx, El, Family, Theme, col, list, memo, rich, row, span, text};

use super::token::{self, Found};
use super::{StateOf, headers, jwt};
use crate::App;
use ui::theme::{self, Syntax};
use ui::{self, FadeScroll, Tokens};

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
    /// The longest header name: what the Headers table's name column must fit.
    pub widest_name: String,
    pub hex: Vec<String>,
    /// "Showing 16384 / 90000 bytes" when the dump stops early.
    /// Bytes shown and held, when the hex dump was cut.
    pub hex_cut: Option<(usize, usize)>,
    /// The size of a body that is not text.
    pub binary_len: Option<usize>,
    /// "Binary body, N bytes. Switch to Hex to see it." for a body the text views cannot show.
    pub binary_note: Option<String>,
    /// The longest line of Pretty, Raw and Hex: what the lines' scroller must reach sideways.
    pub widest: [String; 3],
    /// The JWTs of a request: the Headers view starts with their section.
    pub tokens: Vec<Found>,
    /// The body's bytes as stored, shared with whoever read them: what the extra views read.
    pub body: Arc<Vec<u8>>,
}

pub struct DetailView {
    pub request: SideView,
    pub response: SideView,
}

impl DetailView {
    pub fn new(d: &crate::host::Detail, response_body: &Arc<Vec<u8>>) -> DetailView {
        DetailView {
            request: SideView {
                body: Arc::clone(&d.request_body),
                ..SideView::new(&d.request_text, &d.request_body, d.request_binary)
            },
            response: SideView {
                body: Arc::clone(response_body),
                ..SideView::new(&d.response_text, response_body, d.response_binary)
            },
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
        let (hex, hex_cut) = hex_dump(&bytes);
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

        let tokens = if start_line.starts_with("HTTP/") {
            Vec::new()
        } else {
            token::find(&raw_text)
        };

        SideView {
            tokens,
            empty: false,
            pretty,
            raw,
            start_line,
            widest_name: headers
                .iter()
                .map(|(k, _)| k)
                .max_by_key(|k| k.chars().count())
                .cloned()
                .unwrap_or_default(),
            headers,
            hex,
            hex_cut,
            binary_note: None,
            binary_len: binary.then_some(body.len()),
            widest,
            body: Arc::default(),
        }
    }

    /// Plain lines as the Pretty view shows them: an extra view's.
    pub fn of_lines(lines: Vec<String>) -> SideView {
        let widest = lines
            .iter()
            .max_by_key(|l| l.chars().count())
            .cloned()
            .unwrap_or_default();
        SideView {
            pretty: lines.into_iter().map(|l| vec![(l, Syntax::Val)]).collect(),
            widest: [widest, String::new(), String::new()],
            ..SideView::default()
        }
    }

    pub fn lines(&self, mode: Mode) -> usize {
        match mode {
            Mode::Pretty => self.pretty.len(),
            Mode::Raw => self.raw.len(),
            Mode::Hex => self.hex.len(),
            Mode::Headers => self.headers.len() + 1,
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
pub fn hex_dump(bytes: &[u8]) -> (Vec<String>, Option<(usize, usize)>) {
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
    let cut = (bytes.len() > shown.len()).then_some((shown.len(), bytes.len()));
    (lines, cut)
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
    size: f32,
    /// A text line's height, and the room either side of a code line.
    line_h: f32,
    lead: f32,
    inset: f32,
    semibold: u16,
    /// Lines break at the width instead of running on.
    wrap: bool,
    /// The Headers table's name column.
    name_w: f32,
    look: headers::Look,
}

impl Ink {
    fn of(t: &Theme, wrap: bool, name_w: f32) -> Ink {
        let tk = Tokens::of(t);
        Ink {
            syn: SYNTAX.map(|k| theme::syntax_color(t, k)),
            body: t.colors.text_body,
            size: tk.text.label.size,
            line_h: tk.text.label.line,
            lead: ui::space::XXS,
            inset: tk.inset,
            semibold: t.text.weight.semibold,
            wrap,
            name_w,
            look: headers::Look::of(t),
        }
    }

    fn of_syntax(&self, s: Syntax) -> Color {
        self.syn[SYNTAX.iter().position(|&k| k == s).unwrap_or(1)]
    }

    fn set(&self, e: El<App>) -> El<App> {
        let e = e
            .family(Family::Mono)
            .font_size(self.size)
            .line_height(self.line_h);
        if self.wrap { e } else { e.max_lines(1) }
    }

    fn mono(&self, s: impl Into<String>) -> El<App> {
        self.set(text(s)).color(self.body)
    }
}

/// Line `i` of `side` in `mode`, find's `marks` on it (relative to the line's start).
fn line(
    t: &Theme,
    side: &SideView,
    (mode, i): (Mode, usize),
    ink: Ink,
    key: String,
    marks: &[(std::ops::Range<usize>, bool)],
    start_line: &str,
) -> El<App> {
    // A hex dump's columns would not line up broken at a width.
    let ink = Ink {
        wrap: ink.wrap && mode != Mode::Hex,
        ..ink
    };
    // A wrapping line is the only child of a column: it takes the column's width and is as tall
    // as its words are at it (a row works its height out before it shares out its width).
    let base = if ink.wrap {
        col()
            .min_h(ink.line_h + 2.0 * ink.lead)
            .w_full()
            .shrink(0.0)
            .pad_xy(ink.inset, ink.lead)
    } else {
        row()
            .h(ink.line_h + 2.0 * ink.lead)
            .align(Align::Center)
            .pad_xy(ink.inset, 0.0)
    };
    // The words of a wrapping line take the row's width; a running line is as long as it is.
    let words = |e: El<App>| if ink.wrap { e.w_full() } else { e };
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
            base.child(words(body.key(key)))
        }
        Mode::Raw | Mode::Hex if !marks.is_empty() => {
            let line = match mode {
                Mode::Raw => side.raw.get(i),
                _ => side.hex.get(i),
            };
            base.child(words(marked(line.map_or("", String::as_str)).key(key)))
        }
        Mode::Raw => base.child(words(
            ink.mono(side.raw.get(i).cloned().unwrap_or_default())
                .key(key),
        )),
        Mode::Hex => base.child(words(
            ink.mono(side.hex.get(i).cloned().unwrap_or_default())
                .key(key),
        )),
        Mode::Headers => match i {
            0 => headers::read_row(
                &ink.look,
                &key,
                ink.name_w,
                ink.wrap,
                (start_line, &side.start_line),
                ink.of_syntax(Syntax::Kw),
            ),
            n => match side.headers.get(n - 1) {
                Some((k, v)) => {
                    headers::read_row(&ink.look, &key, ink.name_w, ink.wrap, (k, v), ink.look.name)
                }
                None => row(),
            },
        },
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
/// body, a cut dump) on top, the lines scrolling under it (both ways, or down only with `wrap`),
/// find's `marks` (over [`SideView::find_text`]) on them. `version` moves when the view, the
/// mode, the wrap or the appearance does. The Headers table takes no marks: its cells are cut
/// to their columns.
pub fn message(
    cx: &Cx,
    keys: Keys,
    view: Arc<DetailView>,
    request: bool,
    (mode, wrap, version): (Mode, bool, u64),
    marks: Option<ui::Marks>,
    jwt: Option<(jwt::State, StateOf)>,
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
    let look = headers::Look::of(t);
    let name_w = if mode == Mode::Headers {
        headers::name_w(
            &look,
            [cx.text("editor.start_line"), side.widest_name.as_str()],
        )
    } else {
        0.0
    };
    let ink = Ink::of(t, wrap, name_w);
    let tk = Tokens::of(t);
    // The JWT section is the Headers list's first row, over the table.
    let jwt = jwt.filter(|_| mode == Mode::Headers && !side.tokens.is_empty());
    let lead = usize::from(jwt.is_some());
    let count = side.lines(mode) + lead;
    let widest = side.widest(mode);
    let content_w = if widest.is_empty() || (wrap && mode != Mode::Hex) {
        0.0
    } else {
        ui::data_w(ink.size, widest) + 2.0 * ink.inset
    };
    let note = match mode {
        Mode::Hex => side.hex_cut.map(|(shown, total)| {
            cx.format("editor.hex_cut", &[("shown", &shown), ("total", &total)])
        }),
        Mode::Pretty | Mode::Raw => side
            .binary_len
            .map(|bytes| cx.format("editor.binary_body", &[("bytes", &bytes)]))
            .or_else(|| side.binary_note.clone()),
        Mode::Headers => None,
    };
    let mut out = col().key(keys.well.clone()).w_full().grow(1.0).h(0.0);
    if let Some(note) = note {
        out = out.child(
            row()
                .key(format!("{}-note", keys.well))
                .pad_xy(tk.inset, tk.gap)
                .child(ui::text::caption(t, note.clone()).tooltip(note)),
        );
    }
    let jwt_key = format!("{}-jwt", keys.well);
    let Keys {
        scroll,
        list: list_key,
        row: row_key,
        text: text_key,
        memo: memo_key,
        ..
    } = keys;
    let theme = t.clone();
    // Wrapping lines take the width they have; only the Hex dump still runs sideways.
    let lines = col().w_full().grow(1.0).h(0.0);
    let lines = if wrap && mode != Mode::Hex {
        lines.fade_scroll_y(cx, &scroll, ui::Surface::Well)
    } else {
        lines.fade_scroll(cx, &scroll, ui::Surface::Well)
    };
    let start_line: std::rc::Rc<str> = cx.text("editor.start_line").into();
    // Part of each line's memo: another language words the start line again.
    let worded = ui::text_version(&start_line);
    out.child(
        lines.pad_xy(0.0, tk.gap).child(
            list(
                list_key,
                count,
                // Keyed by place, the section the first row: the list holds its place by key, and
                // a view switched to Headers starts at its top.
                move |i| format!("{row_key}{i}"),
                move |_: &App, cx: &Cx, i| {
                    let Some(i) = i.checked_sub(lead) else {
                        let side = if request {
                            &view.request
                        } else {
                            &view.response
                        };
                        let tk = Tokens::of(cx.theme());
                        return col()
                            .w_full()
                            .pad_xy(tk.inset, tk.gap)
                            .children(jwt.as_ref().map(|(state, of)| {
                                jwt::section(
                                    cx,
                                    &jwt_key,
                                    &side.tokens,
                                    (state, Arc::clone(of)),
                                    None,
                                )
                            }));
                    };
                    let view = Arc::clone(&view);
                    let text_key = format!("{text_key}{i}");
                    let on = marks
                        .as_ref()
                        .and_then(|(m, lines)| lines.get(i).map(|r| m.within(r.clone())))
                        .unwrap_or_default();
                    let theme = theme.clone();
                    let start_line = std::rc::Rc::clone(&start_line);
                    memo(
                        format!("{memo_key}{i}"),
                        version ^ worded ^ ui::marks_version(&on),
                        move || {
                            let side = if request {
                                &view.request
                            } else {
                                &view.response
                            };
                            line(&theme, side, (mode, i), ink, text_key, &on, &start_line)
                        },
                    )
                },
            )
            .min_w(content_w),
        ),
    )
}

/// A message's memo version from the detail's revision, the mode, the wrap and the appearance.
pub fn version(rev: u64, mode: Mode, wrap: bool, t: &Theme) -> u64 {
    rev.wrapping_mul(32)
        + (mode as u64) * 4
        + u64::from(wrap) * 2
        + u64::from(t.scheme == weft::Scheme::Dark)
}

pub fn empty(t: &Theme, key: &str, words: &str) -> El<App> {
    centred(t, key, words, t.colors.text_muted)
}

/// [`empty`] in the danger colour: why there is no message.
pub fn failed(t: &Theme, key: &str, words: &str) -> El<App> {
    centred(t, key, words, t.colors.danger)
}

fn centred(t: &Theme, key: &str, words: &str, color: weft::Color) -> El<App> {
    col()
        .key(key.to_string())
        .w_full()
        .grow(1.0)
        .h(0.0)
        .pad(Tokens::of(t).inset)
        .center()
        .child(
            ui::text::body(t, words.to_string())
                .key(format!("{key}-empty"))
                .w_full()
                .color(color)
                .text_align(weft::TextAlign::Center),
        )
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
            Mode::Headers => {
                std::iter::repeat_n(String::new(), usize::from(!self.tokens.is_empty()))
                    .chain(std::iter::once(self.start_line.clone()))
                    .chain(self.headers.iter().map(|(k, v)| format!("{k}: {v}")))
                    .collect::<Vec<_>>()
                    .join("\n")
            }
        }
    }
}
