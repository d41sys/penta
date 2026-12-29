//! The shapes of a workbench tool (Blue team and crypto, Privacy, Policy and GRC): its input
//! beside its result with a divider to drag, the summary line, notes and states of a region,
//! a chosen row's detail, a preview well and an options row.

use weft::kit::Tone;
use weft::{Act, Align, Color, Cx, El, Theme, col, row, wrap_row};

use super::scroll::{FadeScroll, Surface};
use super::split::{Axis, DIVIDER, SplitState, split};
use super::tokens::{Tokens, space};

/// The input's width beside its result, the range its divider moves it in, and the least the
/// result keeps beside it.
const INPUT_W: f32 = 400.0;
const INPUT_MIN_W: f32 = 300.0;
const INPUT_MAX_W: f32 = 640.0;
const RESULT_MIN_W: f32 = 420.0;
/// The input's height over its result in a narrow pane, and the range it moves in.
const INPUT_H: f32 = 260.0;
const INPUT_MIN_H: f32 = 140.0;
const INPUT_MAX_H: f32 = 480.0;
/// The tallest a preview in a result grows before it scrolls inside.
const PREVIEW_H: f32 = 320.0;
/// A short label's width before its control in an options row.
const OPTION_LABEL_W: f32 = 96.0;
/// The widest a summary figure grows: a digest is cut under its tooltip.
const STAT_MAX_W: f32 = 240.0;

/// Where a tool's input meets its result: beside it, or over it in a narrow pane. Each keeps
/// its own divider.
#[derive(Debug, Clone, Copy, Default, PartialEq)]
pub struct Splits {
    pub side: SplitState,
    pub top: SplitState,
}

impl Splits {
    /// Whether the input sits beside its result in a pane `width` wide.
    fn side_by_side(width: f32) -> bool {
        width >= INPUT_MIN_W + DIVIDER + RESULT_MIN_W
    }

    fn split(&self, key: &str, label: &str, (w, h): (f32, f32)) -> super::Split {
        if Self::side_by_side(w) {
            split(key, label, &self.side, (w, h))
                .initial_px(INPUT_W)
                .min(INPUT_MIN_W, RESULT_MIN_W)
                .max_first(INPUT_MAX_W)
        } else {
            split(key, label, &self.top, (w, h))
                .axis(Axis::Vertical)
                .initial_px(INPUT_H)
                .min(INPUT_MIN_H, INPUT_MIN_H)
                .max_first(INPUT_MAX_H)
        }
    }

    /// The input's width beside or over its result in a pane `width` wide.
    pub fn input_w(&self, width: f32) -> f32 {
        self.split("", "", (width, 0.0)).layout().first.0
    }

    /// The result's width beside or under its input.
    pub fn result_w(&self, width: f32) -> f32 {
        self.split("", "", (width, 0.0)).layout().second.0
    }

    /// A tool filling `span`: `input` beside `result` with a divider to drag, or over it in a
    /// narrow pane; `get` finds these splits in the state.
    pub fn build<S: 'static>(
        &self,
        cx: &Cx,
        key: &str,
        span: (f32, f32),
        input: El<S>,
        result: El<S>,
        get: fn(&mut S) -> &mut Splits,
    ) -> El<S> {
        let side = Self::side_by_side(span.0);
        self.split(key, cx.text("ui.resize_input_result"), span)
            .build(cx, input, result, move |s| {
                let splits = get(s);
                if side {
                    &mut splits.side
                } else {
                    &mut splits.top
                }
            })
            .grow(1.0)
            .h(0.0)
    }
}

/// The width a select needs for its longest option, at most `max`.
pub fn select_w(t: &Theme, options: &[&str], max: f32) -> f32 {
    let size = Tokens::of(t).text.label.size;
    let words = options
        .iter()
        .map(|o| super::text_w(size, o))
        .fold(0.0, f32::max);
    let (start, end) = super::controls::SELECT_CHROME;
    (words + start + end).min(max)
}

/// The ink of a tone in running words and table cells.
pub fn tone_ink(t: &Theme, tone: Tone) -> Color {
    match tone {
        Tone::Danger => t.colors.danger,
        Tone::Warning => t.colors.warning,
        Tone::Success => t.colors.success,
        _ => t.colors.text_body,
    }
}

/// The tone a stored severity reads in: critical and high danger, medium warning, low accent,
/// anything else (info, unknown) neutral.
pub fn severity_tone(severity: &str) -> Tone {
    match severity.trim().to_ascii_lowercase().as_str() {
        "critical" | "crit" | "high" => Tone::Danger,
        "medium" | "med" => Tone::Warning,
        "low" => Tone::Accent,
        _ => Tone::Neutral,
    }
}

/// A summary line: a few figures, each its label then its value in its tone's ink.
pub fn summary<'a, S: 'static>(
    cx: &Cx,
    key: &str,
    items: impl IntoIterator<Item = (&'a str, String, Tone)>,
) -> El<S> {
    let t = cx.theme();
    let tk = Tokens::of(t);
    let mut line = wrap_row()
        .key(key)
        .w_full()
        .shrink(0.0)
        .pad_xy(tk.inset, tk.block)
        .gap(space::LG)
        .align(Align::Center);
    for (label, value, tone) in items {
        line = line.child(
            row()
                .gap(space::XS)
                .align(Align::Center)
                .min_w(0.0)
                .child(super::text::label(t, label).shrink(0.0))
                .child(
                    super::text::body(t, value.clone())
                        .tabular_nums()
                        .max_lines(1)
                        .color(tone_ink(t, tone))
                        .min_w(0.0)
                        .max_w(STAT_MAX_W)
                        .tooltip(value),
                ),
        );
    }
    line
}

/// What a region says while it is empty or busy, and the one action that fills it.
pub fn note<S: 'static>(cx: &Cx, key: &str, words: &str, action: Option<El<S>>) -> El<S> {
    let t = cx.theme();
    let tk = Tokens::of(t);
    row()
        .key(key)
        .w_full()
        .shrink(0.0)
        .pad_xy(tk.inset, tk.block)
        .gap(tk.gap)
        .align(Align::Center)
        .child(
            super::text::body(t, words)
                .color(t.colors.text_muted)
                .grow(1.0)
                .min_w(0.0),
        )
        .children(action)
}

/// What failed in a result, on the inset, and Try again (`<key>-retry`) beside it.
pub fn failed<S: 'static>(
    cx: &Cx,
    key: &str,
    message: &str,
    retry: impl Fn(&mut S, &mut Act) + 'static,
) -> El<S> {
    let tk = Tokens::of(cx.theme());
    col()
        .w_full()
        .shrink(0.0)
        .pad_xy(tk.inset, tk.block)
        .child(super::error_line(cx, key, message, retry))
}

/// The words of a chosen row under its table: its name, its account, what to do about it.
pub fn detail<S: 'static>(cx: &Cx, key: &str, title: &str, paragraphs: &[(&str, &str)]) -> El<S> {
    let t = cx.theme();
    let tk = Tokens::of(t);
    let mut block = col()
        .key(key)
        .w_full()
        .shrink(0.0)
        .pad_xy(tk.inset, tk.block)
        .gap(space::SM)
        .align(Align::Start)
        .child(
            super::text::body_strong(t, title)
                .min_w(0.0)
                .tooltip(title.to_string()),
        );
    for (lead, words) in paragraphs {
        if words.is_empty() {
            continue;
        }
        let words = if lead.is_empty() {
            (*words).to_string()
        } else {
            format!("{lead}: {words}")
        };
        block = block.child(super::text::body(t, words).color(if lead.is_empty() {
            t.colors.text_body
        } else {
            t.colors.text_muted
        }));
    }
    block
}

/// Read-only text in a well under its header, at most [`PREVIEW_H`] tall.
pub fn preview<S: 'static>(cx: &Cx, key: &str, text: &str) -> El<S> {
    let tk = Tokens::of(cx.theme());
    col()
        .key(key)
        .w_full()
        .shrink(0.0)
        .pad_xy(tk.inset, tk.block)
        .child(
            super::code_view(
                format!("{key}-view"),
                text.to_string(),
                super::text_version(text),
            )
            .max_height(PREVIEW_H)
            .build(cx),
        )
}

/// An options row in a tool's input: a short label, then its control across the row.
pub fn option_row<S: 'static>(cx: &Cx, key: &str, label: &str, control: El<S>) -> El<S> {
    let t = cx.theme();
    let tk = Tokens::of(t);
    row()
        .key(key)
        .w_full()
        .shrink(0.0)
        .pad_xy(tk.inset, tk.gap)
        .gap(tk.gap)
        .align(Align::Center)
        .child(super::text::label(t, label).w(OPTION_LABEL_W).shrink(0.0))
        .child(control.grow(1.0).min_w(0.0))
}

/// A tool's input or result region: a [`super::part`] with its bar (a title strip) over its
/// body, filling its side of the split.
pub fn region<S: 'static>(
    key: &str,
    t: &Theme,
    bar: El<S>,
    body: impl IntoIterator<Item = El<S>>,
) -> El<S> {
    super::part::part(key)
        .bar(bar)
        .body(body)
        .build(t)
        .w_full()
        .h_full()
}

/// A result's scroll of summaries, tables and previews.
pub fn result_scroll<S: 'static>(cx: &Cx, key: &str) -> El<S> {
    col()
        .w_full()
        .grow(1.0)
        .h(0.0)
        .fade_scroll_y(cx, key, Surface::Island)
}
