//! The parts every agent transcript is made of (the chat and the side question): a centred
//! message column, the operator's turns as quiet bubbles on the right, the agent's as
//! Markdown across the column, and tool calls folded into one-line rows.

use std::cell::{Cell, RefCell};
use std::collections::{HashMap, HashSet};

use weft::kit::Tone;
use weft::md::Markdown;
use weft::{Align, Builtin, Cx, El, Justify, Role, col, el, icon, row, wrap_row};

use crate::App;
use ui::{self, FadeScroll, Kind, Parts, Tokens, color, space, text};

thread_local! {
    /// The widest the message column gets, set for each view pass by [`set_column`].
    static COLUMN_MAX: Cell<f32> = const { Cell::new(760.0) };
}

/// Sets the widest the message column gets (Settings › Agents › Chat width) for the chat views
/// drawn after this call; a wider pane centres the column. The chat helpers below take only the
/// pane's width, so the Agent pane sets this once as its view starts.
pub fn set_column(px: f32) {
    COLUMN_MAX.with(|c| c.set(px));
}

pub fn column_max() -> f32 {
    COLUMN_MAX.with(Cell::get)
}
/// The tallest a tool call's input or output gets before it scrolls.
const TOOL_DETAIL_MAX_H: f32 = 240.0;

/// The agent's messages as Markdown documents, kept between frames so a streamed reply
/// appends to its document instead of parsing it again. Documents a view did not draw are
/// dropped at [`MdCache::sweep`].
#[derive(Default)]
pub struct MdCache {
    docs: RefCell<HashMap<String, Markdown<App>>>,
    seen: RefCell<HashSet<String>>,
}

impl MdCache {
    /// The document `key` showing `source`, drawn.
    pub fn view(&self, cx: &Cx, key: &str, source: &str) -> El<App> {
        let mut docs = self.docs.borrow_mut();
        let doc = docs
            .entry(key.to_string())
            .or_insert_with(|| crate::panes::notes::new_markdown_doc(key, ""));
        let clean = ui::text::sanitize_display(source);
        let have = doc.source();
        if have != clean {
            match clean.strip_prefix(have) {
                Some(more) if !have.is_empty() => doc.push_str(more),
                _ => doc.set(&clean),
            }
        }
        self.seen.borrow_mut().insert(key.to_string());
        doc.view(cx)
    }

    /// Drops the documents no view drew since the last sweep.
    pub fn sweep(&self) {
        let mut seen = self.seen.borrow_mut();
        self.docs.borrow_mut().retain(|k, _| seen.contains(k));
        seen.clear();
    }
}

/// The room left and right of the message column in a region `width` wide: the inset, or
/// what centres a full column. A margin between the inset and the edge zone is not used,
/// so the column either sits on the inset or clearly apart from the edge.
pub fn side_pad(cx: &Cx, width: f32) -> f32 {
    let inset = Tokens::of(cx.theme()).inset;
    let centred = (width - column_max()) / 2.0;
    if centred >= 2.0 * inset {
        centred
    } else {
        inset
    }
}

/// The scrolling transcript: `turns` down the message column, kept at the newest.
pub fn transcript(cx: &Cx, key: &str, width: f32, turns: Vec<El<App>>) -> El<App> {
    col()
        .key(key)
        .w_full()
        .grow(1.0)
        .h(0.0)
        .stick_to_end()
        .fade_scroll_y(cx, &format!("{key}-scroll"), ui::Surface::Island)
        .pad_xy(side_pad(cx, width), space::LG)
        .gap(space::LG)
        .children(turns)
}

/// What the column shows before the first message: one line, and example prompts that fill
/// the composer when pressed.
pub fn empty_chat(
    cx: &Cx,
    key: &str,
    width: f32,
    line: &str,
    prompts: &[impl AsRef<str>],
    fill: fn(&mut App, String),
) -> El<App> {
    let t = cx.theme();
    let tk = Tokens::of(t);
    let mut list = col().key(format!("{key}-prompts")).w_full().gap(space::SM);
    for (i, prompt) in prompts.iter().enumerate() {
        let words: String = prompt.as_ref().to_string();
        list = list.child(
            row()
                .key(format!("{key}-prompt-{i}"))
                .role(Role::ListItem)
                .label(words.clone())
                .focusable()
                .focus_ring(t.colors.focus_ring)
                .w_full()
                .min_h(tk.control_h)
                .pad_xy(space::MD, space::SM)
                .gap(space::SM)
                .align(Align::Center)
                .radius(tk.radius.control)
                .hover_fill(color::hover(t))
                .on_press({
                    let words = words.clone();
                    move |app: &mut App| fill(app, words.clone())
                })
                .child(
                    icon(Builtin::ArrowUpRight)
                        .size(tk.icon)
                        .color(t.colors.text_muted)
                        .el()
                        .shrink(0.0),
                )
                .child(text::body(t, words).grow(1.0).min_w(0.0)),
        );
    }
    col()
        .key(key)
        .w_full()
        .grow(1.0)
        .h(0.0)
        .fade_scroll_y(cx, &format!("{key}-scroll"), ui::Surface::Island)
        .pad_xy(side_pad(cx, width), tk.block)
        .justify(Justify::Center)
        .gap(tk.block)
        .child(text::title(t, line))
        .child(list)
}

/// An operator turn: a quiet bubble on the right, with `meta` (a goal, what went with it)
/// under it, and a Copy.
pub fn user_turn(cx: &Cx, key: &str, width: f32, words: &str, meta: Vec<String>) -> El<App> {
    let t = cx.theme();
    let tk = Tokens::of(t);
    let column = (width - 2.0 * side_pad(cx, width)).max(0.0);
    let mut bubble_col = col()
        .key(key)
        .w_full()
        .gap(space::XS)
        .align(Align::End)
        .child(
            col()
                .max_w((column * 0.85).min(600.0))
                .pad_xy(space::MD, space::SM)
                .radius(tk.radius.control + space::XS)
                .fill(color::well(t))
                .selectable()
                .child(text::body(t, words.to_string())),
        );
    if !meta.is_empty() {
        let mut chips = wrap_row().gap(space::XS).justify(Justify::End);
        for m in meta {
            chips = chips.child(text::caption(t, m));
        }
        bubble_col = bubble_col.child(chips);
    }
    bubble_col.child(copy_message(
        cx,
        &format!("{key}-copy"),
        words,
        "Copy message",
    ))
}

/// An agent turn: its Markdown across the column (code in wells with Copy), and a Copy for
/// the whole reply.
pub fn assistant_turn(cx: &Cx, md: &MdCache, key: &str, source: &str) -> El<App> {
    col()
        .key(key)
        .w_full()
        .selectable()
        .child(md.view(cx, &format!("{key}-md"), source))
}

/// A Copy under a finished reply.
pub fn copy_reply(cx: &Cx, key: &str, words: &str) -> El<App> {
    row()
        .w_full()
        .child(copy_message(cx, key, words, "Copy reply"))
}

fn copy_message(cx: &Cx, key: &str, words: &str, tip: &'static str) -> El<App> {
    let words = words.to_string();
    ui::icon_button(cx, key, tip, Builtin::Copy)
        .on_press(move |app: &mut App, act| {
            act.copy(words.clone());
            app.toast(Tone::Success, "Copied.");
        })
        .build(cx)
        .tooltip(tip)
}

/// A quiet line of progress: "Working…", "Waiting for your approval".
pub fn status_line(cx: &Cx, key: &str, words: &str) -> El<App> {
    let t = cx.theme();
    row()
        .key(key)
        .w_full()
        .gap(space::SM)
        .align(Align::Center)
        .child(
            icon(Builtin::Clock)
                .size(Tokens::of(t).icon)
                .color(t.colors.text_muted)
                .el()
                .shrink(0.0),
        )
        .child(text::caption(t, words.to_string()))
}

/// A note in the transcript that is not a message (a cancelled turn, the proxy is off).
pub fn notice(cx: &Cx, key: &str, words: &str) -> El<App> {
    let t = cx.theme();
    el().key(key)
        .w_full()
        .child(text::body(t, words.to_string()).color(t.colors.text_muted))
}

/// A warning that stays in view: a shield and the words, in the warning colour.
pub fn warning_line(cx: &Cx, key: &str, words: &str) -> El<App> {
    let t = cx.theme();
    let tk = Tokens::of(t);
    row()
        .key(key)
        .w_full()
        .gap(space::SM)
        .align(Align::Start)
        .child(
            icon(Builtin::Shield)
                .size(tk.icon)
                .color(t.colors.warning)
                .el()
                .shrink(0.0),
        )
        .child(
            text::body(t, words.to_string())
                .color(t.colors.warning)
                .grow(1.0)
                .min_w(0.0),
        )
}

/// What went wrong with a turn, and Retry when it can be run again.
pub fn error_turn(cx: &Cx, key: &str, words: &str, retry: Option<El<App>>) -> El<App> {
    let tk = Tokens::of(cx.theme());
    col()
        .key(key)
        .w_full()
        .gap(space::SM)
        .child(if tk.parts == Parts::Lines {
            // Lines: an icon and words in a row, not a box.
            let t = cx.theme();
            row()
                .key(format!("{key}-banner"))
                .w_full()
                .gap(space::SM)
                .child(
                    icon(Builtin::CircleAlert)
                        .size(tk.icon)
                        .color(t.colors.danger)
                        .el()
                        .shrink(0.0),
                )
                .child(text::body(t, words.to_string()).color(t.colors.text_muted))
        } else {
            weft::kit::Banner::callout(format!("{key}-banner"), Tone::Danger, words).build(cx)
        })
        .children(retry.map(|r| row().gap(tk.gap).child(r)))
}

/// A Retry button.
pub fn retry_button(cx: &Cx, key: &str, run: impl Fn(&mut App) + 'static) -> El<App> {
    ui::button(cx, key, "Retry", Kind::Quiet)
        .icon(Builtin::RotateCcw)
        .on_press(move |app: &mut App, _| run(app))
        .build(cx)
}

/// One tool call, folded to a line: what ran, on what, and how it went. Pressing it shows
/// `details` (its input, its output) when there are any.
pub struct ToolRow<'a> {
    pub key: String,
    pub name: &'a str,
    pub target: String,
    pub status: &'a str,
    /// What it came to, in a few words; empty while it has no result.
    pub summary: String,
    pub tone: Tone,
    pub details: Vec<(&'static str, String)>,
    /// The requests the call sends, to open in the manual tools when the row is open.
    pub requests: Vec<(&'static str, crate::panes::message::Message)>,
}

/// Whether the folded row `key` is open.
pub fn is_open(app: &App, key: &str) -> bool {
    app.agent.expanded.contains(key)
}

pub fn tool_row(app: &App, cx: &Cx, r: ToolRow<'_>) -> El<App> {
    let t = cx.theme();
    let tk = Tokens::of(t);
    let open = is_open(app, &r.key);
    let can_open = !r.details.is_empty();
    let ink = match r.tone {
        Tone::Neutral => t.colors.text_muted,
        Tone::Accent => t.colors.accent,
        Tone::Success => t.colors.success,
        Tone::Warning => t.colors.warning,
        Tone::Danger => t.colors.danger,
    };
    let toggle_key = r.key.clone();
    let glyph = if !can_open {
        Builtin::Wrench
    } else if open {
        Builtin::ChevronDown
    } else {
        Builtin::ChevronRight
    };
    let mut line = row()
        .key(format!("{}-row", r.key))
        .w_full()
        .h(tk.control_h)
        .gap(space::SM)
        .align(Align::Center)
        .child(
            icon(glyph)
                .size(tk.icon)
                .color(t.colors.text_muted)
                .el()
                .shrink(0.0),
        )
        .child(text::data(t, r.name.to_string()).shrink(0.0))
        .child(
            text::caption(t, r.target.clone())
                .max_lines(1)
                .tooltip(r.target.clone())
                .min_w(0.0)
                .shrink(1.0),
        )
        .child(el().grow(1.0))
        .children((!r.summary.is_empty()).then(|| {
            text::caption(t, r.summary.clone())
                .max_lines(1)
                .tooltip(r.summary.clone())
                .min_w(0.0)
                .shrink(2.0)
        }))
        .child(
            text::caption(t, r.status.to_string())
                .color(ink)
                .shrink(0.0),
        );
    if can_open {
        line = line
            .role(Role::Button)
            .label(format!("{} {}", r.name, r.status))
            .selected(open)
            .focusable()
            .focus_ring(t.colors.focus_ring)
            .hover_fill(color::hover(t))
            .on_press(move |app: &mut App| {
                if !app.agent.expanded.remove(&toggle_key) {
                    app.agent.expanded.insert(toggle_key.clone());
                }
            });
    }
    let mut block = col().key(r.key.clone()).w_full().gap(space::SM).child(line);
    if open && !r.requests.is_empty() {
        let mut openers = row().key(format!("{}-open", r.key)).w_full().gap(space::SM);
        for (label, msg) in r.requests {
            for (to, tool) in [
                (crate::panes::Pane::Repeater, "Repeater"),
                (crate::panes::Pane::Intruder, "Intruder"),
                (crate::panes::Pane::Comparer, "Comparer"),
            ] {
                let msg = msg.clone();
                openers = openers.child(
                    ui::button(
                        cx,
                        &format!("{}-open-{label}-{tool}", r.key),
                        &format!("{label} in {tool}"),
                        ui::Kind::Quiet,
                    )
                    .on_press(move |app: &mut App, act| {
                        crate::panes::message::send(
                            app,
                            act,
                            to,
                            &msg,
                            crate::panes::message::Part::Request,
                        );
                    })
                    .build(cx),
                );
            }
        }
        block = block.child(openers);
    }
    if open {
        for (i, (label, body)) in r.details.into_iter().enumerate() {
            let version = ui::text_version(&body);
            block = block.child(text::caption(t, label)).child(
                ui::code_view(format!("{}-detail-{i}", r.key), body, version)
                    .max_height(TOOL_DETAIL_MAX_H)
                    .build(cx),
            );
        }
    }
    block
}
