//! The parts every agent transcript is made of (the chat and the side question): a centred
//! message column, the operator's turns as quiet bubbles on the right, the agent's as
//! Markdown across the column, and tool calls folded into one-line rows.

use std::cell::{Cell, RefCell};
use std::collections::{HashMap, HashSet};

use weft::kit::{Disclosure, Spinner, Tone};
use weft::md::Markdown;
use weft::{Align, Builtin, Cx, El, Justify, TextAlign, col, el, icon, row};

use super::autonomous;
use super::model::{ChatId, ToolStatus};
use crate::App;
use ui::{self, FadeScroll, Kind, Tokens, color, space, text};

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
/// The width of each of the three starters of an empty chat.
const STARTER_W: f32 = 248.0;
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

/// What the column shows before the first message: a picture, a title and one sentence, and
/// under them, across the message column or down it where it is narrow, three starters of one
/// width (a short label, the prompt it puts in the composer).
pub fn empty_chat(
    cx: &Cx,
    key: &str,
    width: f32,
    title: &str,
    sentence: &str,
    starters: &[(impl AsRef<str>, impl AsRef<str>)],
    fill: fn(&mut App, String),
) -> El<App> {
    let column = (width - 2.0 * side_pad(cx, width)).max(0.0);
    let across = column >= 3.0 * STARTER_W + 2.0 * space::SM;
    let list = if across { row() } else { col() };
    let mut list = list
        .key(format!("{key}-prompts"))
        .w(column)
        .shrink(0.0)
        .gap(space::SM)
        .align(Align::Center)
        .justify(Justify::Center);
    for (i, (label, prompt)) in starters.iter().enumerate() {
        let words = prompt.as_ref().to_string();
        list = list.child(
            ui::button(
                cx,
                &format!("{key}-prompt-{i}"),
                label.as_ref(),
                Kind::Quiet,
            )
            .icon(Builtin::ArrowUpRight)
            .on_press(move |app: &mut App, _| fill(app, words.clone()))
            .build(cx)
            .tooltip(prompt.as_ref().to_string())
            .w(STARTER_W.min(column)),
        );
    }
    col()
        .w_full()
        .grow(1.0)
        .h(0.0)
        .align(Align::Center)
        .child(ui::empty_scene(cx, key, ui::Art::Search, title, Some(sentence), None).w_full())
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
                .radius(tk.radius.control)
                .fill(color::well(t))
                .selectable()
                .child(text::body(t, words.to_string())),
        );
    if !meta.is_empty() {
        bubble_col = bubble_col.child(
            text::caption(t, meta.join(", "))
                .w_full()
                .text_align(TextAlign::End),
        );
    }
    let out_by = -(tk.control_h - tk.icon) / 2.0;
    bubble_col.child(
        copy_message(cx, &format!("{key}-copy"), words, "agent.chat.copy_message")
            .margin_end(out_by),
    )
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

/// What can be done with a finished reply, under it: Copy, and Fork from here. The reply is the
/// one at `at_ms` in `chat`.
pub fn reply_tools(cx: &Cx, key: &str, words: &str, chat: ChatId, at_ms: i64) -> El<App> {
    let tk = Tokens::of(cx.theme());
    let out_by = -(tk.control_h - tk.icon) / 2.0;
    let fork = cx.text("agent.fork.from_here");
    let fork = ui::icon_button(cx, &format!("{key}-fork"), fork, Builtin::GitFork)
        .on_press(move |app: &mut App, _| {
            autonomous::fork_chat(app, chat, Some(at_ms));
        })
        .build(cx);
    row().w_full().child(
        ui::controls(
            cx,
            [
                copy_message(cx, &format!("{key}-copy"), words, "agent.chat.copy_reply"),
                fork,
            ],
        )
        .margin_start(out_by),
    )
}

fn copy_message(cx: &Cx, key: &str, words: &str, tip_key: &'static str) -> El<App> {
    let words = words.to_string();
    let tip = cx.text(tip_key);
    ui::icon_button(cx, key, tip, Builtin::Copy)
        .on_press(move |app: &mut App, act| {
            act.copy(words.clone());
            app.toast(Tone::Success, app.text("agent.chat.copied"));
        })
        .build(cx)
        .tooltip(tip.to_string())
}

/// A quiet line of progress: a spinner while a turn works ("Working…"), a clock while it
/// waits for the operator.
pub fn status_line(cx: &Cx, key: &str, words: &str, working: bool) -> El<App> {
    let t = cx.theme();
    let tk = Tokens::of(t);
    let mark = if working {
        Spinner::new(format!("{key}-spin"), words)
            .size(tk.icon)
            .tone(Tone::Accent)
            .build(cx)
    } else {
        icon(Builtin::Clock)
            .size(tk.icon)
            .color(t.colors.warning)
            .el()
    };
    row()
        .key(key)
        .w_full()
        .gap(space::SM)
        .align(Align::Center)
        .child(mark.shrink(0.0))
        .child(text::caption(t, words.to_string()))
}

/// A note in the transcript that is not a message (a cancelled turn, the proxy is off).
pub fn notice(cx: &Cx, key: &str, words: &str) -> El<App> {
    let t = cx.theme();
    el().key(key)
        .w_full()
        .child(text::body(t, words.to_string()).color(t.colors.text_muted))
}

/// What went wrong with a turn, in red where the reply would stand, and Try again when it can
/// be run again. A provider's own words ("… Cause: …") are behind the info icon.
pub fn error_turn(cx: &Cx, key: &str, words: &str, retry: Option<El<App>>) -> El<App> {
    let t = cx.theme();
    let tk = Tokens::of(t);
    let (plain, cause) = match words.split_once(" Cause: ") {
        Some((plain, cause)) => (plain, Some(cause)),
        None => (words, None),
    };
    let actions = (retry.is_some() || cause.is_some()).then(|| {
        row()
            .gap(tk.gap)
            .align(Align::Center)
            .children(retry)
            .children(cause.map(|c| ui::info(cx, &format!("{key}-cause"), c.to_string())))
    });
    col()
        .key(key)
        .w_full()
        .min_w(0.0)
        .gap(space::SM)
        .child(
            row()
                .w_full()
                .min_w(0.0)
                .gap(space::SM)
                .child(
                    icon(Builtin::CircleAlert)
                        .size(tk.icon)
                        .color(t.colors.danger)
                        .el()
                        .shrink(0.0),
                )
                .child(
                    text::body(t, plain.to_string())
                        .color(t.colors.danger)
                        .selectable()
                        .w(0.0)
                        .grow(1.0),
                ),
        )
        .children(actions)
}

/// A Try again button.
pub fn retry_button(cx: &Cx, key: &str, label: &str, run: impl Fn(&mut App) + 'static) -> El<App> {
    ui::button(cx, key, label, Kind::Quiet)
        .icon(Builtin::RotateCcw)
        .on_press(move |app: &mut App, _| run(app))
        .build(cx)
}

/// One titled block under an open tool call.
pub struct Detail {
    pub label: String,
    /// The language to colour it as (`sh`, `diff`); empty for plain text.
    pub lang: &'static str,
    pub body: String,
}

/// One tool call, folded to a line: what ran, on what, and how it went. Pressing it shows
/// `details` (its command, its change, its input, its output) when there are any.
pub struct ToolRow<'a> {
    pub key: String,
    pub name: &'a str,
    pub target: String,
    pub status: ToolStatus,
    /// What it came to, in a few words; empty while it has no result.
    pub summary: String,
    pub details: Vec<Detail>,
    /// The call waits for the operator's answer: its input shows until it is folded, since an
    /// answer is to what the call does, not to its name.
    pub asking: bool,
}

/// `body` as a fenced block of `lang`: the fence is longer than any run of backticks in it.
fn fenced(lang: &str, body: &str) -> String {
    let longest = body
        .split(|c| c != '`')
        .map(str::len)
        .max()
        .unwrap_or_default();
    let fence = "`".repeat(longest.max(2) + 1);
    format!("{fence}{lang}\n{}\n{fence}", body.trim_end_matches('\n'))
}

/// Whether the folded row `key` is open.
pub fn is_open(app: &App, key: &str) -> bool {
    app.agent.expanded.contains(key)
}

/// Opens the folded row `key`, or folds it.
pub fn toggle(app: &mut App, key: &str) {
    if !app.agent.expanded.remove(key) {
        app.agent.expanded.insert(key.to_string());
    }
}

/// The mark a call's state has: a picture for each, so it reads without colour.
fn status_mark(cx: &Cx, key: &str, status: ToolStatus) -> El<App> {
    let t = cx.theme();
    let tk = Tokens::of(t);
    let (glyph, ink) = match status {
        ToolStatus::Running => {
            return Spinner::new(format!("{key}-spin"), cx.text(status.key()))
                .size(tk.icon)
                .tone(Tone::Accent)
                .build(cx)
                .shrink(0.0);
        }
        ToolStatus::PendingApproval => (Builtin::Shield, t.colors.warning),
        ToolStatus::Done => (Builtin::CircleCheck, t.colors.success),
        ToolStatus::Failed => (Builtin::CircleAlert, t.colors.danger),
        ToolStatus::Rejected => (Builtin::CircleMinus, t.colors.danger),
        ToolStatus::Cancelled => (Builtin::CircleMinus, t.colors.text_muted),
    };
    icon(glyph).size(tk.icon).color(ink).el().shrink(0.0)
}

pub fn tool_row(app: &App, cx: &Cx, r: ToolRow<'_>) -> El<App> {
    let t = cx.theme();
    let tk = Tokens::of(t);
    let can_open = !r.details.is_empty();
    // A call that waits keeps its own fold, so it starts open and ends folded once answered.
    let toggle_key = if r.asking {
        format!("{}-asked", r.key)
    } else {
        r.key.clone()
    };
    let open = is_open(app, &toggle_key) != r.asking;
    let mut head = Disclosure::new(format!("{}-row", r.key), r.name, open)
        .icon(Builtin::Wrench)
        .detail(r.target.clone())
        .live(r.status == ToolStatus::Running)
        .disabled(!can_open);
    if !r.summary.is_empty() {
        head = head.trailing(
            text::caption(t, r.summary.clone())
                .max_lines(1)
                .tooltip(r.summary.clone())
                .min_w(0.0)
                .max_w(200.0)
                .shrink(1.0),
        );
    }
    // A finished call says it with its mark alone; any other state is also in words.
    if r.status != ToolStatus::Done {
        head = head.trailing(
            text::caption(t, cx.text(r.status.key()))
                .color(match r.status {
                    ToolStatus::Failed | ToolStatus::Rejected => t.colors.danger,
                    ToolStatus::PendingApproval => t.colors.warning,
                    _ => t.colors.text_muted,
                })
                .shrink(0.0),
        );
    }
    let head = head
        .trailing(status_mark(cx, &r.key, r.status))
        .on_press(move |app: &mut App, _| toggle(app, &toggle_key))
        .build(cx)
        .label(format!(
            "{} {} {}",
            r.name,
            r.target,
            cx.text(r.status.key())
        ))
        .h(tk.control_h)
        .min_h(tk.control_h)
        .radius(tk.radius.control);
    let mut block = col().key(r.key.clone()).w_full().gap(space::SM).child(head);
    if open {
        for (i, d) in r.details.into_iter().enumerate() {
            let key = format!("{}-detail-{i}", r.key);
            let body = if d.lang.is_empty() {
                let version = ui::text_version(&d.body);
                ui::code_view(key, d.body, version)
                    .max_height(TOOL_DETAIL_MAX_H)
                    .build(cx)
            } else {
                // The replies' own code block, so a call's command reads as theirs do.
                col()
                    .key(key.clone())
                    .w_full()
                    .max_h(TOOL_DETAIL_MAX_H)
                    .scroll_y()
                    .child(
                        app.agent
                            .autonomous
                            .md
                            .view(cx, &key, &fenced(d.lang, &d.body)),
                    )
            };
            block = block.child(text::caption(t, d.label)).child(body);
        }
        // What stands under an open call, such as the answers to its question, is as far from
        // it as its own parts are from each other.
        block = block.pad_edges(weft::Edges {
            bottom: space::SM - space::XXS,
            ..weft::Edges::default()
        });
    }
    block
}
