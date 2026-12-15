//! The parts every agent chat is made of (Autonomous, ACP, Mentor, Side question): a centred
//! message column, the operator's turns as quiet bubbles on the right, the agent's as
//! Markdown across the column, tool calls folded into one-line rows, and the composer
//! pinned under it all.

use std::cell::{Cell, RefCell};
use std::collections::{HashMap, HashSet};
use std::rc::Rc;

use weft::kit::Tone;
use weft::md::Markdown;
use weft::{Align, Builtin, Cx, El, Justify, Role, col, el, icon, row, wrap_row};

use crate::App;
use crate::ui::{self, FadeScroll, Kind, Tokens, color, space, text};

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

fn column_max() -> f32 {
    COLUMN_MAX.with(Cell::get)
}
/// The most lines the composer grows to before it scrolls.
const COMPOSER_MAX_ROWS: u32 = 8;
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
    prompts: &[&'static str],
    fill: fn(&mut App, String),
) -> El<App> {
    let t = cx.theme();
    let tk = Tokens::of(t);
    let mut list = col().key(format!("{key}-prompts")).w_full().gap(space::SM);
    for (i, prompt) in prompts.iter().enumerate() {
        let words = *prompt;
        list = list.child(
            row()
                .key(format!("{key}-prompt-{i}"))
                .role(Role::ListItem)
                .label(words)
                .focusable()
                .focus_ring(t.colors.focus_ring)
                .w_full()
                .min_h(tk.control_h)
                .pad_xy(space::MD, space::SM)
                .gap(space::SM)
                .align(Align::Center)
                .radius(tk.radius.control)
                .hover_fill(color::hover(t))
                .on_press(move |app: &mut App| fill(app, words.to_string()))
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

/// An operator turn: a quiet bubble on the right, with `meta` (a goal, skills) under it.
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
    bubble_col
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
    let words = words.to_string();
    row().w_full().child(
        ui::icon_button(cx, key, "Copy reply", Builtin::Copy)
            .on_press(move |app: &mut App, act| {
                act.copy(words.clone());
                app.toast(Tone::Success, "Copied reply.");
            })
            .build(cx)
            .tooltip("Copy reply"),
    )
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
    el().key(key).w_full().child(
        text::caption(t, words.to_string())
            .min_w(0.0)
            .align_self(Align::Start),
    )
}

/// What went wrong with a turn, and Retry when it can be run again.
pub fn error_turn(cx: &Cx, key: &str, words: &str, retry: Option<El<App>>) -> El<App> {
    let tk = Tokens::of(cx.theme());
    col()
        .key(key)
        .w_full()
        .gap(space::SM)
        .child(weft::kit::Banner::callout(format!("{key}-banner"), Tone::Danger, words).build(cx))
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
    pub tone: Tone,
    pub details: Vec<(&'static str, String)>,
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

/// The composer, pinned under the transcript in the same column: the message well that grows
/// to a limit, then a row of quiet controls and the one action (Send, or Stop while a turn
/// runs). `chips` (attached context) sit over the well.
pub struct Composer {
    pub key: &'static str,
    pub label: &'static str,
    pub value: String,
    pub placeholder: &'static str,
    pub on_change: fn(&mut App, String),
    pub on_send: fn(&mut App),
    pub controls: Vec<El<App>>,
    pub action: El<App>,
    pub chips: Option<El<App>>,
}

pub fn composer(cx: &Cx, width: f32, c: Composer) -> El<App> {
    let tk = Tokens::of(cx.theme());
    let on_change = c.on_change;
    let on_send = c.on_send;
    let area = ui::text_area(c.key, c.label, c.value)
        .placeholder(c.placeholder)
        .min_height(2.0 * tk.control_h)
        .on_change(move |app: &mut App, _, v| on_change(app, v))
        .on_submit(move |app: &mut App, _| on_send(app))
        .build(cx)
        .submit_on_enter(true)
        .max_rows(COMPOSER_MAX_ROWS);
    col()
        .key(format!("{}-composer", c.key))
        .w_full()
        .shrink(0.0)
        .pad_xy(side_pad(cx, width), tk.block)
        .gap(space::SM)
        .children(c.chips)
        .child(area)
        .child(
            row()
                .w_full()
                .gap(tk.gap)
                .align(Align::Center)
                .children(c.controls)
                .child(el().grow(1.0))
                .child(c.action),
        )
}

/// Send, the one accent action of a chat.
pub fn send_button(cx: &Cx, key: &str, enabled: bool, send: fn(&mut App)) -> El<App> {
    ui::button(cx, key, "Send", Kind::Primary)
        .icon(Builtin::ArrowUp)
        .disabled(!enabled)
        .on_press(move |app: &mut App, _| send(app))
        .build(cx)
}

/// Stop, in Send's place while a turn runs.
pub fn stop_button(cx: &Cx, key: &str, stop: impl Fn(&mut App) + 'static) -> El<App> {
    ui::button(cx, key, "Stop", Kind::Quiet)
        .icon(Builtin::Stop)
        .on_press(move |app: &mut App, _| stop(app))
        .build(cx)
}

/// A side list of chats beside the transcript (or over it in a compact pane).
pub fn chat_list(cx: &Cx, key: &str, rows: Vec<El<App>>) -> El<App> {
    let tk = Tokens::of(cx.theme());
    col()
        .key(key)
        .w_full()
        .grow(1.0)
        .h(0.0)
        .fade_scroll_y(cx, &format!("{key}-scroll"), ui::Surface::Island)
        .pad_xy(0.0, space::SM)
        .gap(space::XXS)
        .children(rows)
        .child(el().h(tk.block).shrink(0.0))
}

/// A chat in [`chat_list`]: its title over a caption, tinted when open, with `trailing`
/// (Delete) at the end.
pub fn chat_row(
    cx: &Cx,
    key: String,
    title: &str,
    caption: String,
    chosen: bool,
    choose: Rc<dyn Fn(&mut App)>,
    trailing: El<App>,
) -> El<App> {
    let t = cx.theme();
    let tk = Tokens::of(t);
    row()
        .key(key)
        .role(Role::Option)
        .label(title.to_string())
        .selected(chosen)
        .focusable()
        .focus_ring(t.colors.focus_ring)
        .w_full()
        .min_h(tk.row_h)
        .pad_xy(tk.inset, space::XS)
        .gap(space::SM)
        .align(Align::Center)
        .fill(if chosen {
            color::selection(t)
        } else {
            weft::Color::TRANSPARENT
        })
        .hover_fill(if chosen {
            color::selection(t)
        } else {
            color::hover(t)
        })
        .on_press(move |app: &mut App| choose(app))
        .child(
            col()
                .grow(1.0)
                .min_w(0.0)
                .gap(space::XXS)
                .child(
                    text::body_strong(t, title.to_string())
                        .max_lines(1)
                        .tooltip(title.to_string())
                        .min_w(0.0),
                )
                .child(text::caption(t, caption)),
        )
        .child(trailing)
}
