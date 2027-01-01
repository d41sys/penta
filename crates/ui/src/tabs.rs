//! Tabs, one language for every strip: the chosen tab has its words in the body ink at medium
//! weight over a 2 px accent underline that sits on the strip's bottom rule; the others are
//! muted words, body ink under the pointer, and no tab is ever filled. A tab keeps the room of
//! its medium words in either state, so choosing one moves nothing.
//!
//! [`subtab_bar`] is a pane's sections in its island's header (the rule is the header's own).
//! A strip of closable document tabs is [`tab_strip`] holding [`tab_cell`]s whose words are
//! [`tab_words`], with whatever else the tab carries (a close button) beside them.

use std::rc::Rc;

use weft::kit::{Button, ButtonSize, ButtonVariant, MenuOption};
use weft::{Act, Align, Builtin, Cursor, Cx, El, Justify, KeyEvent, Role, Theme, col, el, row};

use super::layout::medium_w;
use super::scroll::{FadeScroll, Surface};
use super::text;
use super::tokens::{MEDIUM, Tokens, space};

/// One of a pane's top-level sections, drawn by the shell as a tab in the island's header.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SubTab {
    /// Its element's key, which scripts press.
    pub key: String,
    pub label: String,
    /// A figure shown after the label.
    pub count: Option<usize>,
    pub active: bool,
}

/// A tab is never narrower than this, whatever its words.
const MIN_W: f32 = 32.0;

/// The underline of the chosen tab, in px.
const UNDERLINE: f32 = 2.0;

/// The words of a tab: muted, the body ink when `active` and under the pointer, medium weight
/// when `active`. An inactive tab's words are drawn twice, the body ink copy only while the
/// tab is reached, since a text has no hover colour of its own.
pub fn tab_words<S: 'static>(t: &Theme, label: &str, active: bool) -> El<S> {
    let c = &t.colors;
    let words = if active {
        text::label(t, label).color(c.text_body).weight(MEDIUM)
    } else {
        col()
            .child(text::label(t, label).color(c.text_muted))
            .child(
                text::label(t, label)
                    .color(c.text_body)
                    .key(format!("tab-ink:{label}"))
                    .a11y_hidden(true)
                    .absolute()
                    .left(0.0)
                    .top(0.0)
                    .show_on_hover(),
            )
    };
    // The room of the medium words, whichever the tab is, the words in the middle of it.
    col()
        .min_w(tab_room(t, label))
        .shrink(0.0)
        .align(Align::Center)
        .child(words)
}

/// The room a tab's words keep: those of the medium weight, so the chosen tab is no wider.
pub fn tab_room(t: &Theme, label: &str) -> f32 {
    medium_w(Tokens::of(t).text.label.size, label)
}

/// A tab: a pressable, as tall as the strip it is in, with nothing drawn behind it. `active`
/// puts the accent underline on its bottom edge (keyed `<key>:underline`; an absolute child,
/// so no tab is taller for it) and the keyboard focus on it. Put the tab's content in it.
pub fn tab_cell<S: 'static>(cx: &Cx, key: &str, label: &str, active: bool) -> El<S> {
    let t = cx.theme();
    let tk = Tokens::of(t);
    let cell = row()
        .key(key)
        .role(Role::Tab)
        .label(label)
        .selected(active)
        .h_full()
        .shrink(0.0)
        .align(Align::Center)
        .justify(Justify::Center)
        .cursor(Cursor::Pointer)
        .radius(tk.radius.control);
    if !active {
        return cell;
    }
    cell.focusable().focus_ring(t.colors.focus_ring).child(
        el().key(format!("{key}:underline"))
            .absolute()
            .a11y_hidden(true)
            .left(0.0)
            .right(0.0)
            .bottom(0.0)
            .h(UNDERLINE)
            .fill(t.colors.accent),
    )
}

/// The short line between two neighbouring document tabs; `quiet` (one of them is the chosen
/// tab) keeps its room and draws nothing, so choosing moves nothing.
pub fn tab_divider<S: 'static>(t: &Theme, quiet: bool) -> El<S> {
    let line = el()
        .w(1.0)
        .h(space::LG)
        .shrink(0.0)
        .align_self(Align::Center);
    if quiet {
        line
    } else {
        line.fill(super::tokens::color::hairline(t))
    }
}

/// A strip of document `tabs` named `label`: `height` px of tabs over a full-width 1 px rule
/// (`<key>-rule`) that the chosen tab's underline sits on. The strip is keyed `key`, its tabs start one
/// inset from the edge; scrolling it is the caller's.
pub fn tab_strip<S: 'static>(
    cx: &Cx,
    key: &str,
    label: &str,
    height: f32,
    tabs: impl IntoIterator<Item = El<S>>,
) -> El<S> {
    col()
        .key(key)
        .w_full()
        .shrink(0.0)
        .child(
            row()
                .role(Role::TabList)
                .label(label)
                .w_full()
                .h(height)
                .shrink(0.0)
                .pad_xy(Tokens::of(cx.theme()).inset, 0.0)
                .align(Align::Stretch)
                .children(tabs),
        )
        .child(super::divider(cx.theme()).key(format!("{key}-rule")))
}

/// How wide [`subtab_bar`] draws `tabs` when they all fit.
pub fn subtabs_width(t: &Theme, tabs: &[SubTab]) -> f32 {
    let cells: f32 = tabs
        .iter()
        .map(|tab| (subtab_room(t, tab) + 2.0 * space::SM).max(MIN_W))
        .sum();
    cells + tabs.len().saturating_sub(1) as f32 * space::XS
}

fn subtab_room(t: &Theme, tab: &SubTab) -> f32 {
    tab_room(t, &tab.label)
        + tab
            .count
            .map_or(0.0, |n| space::XS + tab_room(t, &n.to_string()))
}

/// The fade over the far end of a strip that scrolls.
const FADE: f32 = 36.0;

/// Whether the active tab of `tabs` is in view in a [`subtab_bar`] `room` px wide that has
/// not been scrolled.
pub fn subtab_shows_active(t: &Theme, tabs: &[SubTab], room: f32) -> bool {
    let end = tabs
        .iter()
        .position(|tab| tab.active)
        .map_or(0.0, |at| subtabs_width(t, &tabs[..=at]));
    let clear = if subtabs_width(t, tabs) > room {
        FADE
    } else {
        0.0
    };
    end <= room - clear
}

/// The width of [`subtab_menu`] over `tabs`.
pub fn subtab_menu_width(t: &Theme, tabs: &[SubTab]) -> f32 {
    let words = tabs
        .iter()
        .find(|tab| tab.active)
        .map_or("", |tab| tab.label.as_str());
    super::control_w(t, words, true)
}

/// `tabs` as one button keyed `key`, named for the active one, that opens a menu of them all:
/// for a header with no room to show the active tab in a [`subtab_bar`]. Without `words` it is
/// a chevron alone.
pub fn subtab_menu<S: super::UiState>(
    app: &S,
    cx: &Cx,
    key: &str,
    label: &str,
    tabs: Vec<SubTab>,
    words: bool,
    on_select: impl Fn(&mut S, &mut Act, usize) + 'static,
) -> El<S> {
    let shown = tabs
        .iter()
        .find(|tab| tab.active)
        .map_or_else(|| label.to_string(), |tab| tab.label.clone());
    let on_select = Rc::new(on_select);
    let items: Vec<MenuOption<S>> = tabs
        .into_iter()
        .enumerate()
        .map(|(i, tab)| {
            let words = match tab.count {
                Some(n) => format!("{} {n}", tab.label),
                None => tab.label,
            };
            let press = Rc::clone(&on_select);
            MenuOption::new(words)
                .checked(tab.active)
                .on_press(move |s: &mut S, a| press(s, a, i))
        })
        .collect();
    let open = app.open_overflow() == Some(key);
    let trigger = if words {
        Button::new(key, shown)
            .variant(ButtonVariant::Ghost)
            .size(ButtonSize::Compact)
            .trailing_icon(Builtin::ChevronDown)
            .build(cx)
    } else {
        super::chrome_button(key, &shown, Builtin::ChevronDown).build(cx)
    };
    let owned = key.to_string();
    super::dropdown(cx, key, label, trigger, open)
        .items(items)
        .on_open(move |s: &mut S, o| {
            if o {
                s.set_open_overflow(Some(owned.clone()));
            } else if s.open_overflow() == Some(owned.as_str()) {
                s.set_open_overflow(None);
            }
        })
        .build(cx)
}

/// `tabs` as a tab list named `label`, as high as the island's header, a row that scrolls
/// sideways under 36 px fades (keyed `key`) when the tabs do not fit. `on_select` gets the
/// place of the tab pressed, or reached by Left, Right, Home and End, which also takes the
/// focus.
pub fn subtab_bar<S: 'static>(
    cx: &Cx,
    key: &str,
    label: &str,
    tabs: Vec<SubTab>,
    on_select: impl Fn(&mut S, &mut Act, usize) + 'static,
) -> El<S> {
    let t = cx.theme();
    let on_select = Rc::new(on_select);
    let keys: Vec<String> = tabs.iter().map(|tab| tab.key.clone()).collect();
    let count = tabs.len();
    let active = tabs.iter().position(|tab| tab.active);
    let mut strip = row()
        .role(Role::TabList)
        .label(label)
        .h_full()
        .gap(space::XS)
        .align(Align::Stretch);
    for (i, tab) in tabs.into_iter().enumerate() {
        let mut words = row().gap(space::XS).align(Align::Center);
        words = words.child(tab_words(t, &tab.label, tab.active));
        if let Some(n) = tab.count {
            words = words.child(
                text::label(t, n.to_string())
                    .color(t.colors.text_muted)
                    .tabular_nums(),
            );
        }
        let room = subtab_room(t, &tab);
        let press = Rc::clone(&on_select);
        strip = strip.child(
            tab_cell(cx, &tab.key, &tab.label, tab.active)
                .a11y_position(i, count)
                .min_w((room + 2.0 * space::SM).max(MIN_W))
                .pad_xy(space::SM, 0.0)
                .child(words)
                .on_press_with(move |s: &mut S, a| press(s, a, i)),
        );
    }
    let from = keys.iter().position(|k| cx.is_focused(k)).or(active);
    let strip = strip.on_key_with(move |s: &mut S, a: &mut Act, ev: &KeyEvent| {
        let to = match (ev.key.as_str(), from) {
            ("ArrowRight", Some(i)) if i + 1 < count => i + 1,
            ("ArrowLeft", Some(i)) if i > 0 => i - 1,
            ("Home", _) => 0,
            ("End", _) => count - 1,
            _ => return false,
        };
        on_select(s, a, to);
        a.focus(keys[to].clone());
        a.scroll_into_view(keys[to].clone());
        true
    });
    row()
        .min_w(0.0)
        .shrink(1.0)
        .h_full()
        .align(Align::Stretch)
        .fade_scroll_x(cx, key, Surface::Island)
        .child(strip)
}
