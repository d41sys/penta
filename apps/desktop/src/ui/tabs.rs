//! The sub-tab bar: a pane's sections as tabs in the island's header. Tabs are a gap apart, the
//! chosen one is a filled pill with its words in the strong ink, and a tab keeps the room of
//! its words in either weight so choosing one moves no other.

use std::rc::Rc;

use weft::{Act, Align, Cursor, Cx, El, Justify, KeyEvent, Role, col, row};

use super::layout::strong_w;
use super::scroll::{FadeScroll, Surface};
use super::text;
use super::tokens::{Tokens, color, space};
use crate::App;
use crate::panes::SubTab;

/// A tab is never narrower than this, whatever its words.
const MIN_W: f32 = 32.0;

/// `tabs` as a tab list named `label`, a chrome-high row that scrolls sideways under 36 px fades
/// (keyed `key`) when the tabs do not fit. `on_select` gets the place of the tab pressed, or
/// reached by Left, Right, Home and End, which also takes the focus.
pub fn subtab_bar(
    cx: &Cx,
    key: &str,
    label: &str,
    tabs: Vec<SubTab>,
    on_select: impl Fn(&mut App, &mut Act, usize) + 'static,
) -> El<App> {
    let t = cx.theme();
    let tk = Tokens::of(t);
    let on_select = Rc::new(on_select);
    let keys: Vec<String> = tabs.iter().map(|tab| tab.key.clone()).collect();
    let count = tabs.len();
    let active = tabs.iter().position(|tab| tab.active);
    let mut strip = row()
        .role(Role::TabList)
        .label(label)
        .h(tk.chrome_h)
        .gap(space::XS)
        .align(Align::Stretch);
    for (i, tab) in tabs.into_iter().enumerate() {
        let ink = if tab.active {
            t.colors.text_strong
        } else {
            t.colors.text_muted
        };
        let size = tk.text.label.size;
        let mut words = row().gap(space::XS).align(Align::Center);
        let mut name = text::label(t, tab.label.as_str()).color(ink);
        if tab.active {
            name = name.weight(super::tokens::SEMIBOLD);
        }
        words = words.child(name);
        if let Some(n) = tab.count {
            words = words.child(
                text::label(t, n.to_string())
                    .color(t.colors.text_muted)
                    .tabular_nums(),
            );
        }
        let room = strong_w(size, &tab.label)
            + tab
                .count
                .map_or(0.0, |n| space::XS + strong_w(size, &n.to_string()));
        let press = Rc::clone(&on_select);
        let mut cell = col()
            .key(tab.key.as_str())
            .role(Role::Tab)
            .label(tab.label.as_str())
            .selected(tab.active)
            .a11y_position(i, count)
            .h_full()
            .min_w((room + 2.0 * space::SM).max(MIN_W))
            .shrink(0.0)
            .pad_xy(space::SM, 0.0)
            .align(Align::Center)
            .justify(Justify::Center)
            .cursor(Cursor::Pointer)
            .radius(tk.radius.control)
            .hover_fill(color::hover(t))
            .child(words)
            .on_press_with(move |s: &mut App, a| press(s, a, i));
        if tab.active {
            cell = cell
                .fill(color::selection(t))
                .focusable()
                .focus_ring(t.colors.focus_ring);
        }
        strip = strip.child(cell);
    }
    let from = keys.iter().position(|k| cx.is_focused(k)).or(active);
    let strip = strip.on_key_with(move |s: &mut App, a: &mut Act, ev: &KeyEvent| {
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
        .align(Align::Center)
        .fade_scroll_x(cx, key, Surface::Island)
        .child(strip)
}
