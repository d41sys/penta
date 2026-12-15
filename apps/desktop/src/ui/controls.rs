//! The controls, each a weft-kit component with the metrics fixed once: one height for every
//! control in a pane body ([`Tokens::control_h`]), one primary per pane, segments and selects
//! that hug their words.

use std::rc::Rc;

use weft::kit::{
    Button, ButtonSize, ButtonVariant, Dropdown, IconButton, InputSize, Kbd, KbdVariant,
    MenuOption, Segment, SegmentTrack, Select as KitSelect, Tag, TagSize, TextInput, Toggle, Tone,
};
use weft::{Act, Align, Cx, El, Icon, Justify, KeyEvent, Role, Theme, col, icon, row};

use super::Size;
use super::text;
use super::tokens::{Tokens, color};
use crate::App;

/// What a button is for.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Kind {
    /// The one filled action of a pane: Send, Forward, Save.
    Primary,
    /// Every other action that is a button: a filled button.
    Quiet,
    /// An outlined button on the surface: actions beside a primary, row tools. A text button
    /// is always a fill or an outline; words with neither are not a button.
    Ghost,
    /// Something that deletes or purges: quiet, in the danger ink.
    Danger,
}

/// The kit's size for a control of the theme's height.
fn size_of(t: &Theme) -> ButtonSize {
    match Tokens::of(t).control_h {
        h if h < 30.0 => ButtonSize::Compact,
        h if h > 34.0 => ButtonSize::Medium,
        _ => ButtonSize::Small,
    }
}

fn input_size(t: &Theme) -> InputSize {
    match size_of(t) {
        ButtonSize::Medium => InputSize::Medium,
        _ => InputSize::Small,
    }
}

/// A button of the pane body's height. Chain `.icon(..)`, `.disabled(..)`, `.on_press(..)`,
/// then `.build(cx)`.
pub fn button(cx: &Cx, key: &str, label: &str, kind: Kind) -> Button<App> {
    let b = Button::new(key, label).size(size_of(cx.theme()));
    match kind {
        Kind::Primary => b.variant(ButtonVariant::Primary),
        Kind::Quiet => b.variant(ButtonVariant::Secondary),
        Kind::Ghost => b.variant(ButtonVariant::Outline),
        Kind::Danger => b.variant(ButtonVariant::Secondary).danger(true),
    }
}

/// A square icon button of the pane body's height; `label` is its name and its tooltip.
pub fn icon_button(cx: &Cx, key: &str, label: &str, glyph: impl Into<Icon>) -> IconBtn {
    IconBtn::new(
        IconButton::new(key, label, glyph).size(size_of(cx.theme())),
        label,
    )
}

/// A square icon button for the top bar and an island's header (28 px); `label` is its name
/// and its tooltip.
pub fn chrome_button(key: &str, label: &str, glyph: impl Into<Icon>) -> IconBtn {
    IconBtn::new(
        IconButton::new(key, label, glyph).size(ButtonSize::Compact),
        label,
    )
}

/// An icon button: it fills under the pointer, and it always carries its name as a tooltip,
/// since a picture alone does not say what it does. Built by [`icon_button`] and
/// [`chrome_button`].
pub struct IconBtn {
    button: IconButton<App>,
    tooltip: String,
}

impl IconBtn {
    fn new(button: IconButton<App>, tooltip: &str) -> IconBtn {
        IconBtn {
            button,
            tooltip: tooltip.to_string(),
        }
    }

    /// Reads as pressed while on (a panel is open, a mode is chosen).
    pub fn selected(mut self, on: bool) -> Self {
        self.button = self.button.selected(on);
        self
    }

    /// Reads as open while `open` (it holds a popup).
    pub fn expanded(mut self, open: bool) -> Self {
        self.button = self.button.expanded(open);
        self
    }

    pub fn disabled(mut self, disabled: bool) -> Self {
        self.button = self.button.disabled(disabled);
        self
    }

    pub fn on_press(mut self, f: impl Fn(&mut App, &mut Act) + 'static) -> Self {
        self.button = self.button.on_press(f);
        self
    }

    pub fn build(self, cx: &Cx) -> El<App> {
        self.button.build(cx).tooltip(self.tooltip)
    }
}

/// A compact, optically concentric close button nested inside a rounded tab, pill, or chip.
/// Callers inset the enclosing pill by `space::XS` on the trailing edge and pass
/// `pill_height - 2.0 * space::XS` for `size`, yielding equal top, bottom, and trailing margins
/// with a concentric inner corner radius.
pub fn pill_close_button(
    cx: &Cx,
    key: &str,
    label: &str,
    size: f32,
    glyph: impl Into<Icon>,
) -> El<App> {
    let t = cx.theme();
    let tk = Tokens::of(t);
    let inner_r = (tk.radius.control - super::tokens::space::XS).max(2.0);
    let icon_sz = (size - super::tokens::space::SM).clamp(10.0, 12.0);
    row()
        .key(key)
        .role(Role::Button)
        .label(label)
        .focusable()
        .focus_ring(t.colors.focus_ring)
        .size(size, size)
        .shrink(0.0)
        .radius(inner_r)
        .align(Align::Center)
        .justify(Justify::Center)
        .hover_fill(super::tokens::color::hover(t))
        .pressed_fill(super::tokens::color::pressed(t))
        .child(icon(glyph).size(icon_sz).color(t.colors.text_muted).el())
}

/// A filter chip that is on or off, as high as the controls beside it. Chain
/// `.on_change(..)`, then `.build(cx)`.
pub fn chip_toggle(cx: &Cx, key: &str, label: &str, on: bool) -> Toggle<App> {
    Toggle::new(key, label, on)
        .size(size_of(cx.theme()))
        .variant(ButtonVariant::Ghost)
}

/// A one-line text field of the pane body's height (`control_h`, 32 px).
/// Label it with [`super::form`] (`row`, `field`) rather than `TextInput::prefix`, which
/// shrinks the inner input below `control_h` and uses an off-scale 11.5 px prefix label.
pub fn field(cx: &Cx, key: &str, label: &str, value: impl Into<String>) -> TextInput<App> {
    TextInput::new(key, label, text::sanitize_display(value)).size(input_size(cx.theme()))
}

/// A state or a count beside other words, 20 px.
pub fn tag(cx: &Cx, label: impl Into<String>, tone: Tone) -> El<App> {
    Tag::new(label)
        .tone(tone)
        .size(TagSize::Small)
        .radius(super::tokens::Tokens::of(cx.theme()).radius.tag)
        .build(cx)
}

/// The keys of a shortcut, quiet.
pub fn key_hint<'a>(cx: &Cx, keys: impl IntoIterator<Item = &'a str>) -> El<App> {
    Kbd::new(keys).variant(KbdVariant::Subtle).build(cx)
}

type Choose = Rc<dyn Fn(&mut App, usize)>;
type Open = Rc<dyn Fn(&mut App, bool)>;
type Pick = Rc<dyn Fn(&mut App, &mut Act, usize)>;

/// A select as wide as its longest option (up to [`Select::max_w`]).
pub struct Select {
    key: String,
    label: String,
    options: Vec<String>,
    selected: Option<usize>,
    open: bool,
    on_open: Option<Open>,
    on_choose: Option<Choose>,
    max_w: f32,
}

/// A select: `label` names it (and shows while nothing is chosen).
pub fn select(key: &str, label: &str) -> Select {
    Select {
        key: key.to_string(),
        label: label.to_string(),
        options: Vec::new(),
        selected: None,
        open: false,
        on_open: None,
        on_choose: None,
        max_w: 280.0,
    }
}

/// What the kit's select draws round its words: the room before them, the chevron's box and
/// the room after it.
const SELECT_CHROME: (f32, f32) = (14.0, 36.0);

impl Select {
    pub fn option(mut self, label: impl Into<String>) -> Self {
        self.options.push(label.into());
        self
    }

    pub fn options<T: Into<String>>(mut self, labels: impl IntoIterator<Item = T>) -> Self {
        self.options.extend(labels.into_iter().map(Into::into));
        self
    }

    pub fn selected(mut self, at: Option<usize>) -> Self {
        self.selected = at;
        self
    }

    pub fn open(mut self, open: bool) -> Self {
        self.open = open;
        self
    }

    pub fn on_open(mut self, f: impl Fn(&mut App, bool) + 'static) -> Self {
        self.on_open = Some(Rc::new(f));
        self
    }

    /// The choice; the list closes by itself.
    pub fn on_choose(mut self, f: impl Fn(&mut App, usize) + 'static) -> Self {
        self.on_choose = Some(Rc::new(f));
        self
    }

    /// The widest it gets; a longer option is cut with "…".
    pub fn max_w(mut self, w: f32) -> Self {
        self.max_w = w;
        self
    }

    pub fn build(self, cx: &Cx) -> El<App> {
        let t = cx.theme();
        let tk = Tokens::of(t);
        let mut kit = KitSelect::new(self.key.as_str(), self.label.as_str())
            .selected(self.selected)
            .open(self.open);
        for o in &self.options {
            kit = kit.option(o.as_str());
        }
        let on_open = self.on_open.clone();
        kit = kit.on_open(move |s: &mut App, open| {
            if let Some(f) = &on_open {
                f(s, open);
            }
        });
        let close = self.on_open;
        let choose = self.on_choose;
        kit = kit.on_choose(move |s: &mut App, i| {
            if let Some(f) = &close {
                f(s, false);
            }
            if let Some(f) = &choose {
                f(s, i);
            }
        });
        // An invisible column of every option sets the width: as wide as the longest.
        let mut sizer = col()
            .h(0.0)
            .clip()
            .a11y_hidden(true)
            .pad_edges(weft::Edges {
                top: 0.0,
                right: SELECT_CHROME.1,
                bottom: 0.0,
                left: SELECT_CHROME.0,
            });
        for o in std::iter::once(&self.label).chain(&self.options) {
            sizer = sizer.child(text::label(t, o.as_str()));
        }
        col()
            .shrink(0.0)
            .min_w(0.0)
            // `max_w` is given at the 13 px scale; a larger UI font size widens it with the words.
            .max_w(self.max_w * (t.text.sm.size / super::tokens::BODY_SIZE).max(1.0))
            .align(Align::Stretch)
            .child(kit.build(cx).h(tk.control_h).min_w(0.0))
            .child(sizer)
    }
}

/// Segments that hug their words; in a compact pane it may fold into a select.
pub struct Segmented {
    key: String,
    label: String,
    choices: Vec<String>,
    selected: Option<usize>,
    on_select: Option<Pick>,
    fold: Option<(bool, Open)>,
    size: Size,
}

/// Segments named `label`, one per choice; keyed `<key>:<i>`.
pub fn segmented<T: Into<String>>(
    key: &str,
    label: &str,
    choices: impl IntoIterator<Item = T>,
) -> Segmented {
    Segmented {
        key: key.to_string(),
        label: label.to_string(),
        choices: choices.into_iter().map(Into::into).collect(),
        selected: None,
        on_select: None,
        fold: None,
        size: Size::Wide,
    }
}

impl Segmented {
    pub fn selected(mut self, at: Option<usize>) -> Self {
        self.selected = at;
        self
    }

    pub fn on_select(mut self, f: impl Fn(&mut App, &mut Act, usize) + 'static) -> Self {
        self.on_select = Some(Rc::new(f));
        self
    }

    /// In a [`Size::Compact`] pane, a menu button (its menu open while `open`) instead; its
    /// choices are keyed `<key>:menu:<i>`.
    pub fn fold(
        mut self,
        size: Size,
        open: bool,
        on_open: impl Fn(&mut App, bool) + 'static,
    ) -> Self {
        self.size = size;
        self.fold = Some((open, Rc::new(on_open)));
        self
    }

    pub fn build(self, cx: &Cx) -> El<App> {
        if self.size == Size::Compact
            && let Some((open, on_open)) = self.fold
        {
            let shown = self
                .selected
                .and_then(|i| self.choices.get(i))
                .map_or(self.label.as_str(), String::as_str);
            let trigger = button(cx, &self.key, shown, Kind::Quiet)
                .trailing_icon(weft::Builtin::ChevronDown)
                .build(cx);
            let items = self
                .choices
                .iter()
                .enumerate()
                .map(|(i, c)| {
                    let f = self.on_select.clone();
                    MenuOption::new(c.as_str())
                        .checked(self.selected == Some(i))
                        .on_press(move |s, a| {
                            if let Some(f) = &f {
                                f(s, a, i);
                            }
                        })
                })
                .collect();
            return Dropdown::custom(self.key.as_str(), self.label.as_str(), trigger)
                .items(items)
                .open(open)
                .on_open(move |s, o| on_open(s, o))
                .build(cx);
        }
        let key = self.key;
        let count = self.choices.len();
        let selected = self.selected;
        let mut track = SegmentTrack::new(key.as_str(), self.label.as_str())
            .role(Role::RadioGroup)
            .size(size_of(cx.theme()))
            .equal(false)
            .selected(selected);
        for c in &self.choices {
            track = track.segment(Segment::new(c.as_str()));
        }
        let labels = self.choices;
        let on_select = self.on_select;
        let pick = on_select.clone();
        let cell_key = key.clone();
        let focus_ring = cx.theme().colors.focus_ring;
        let t = cx.theme();
        // A segment's words go semibold when it is chosen: each keeps the room of its bold
        // words (the kit's cell padding either side), so a choice moves no other segment.
        let widths: Vec<f32> = labels
            .iter()
            .map(|l| super::layout::strong_w(t.text.sm.size, l) + 2.0 * (t.spacing.s3 + 1.0))
            .collect();
        let track = track.build_with(cx, move |i, cell| {
            let mut cell = cell
                .min_w(widths[i])
                .key(format!("{cell_key}:{i}"))
                .role(Role::Radio)
                .label(labels[i].clone())
                .checked(selected == Some(i))
                .a11y_position(i, count)
                .focusable()
                .focus_ring(focus_ring);
            if let Some(f) = &pick {
                let f = Rc::clone(f);
                cell = cell.on_press_with(move |s, a| f(s, a, i));
            }
            cell
        });
        // One fill, one frame: the track is a well with no line of its own, and only the chosen
        // segment's pill is outlined.
        let track = track
            .fill(color::well(t))
            .border(1.0, weft::Color::TRANSPARENT);
        let Some(f) = on_select else { return track };
        let from = (0..count)
            .find(|i| cx.is_focused(&format!("{key}:{i}")))
            .or(selected);
        track.on_key_with(move |s, a: &mut Act, ev: &KeyEvent| {
            let to = match (ev.key.as_str(), from) {
                ("ArrowRight" | "ArrowDown", Some(i)) if i + 1 < count => i + 1,
                ("ArrowLeft" | "ArrowUp", Some(i)) if i > 0 => i - 1,
                ("ArrowRight" | "ArrowDown" | "ArrowLeft" | "ArrowUp", None) if count > 0 => 0,
                _ => return false,
            };
            f(s, a, to);
            a.focus(format!("{key}:{to}"));
            true
        })
    }
}

/// A row of controls left to right at the gap, centred on one line.
pub fn controls(cx: &Cx, items: impl IntoIterator<Item = El<App>>) -> El<App> {
    row()
        .gap(Tokens::of(cx.theme()).gap)
        .align(Align::Center)
        .children(items)
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use std::cell::Cell;

    use weft::Runtime;

    use super::*;
    use crate::backend::workspace_catalog::create_workspace_dir;
    use crate::shell::appearance::Appearance;

    const CHOICES: [&str; 3] = ["Lines", "Wide surfaces", "Mi"];

    thread_local! {
        static CHOSEN: Cell<usize> = const { Cell::new(0) };
    }

    fn view(_: &App, cx: &Cx) -> El<App> {
        col().child(
            segmented("seg", "Choice", CHOICES)
                .selected(Some(CHOSEN.get()))
                .on_select(|_, _, _| {})
                .build(cx),
        )
    }

    /// The width of the track and of each segment with segment `chosen` chosen.
    fn widths(chosen: usize) -> Vec<f32> {
        CHOSEN.set(chosen);
        let temp = tempfile::tempdir().unwrap();
        let dir = create_workspace_dir(&temp.path().join("w"), "W").unwrap();
        let mut rt = Runtime::new(App::new(&dir, true), view, (600.0, 200.0), 1.0, false);
        rt.set_fonts(crate::ui::fonts());
        let (light, dark) = Appearance::default().themes();
        rt.set_themes(light, dark);
        rt.advance(0.1);
        std::iter::once("seg".to_string())
            .chain((0..CHOICES.len()).map(|i| format!("seg:{i}")))
            .map(|k| rt.rect_of(&k).unwrap().w)
            .collect()
    }

    #[test]
    fn a_segments_width_does_not_change_when_it_is_chosen() {
        let first = widths(0);
        for chosen in 1..CHOICES.len() {
            let now = widths(chosen);
            for (i, (a, b)) in first.iter().zip(&now).enumerate() {
                assert!(
                    (a - b).abs() < 0.01,
                    "element {i} is {a} px with the first chosen and {b} px with {chosen} chosen"
                );
            }
        }
    }
}
