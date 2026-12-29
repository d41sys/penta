//! The controls, each a weft-kit component with the metrics fixed once: one height for every
//! control in a pane body ([`Tokens::control_h`]), one primary per pane, segments and selects
//! that hug their words.

use std::rc::Rc;

use weft::kit::{
    Button, ButtonSize, ButtonVariant, IconButton, InputSize, Kbd, KbdVariant, MenuOption,
    OptionRow, Segment, SegmentTrack, Select as KitSelect, Tag, TagSize, TextInput, Toggle, Tone,
};
use weft::{
    Act, Align, Builtin, Cross, Cx, El, Icon, Justify, KeyEvent, Placement, Role, Side, Theme, col,
    icon, overlay, row,
};

use super::Size;
use super::scroll::FadeScroll;
use super::text;
use super::tokens::{Tokens, color};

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

/// What [`field`] draws with, its size and that of the words typed in it, for a field put
/// together from the kit's `InputShell` because it has keys of its own.
pub fn input_look(t: &Theme) -> (InputSize, f32) {
    let size = input_size(t);
    let words = match size {
        InputSize::Medium => t.text.sm.size - 1.0,
        _ => t.text.sm.size - 1.5,
    };
    (size, words.max(11.0))
}

/// A button of the pane body's height. Chain `.icon(..)`, `.disabled(..)`, `.on_press(..)`,
/// then `.build(cx)`.
pub fn button<S: 'static>(cx: &Cx, key: &str, label: &str, kind: Kind) -> Button<S> {
    let b = Button::new(key, label).size(size_of(cx.theme()));
    match kind {
        Kind::Primary => b.variant(ButtonVariant::Primary),
        Kind::Quiet => b.variant(ButtonVariant::Secondary),
        Kind::Ghost => b.variant(ButtonVariant::Outline),
        Kind::Danger => b.variant(ButtonVariant::Secondary).danger(true),
    }
}

/// A square icon button of the pane body's height; `label` is its name and its tooltip.
pub fn icon_button<S: 'static>(
    cx: &Cx,
    key: &str,
    label: &str,
    glyph: impl Into<Icon>,
) -> IconBtn<S> {
    IconBtn::new(
        IconButton::new(key, label, glyph).size(size_of(cx.theme())),
        label,
    )
}

/// A square icon button for the top bar and an island's header (28 px); `label` is its name
/// and its tooltip.
pub fn chrome_button<S: 'static>(key: &str, label: &str, glyph: impl Into<Icon>) -> IconBtn<S> {
    IconBtn::new(
        IconButton::new(key, label, glyph).size(ButtonSize::Compact),
        label,
    )
}

/// An icon button: it fills under the pointer, and it always carries its name as a tooltip,
/// since a picture alone does not say what it does. Built by [`icon_button`] and
/// [`chrome_button`].
pub struct IconBtn<S> {
    button: IconButton<S>,
    tooltip: String,
}

impl<S: 'static> IconBtn<S> {
    fn new(button: IconButton<S>, tooltip: &str) -> IconBtn<S> {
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

    pub fn on_press(mut self, f: impl Fn(&mut S, &mut Act) + 'static) -> Self {
        self.button = self.button.on_press(f);
        self
    }

    pub fn build(self, cx: &Cx) -> El<S> {
        self.button.build(cx).tooltip(self.tooltip)
    }
}

/// A compact, optically concentric close button nested inside a rounded tab, pill, or chip.
/// Callers inset the enclosing pill by `space::XS` on the trailing edge and pass
/// `pill_height - 2.0 * space::XS` for `size`, yielding equal top, bottom, and trailing margins
/// with a concentric inner corner radius.
pub fn pill_close_button<S: 'static>(
    cx: &Cx,
    key: &str,
    label: &str,
    size: f32,
    glyph: impl Into<Icon>,
) -> El<S> {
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

/// The wrap-lines glyph: a line, a line that turns back on itself, and a short one.
fn wrap_icon() -> Icon {
    static ICON: std::sync::LazyLock<Icon> = std::sync::LazyLock::new(|| {
        Icon::from_svg(
            "penta-wrap-lines",
            "<svg xmlns=\"http://www.w3.org/2000/svg\" viewBox=\"0 0 24 24\"><g fill=\"none\" stroke=\"#000\" stroke-linecap=\"round\" stroke-linejoin=\"round\" stroke-width=\"1.5\"><path d=\"M3 6H21\"/><path d=\"M3 12H16.5C18.43 12 20 13.57 20 15.5C20 17.43 18.43 19 16.5 19H12\"/><path d=\"M14.5 16.5L12 19L14.5 21.5\"/><path d=\"M3 18H8\"/></g></svg>",
        )
        .unwrap_or_else(|_| Builtin::AlignLeft.icon())
    });
    ICON.clone()
}

/// The one Wrap toggle: an icon button named and tooltipped "Wrap lines", pressed while `on`,
/// asking `set` for the other state when pressed. A reader of long lines has this and no other
/// Wrap control.
pub fn wrap_toggle<S: 'static>(
    cx: &Cx,
    key: &str,
    on: bool,
    set: impl Fn(&mut S, &mut Act, bool) + 'static,
) -> El<S> {
    icon_button(cx, key, cx.text("ui.wrap_lines"), wrap_icon())
        .selected(on)
        .on_press(move |s: &mut S, a| set(s, a, !on))
        .build(cx)
}

/// A filter chip that is on or off, as high as the controls beside it. Chain
/// `.on_change(..)`, then `.build(cx)`.
pub fn chip_toggle<S: 'static>(cx: &Cx, key: &str, label: &str, on: bool) -> Toggle<S> {
    Toggle::new(key, label, on)
        .size(size_of(cx.theme()))
        .variant(ButtonVariant::Ghost)
}

/// A one-line text field of the pane body's height (`control_h`, 32 px).
/// Label it with [`super::form`] (`row`, `field`) rather than `TextInput::prefix`, which
/// shrinks the inner input below `control_h` and uses an off-scale 11.5 px prefix label.
pub fn field<S: 'static>(
    cx: &Cx,
    key: &str,
    label: &str,
    value: impl Into<String>,
) -> TextInput<S> {
    TextInput::new(key, label, text::strip_bom(value)).size(input_size(cx.theme()))
}

/// A state or a count beside other words, 20 px.
pub fn tag<S: 'static>(cx: &Cx, label: impl Into<String>, tone: Tone) -> El<S> {
    Tag::new(label)
        .tone(tone)
        .size(TagSize::Small)
        .radius(super::tokens::Tokens::of(cx.theme()).radius.tag)
        .build(cx)
}

/// The keys of a shortcut, quiet.
pub fn key_hint<'a, S: 'static>(cx: &Cx, keys: impl IntoIterator<Item = &'a str>) -> El<S> {
    Kbd::new(keys).variant(KbdVariant::Subtle).build(cx)
}

type Choose<S> = Rc<dyn Fn(&mut S, &mut Act, usize)>;
type Open<S> = Rc<dyn Fn(&mut S, bool)>;
type Pick<S> = Rc<dyn Fn(&mut S, &mut Act, usize)>;

/// A select as wide as its longest option (up to [`Select::max_w`]).
pub struct Select<S> {
    key: String,
    label: String,
    options: Vec<String>,
    /// The options that cannot be chosen, each with why.
    off: Vec<(usize, String)>,
    selected: Option<usize>,
    open: bool,
    on_open: Option<Open<S>>,
    on_choose: Option<Choose<S>>,
    max_w: f32,
    chrome: bool,
}

/// A select: `label` names it (and shows while nothing is chosen).
pub fn select<S: 'static>(key: &str, label: &str) -> Select<S> {
    Select {
        key: key.to_string(),
        label: label.to_string(),
        options: Vec::new(),
        off: Vec::new(),
        selected: None,
        open: false,
        on_open: None,
        on_choose: None,
        max_w: 280.0,
        chrome: false,
    }
}

/// What the kit's select draws round its words: the room before them, the chevron's box and
/// the room after it.
pub(crate) const SELECT_CHROME: (f32, f32) = (11.0, 36.0);

impl<S: 'static> Select<S> {
    pub fn option(mut self, label: impl Into<String>) -> Self {
        self.options.push(label.into());
        self
    }

    pub fn options<T: Into<String>>(mut self, labels: impl IntoIterator<Item = T>) -> Self {
        self.options.extend(labels.into_iter().map(Into::into));
        self
    }

    /// An option that stays in the list, dimmed, with `why` under it, and cannot be chosen.
    pub fn unavailable(mut self, label: impl Into<String>, why: impl Into<String>) -> Self {
        self.off.push((self.options.len(), why.into()));
        self.options.push(label.into());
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

    pub fn on_open(mut self, f: impl Fn(&mut S, bool) + 'static) -> Self {
        self.on_open = Some(Rc::new(f));
        self
    }

    /// The choice; the list closes by itself.
    pub fn on_choose(mut self, f: impl Fn(&mut S, usize) + 'static) -> Self {
        self.on_choose = Some(Rc::new(move |s: &mut S, _: &mut Act, i| f(s, i)));
        self
    }

    /// The choice, for a handler that needs the window (to change its theme or language).
    pub fn on_choose_with(mut self, f: impl Fn(&mut S, &mut Act, usize) + 'static) -> Self {
        self.on_choose = Some(Rc::new(f));
        self
    }

    /// At the height of the island header's controls (28 px).
    pub fn chrome(mut self) -> Self {
        self.chrome = true;
        self
    }

    /// The widest it gets; a longer option is cut with "…".
    pub fn max_w(mut self, w: f32) -> Self {
        self.max_w = w;
        self
    }

    pub fn build(self, cx: &Cx) -> El<S> {
        let t = cx.theme();
        let tk = Tokens::of(t);
        // The kit's select draws the trigger only: its own list is not capped to the window or
        // scrolled, so the list is built here ([`options_list`]).
        let mut kit =
            KitSelect::new(self.key.as_str(), self.label.as_str()).selected(self.selected);
        for (i, o) in self.options.iter().enumerate() {
            kit = if self.off.iter().any(|(at, _)| *at == i) {
                kit.disabled_option(o.as_str())
            } else {
                kit.option(o.as_str())
            };
        }
        let open = self.open;
        super::popover::settle_open(cx, &self.key, open);
        let on_open = self.on_open;
        let opens = on_open.clone();
        kit = kit.on_open(move |s: &mut S, want| {
            if let Some(f) = &opens {
                f(s, want);
            }
        });
        let list = open.then(|| {
            options_list(
                cx,
                &self.key,
                &self.options,
                &self.off,
                self.selected,
                on_open,
                self.on_choose,
            )
        });
        let words = self.selected.and_then(|i| self.options.get(i));
        let words = words.unwrap_or(&self.label).clone();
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
            .child(
                kit.build(cx)
                    .expanded(open)
                    // The kit tells cut words in a tooltip too, but the tree does not say so.
                    .tooltip(words)
                    .h(if self.chrome {
                        tk.chrome_h
                    } else {
                        tk.control_h
                    })
                    .min_w(0.0),
            )
            .children(list)
            .child(sizer)
    }
}

/// The tallest a select's list gets; more options scroll inside it.
pub const LIST_MAX_H: f32 = 320.0;

/// A select's open list: an overlay against the trigger `key`, as wide as it, on the side with
/// the room (Weft flips it and caps it to the room that side leaves), whose rows scroll inside
/// it. The chosen row has the focus when it opens, the arrow keys move the focus (a focus
/// is scrolled into view), and a press outside or Escape closes it.
fn options_list<S: 'static>(
    cx: &Cx,
    key: &str,
    options: &[String],
    off: &[(usize, String)],
    selected: Option<usize>,
    on_open: Option<Open<S>>,
    on_choose: Option<Choose<S>>,
) -> El<S> {
    let t = cx.theme();
    let list_key = format!("{key}:list");
    let dismiss = on_open.clone();
    let mut rows = col()
        .w_full()
        .shrink(1.0)
        .min_h(0.0)
        .pad(super::space::XS)
        .role(Role::ListBox)
        .label(key)
        .arrow_nav(weft::Nav::Vertical)
        .fade_scroll_y(cx, &format!("{list_key}-scroll"), super::Surface::Raised);
    for (i, label) in options.iter().enumerate() {
        let chosen = selected == Some(i);
        let row_key = format!("{list_key}:{i}");
        let (hover_key, choose, close) = (row_key.clone(), on_choose.clone(), on_open.clone());
        let why = off.iter().find(|(at, _)| *at == i).map(|(_, why)| why);
        let mut option = OptionRow::new(row_key, label.as_str()).disabled(why.is_some());
        if let Some(why) = why {
            option = option.description(why.as_str());
        }
        let mut built = option
            .selected(chosen)
            .check(chosen)
            .lead_slot(true)
            .in_menu(true)
            .highlighted(chosen)
            .focusable(why.is_none())
            .on_hover(move |_, a, over| {
                // The arrow keys go on from the row the pointer is on.
                if over {
                    a.focus(hover_key.as_str());
                }
                a.view_unchanged();
            })
            .on_press(move |s: &mut S, a| {
                if let Some(f) = &close {
                    f(s, false);
                }
                if let Some(f) = &choose {
                    f(s, a, i);
                }
            })
            .build(cx);
        // A tool hears why with the name, as the eye reads it under it.
        if let Some(why) = why {
            built = built.label(format!("{label}, {why}"));
        }
        rows = rows.child(built);
    }
    let mut place = Placement::default()
        .side(Side::Bottom)
        .cross(Cross::Start)
        .gap(4.0);
    if let Some(margin) = super::popover::popup_margin(&Tokens::of(t), cx.size().0) {
        place = place.margin(margin);
    }
    let mut list = overlay()
        .key(list_key.as_str())
        .anchor(key)
        .placement(place)
        .max_h(LIST_MAX_H)
        .match_anchor_width()
        .hover_group()
        .on_dismiss(move |s: &mut S| {
            if let Some(f) = &dismiss {
                f(s, false);
            }
        });
    if let Some(i) = selected {
        list = list.initial_focus(format!("{list_key}:{i}"));
    }
    // The overlay lays out as a row whose width is the anchor's at least: the column inside it
    // grows to take it and, short of height, gives way (as `popover_panel`'s does) so its rows
    // scroll.
    super::popover::floating(t, list).child(
        col()
            .grow(1.0)
            .shrink(1.0)
            .min_w(0.0)
            .min_h(0.0)
            .child(rows),
    )
}

/// Segments that hug their words; in a compact pane it may fold into a select.
pub struct Segmented<S> {
    key: String,
    label: String,
    choices: Vec<String>,
    selected: Option<usize>,
    on_select: Option<Pick<S>>,
    fold: Option<(bool, Open<S>)>,
    size: Size,
    chrome: bool,
}

/// Segments named `label`, one per choice; keyed `<key>:<i>`.
pub fn segmented<T: Into<String>, S: 'static>(
    key: &str,
    label: &str,
    choices: impl IntoIterator<Item = T>,
) -> Segmented<S> {
    Segmented {
        key: key.to_string(),
        label: label.to_string(),
        choices: choices.into_iter().map(Into::into).collect(),
        selected: None,
        on_select: None,
        fold: None,
        size: Size::Wide,
        chrome: false,
    }
}

impl<S: 'static> Segmented<S> {
    /// At the height of the island header's controls (28 px).
    pub fn chrome(mut self) -> Self {
        self.chrome = true;
        self
    }

    pub fn selected(mut self, at: Option<usize>) -> Self {
        self.selected = at;
        self
    }

    pub fn on_select(mut self, f: impl Fn(&mut S, &mut Act, usize) + 'static) -> Self {
        self.on_select = Some(Rc::new(f));
        self
    }

    /// In a [`Size::Compact`] pane, a menu button (its menu open while `open`) instead; its
    /// choices are keyed `<key>:menu:<i>`.
    pub fn fold(
        mut self,
        size: Size,
        open: bool,
        on_open: impl Fn(&mut S, bool) + 'static,
    ) -> Self {
        self.size = size;
        self.fold = Some((open, Rc::new(on_open)));
        self
    }

    pub fn build(self, cx: &Cx) -> El<S> {
        if self.size == Size::Compact
            && let Some((open, on_open)) = self.fold
        {
            let shown = self
                .selected
                .and_then(|i| self.choices.get(i))
                .map_or(self.label.as_str(), String::as_str);
            let mut trigger = button(cx, &self.key, shown, Kind::Quiet)
                .trailing_icon(weft::Builtin::ChevronDown)
                .build(cx);
            if self.chrome {
                trigger = trigger.h(Tokens::of(cx.theme()).chrome_h);
            }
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
            return super::popover::dropdown(cx, &self.key, self.label.as_str(), trigger, open)
                .items(items)
                .on_open(move |s, o| on_open(s, o))
                .build(cx);
        }
        let key = self.key;
        let count = self.choices.len();
        let selected = self.selected;
        let mut track = SegmentTrack::new(key.as_str(), self.label.as_str())
            .role(Role::RadioGroup)
            .size(if self.chrome {
                ButtonSize::Compact
            } else {
                size_of(cx.theme())
            })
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
        // In a column that stretches its children the track would fill the line; in a row it
        // keeps the width of its segments.
        let hug = |track: El<S>| row().shrink(0.0).child(track);
        let Some(f) = on_select else {
            return hug(track);
        };
        let from = (0..count)
            .find(|i| cx.is_focused(&format!("{key}:{i}")))
            .or(selected);
        hug(track.on_key_with(move |s, a: &mut Act, ev: &KeyEvent| {
            let to = match (ev.key.as_str(), from) {
                ("ArrowRight" | "ArrowDown", Some(i)) if i + 1 < count => i + 1,
                ("ArrowLeft" | "ArrowUp", Some(i)) if i > 0 => i - 1,
                ("ArrowRight" | "ArrowDown" | "ArrowLeft" | "ArrowUp", None) if count > 0 => 0,
                _ => return false,
            };
            f(s, a, to);
            a.focus(format!("{key}:{to}"));
            true
        }))
    }
}

/// A button of a [`ButtonRow`]: its kind, key, words, what else to chain on it, its tooltip.
type Item<S> = (
    Kind,
    String,
    String,
    Box<dyn FnOnce(Button<S>) -> Button<S>>,
    Option<String>,
);

/// A group of text buttons side by side: at most one is [`Kind::Primary`] and it always comes
/// last (rightmost); the others keep the order they were added in. A destructive one is
/// [`Kind::Danger`] and counts as the primary when there is no other; the rest [`Kind::Quiet`] or [`Kind::Ghost`]. Built by [`button_row`].
pub struct ButtonRow<S> {
    key: String,
    items: Vec<Item<S>>,
    end: bool,
}

/// A [`ButtonRow`] keyed `key`.
pub fn button_row<S: 'static>(key: &str) -> ButtonRow<S> {
    ButtonRow {
        key: key.to_string(),
        items: Vec::new(),
        end: false,
    }
}

impl<S: 'static> ButtonRow<S> {
    /// A button keyed `key` and worded `label`; `more` chains `.on_press(..)`, `.icon(..)`,
    /// `.disabled(..)` on it.
    pub fn button(
        mut self,
        key: &str,
        label: &str,
        kind: Kind,
        more: impl FnOnce(Button<S>) -> Button<S> + 'static,
    ) -> Self {
        self.items.push((
            kind,
            key.to_string(),
            label.to_string(),
            Box::new(more),
            None,
        ));
        self
    }

    /// The tooltip of the button added last.
    pub fn tooltip(mut self, words: impl Into<String>) -> Self {
        if let Some(item) = self.items.last_mut() {
            item.4 = Some(words.into());
        }
        self
    }

    /// The row's buttons against the end of its line (a footer, a run bar), not the start.
    pub fn at_end(mut self) -> Self {
        self.end = true;
        self
    }

    /// The row, keyed `<key>`. A group of two or more with no primary, or with two, is a mistake in the caller and panics in debug.
    pub fn build(mut self, cx: &Cx) -> El<S> {
        // A destructive action is the row's primary when it has no other.
        let count = |k: Kind| self.items.iter().filter(|i| i.0 == k).count();
        let (primaries, dangers) = (count(Kind::Primary), count(Kind::Danger));
        debug_assert!(
            self.items.len() < 2 || primaries == 1 || (primaries == 0 && dangers == 1),
            "{}: a group of {} buttons has one primary, not {primaries}",
            self.key,
            self.items.len()
        );
        self.items.sort_by_key(|i| i.0 == Kind::Primary);
        let items =
            std::mem::take(&mut self.items)
                .into_iter()
                .map(|(kind, key, label, more, tip)| {
                    let b = more(button(cx, &key, &label, kind)).build(cx);
                    match tip {
                        Some(tip) => b.tooltip(tip),
                        None => b,
                    }
                });
        let row = row()
            .key(self.key)
            .role(Role::Group)
            .label(cx.text("ui.actions"))
            .gap(Tokens::of(cx.theme()).gap)
            .align(Align::Center);
        if self.end {
            row.w_full().child(weft::el().grow(1.0)).children(items)
        } else {
            row.children(items)
        }
    }
}

/// A row of controls left to right at the gap, centred on one line.
pub fn controls<S: 'static>(cx: &Cx, items: impl IntoIterator<Item = El<S>>) -> El<S> {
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
    use crate::testing::Demo;
    use crate::theme::{Look, penta_pair};

    const CHOICES: [&str; 3] = ["Lines", "Wide surfaces", "Mi"];

    thread_local! {
        static CHOSEN: Cell<usize> = const { Cell::new(0) };
        static PICKED: Cell<Option<usize>> = const { Cell::new(None) };
    }

    fn with_one_off(_: &Demo, cx: &Cx) -> El<Demo> {
        col().child(
            select("pick", "Pick")
                .option("First")
                .unavailable("Second", "Needs its password again")
                .open(true)
                .on_choose(|_, i| PICKED.set(Some(i)))
                .build(cx),
        )
    }

    #[test]
    fn an_option_that_is_unavailable_says_why_and_is_not_chosen() {
        let mut rt = Runtime::new(Demo::default(), with_one_off, (600.0, 400.0), 1.0, false);
        crate::testing::english(&mut rt);
        rt.set_fonts(crate::fonts());
        rt.a11y_tree_update();
        rt.advance(0.3);
        let said = rt.a11y_json().expect("the tree").to_string();
        assert!(said.contains("Needs its password again"), "{said}");
        rt.press_key("pick:list:1");
        assert_eq!(PICKED.get(), None);
        assert!(rt.press_key("pick:list:0"));
        assert_eq!(PICKED.get(), Some(0));
    }

    fn view(_: &Demo, cx: &Cx) -> El<Demo> {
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
        let mut rt = Runtime::new(Demo::default(), view, (600.0, 200.0), 1.0, false);
        crate::testing::english(&mut rt);
        rt.set_fonts(crate::fonts());
        let (light, dark) = penta_pair(Look::default());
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

    #[test]
    fn the_segmented_track_is_as_wide_as_its_segments_not_as_its_column() {
        CHOSEN.set(0);
        let mut rt = Runtime::new(Demo::default(), view, (600.0, 200.0), 1.0, false);
        crate::testing::english(&mut rt);
        rt.set_fonts(crate::fonts());
        let (light, dark) = penta_pair(Look::default());
        rt.set_themes(light, dark);
        rt.advance(0.1);
        let at = |rt: &mut Runtime<Demo>, k: &str| rt.rect_of(k).unwrap();
        let (track, first, last) = (
            at(&mut rt, "seg"),
            at(&mut rt, "seg:0"),
            at(&mut rt, "seg:2"),
        );
        let (before, after) = (first.x - track.x, track.x + track.w - (last.x + last.w));
        assert!(
            (before - after).abs() < 0.5 && before < 8.0,
            "track {track:?} holds {first:?}..{last:?} with {before} and {after} around them"
        );
    }

    fn low_select(_: &Demo, cx: &Cx) -> El<Demo> {
        col().w_full().h_full().child(weft::el().h(360.0)).child(
            select("low", "Pick")
                .options((0..40).map(|i| format!("Choice {i}")))
                .open(true)
                .on_open(|_: &mut Demo, _| {})
                .build(cx),
        )
    }

    #[test]
    fn a_long_list_opened_low_in_the_window_stays_under_the_top_bar_and_scrolls() {
        use crate::Parts;
        use crate::testing::window;
        let mut rt = window(low_select, (900.0, 600.0), true, Parts::Lines);
        rt.advance(0.5);
        rt.frame();
        let list = rt.rect_of("low:list").expect("the list");
        let bar = Tokens::of(&penta_pair(Look::default()).1).bar_h;
        assert!(list.y >= bar, "{list:?} covers the top bar");
        assert!(
            list.h <= LIST_MAX_H + 0.5 && list.y + list.h <= 600.0,
            "{list:?}"
        );
    }

    thread_local! {
        static WRAP: Cell<bool> = const { Cell::new(false) };
    }

    fn wrap_view(_: &Demo, cx: &Cx) -> El<Demo> {
        col().child(wrap_toggle(cx, "t-wrap", WRAP.get(), |_, _, _| {}))
    }

    #[test]
    fn the_wrap_toggle_is_an_icon_named_wrap_lines_that_reads_pressed_while_on() {
        use crate::Parts;
        use crate::testing::{node, window};
        let mut seen = Vec::new();
        for on in [false, true] {
            WRAP.set(on);
            let mut rt = window(wrap_view, (300.0, 100.0), true, Parts::Lines);
            let n = node(&mut rt, "t-wrap").expect("the toggle");
            assert_eq!(n["label"], "Wrap lines");
            assert_eq!(n["tooltip"], "Wrap lines");
            assert!(n.get("text").is_none(), "icon only: {n}");
            seen.push(n);
        }
        assert_ne!(seen[0], seen[1], "pressed is told");
    }

    fn row_view(_: &Demo, cx: &Cx) -> El<Demo> {
        col().w_full().child(
            button_row("acts")
                .button("act-delete", "Reset", Kind::Quiet, |b| b)
                .tooltip("Back to the saved values")
                .button("act-save", "Save", Kind::Primary, |b| b)
                .button("act-cancel", "Cancel", Kind::Ghost, |b| b)
                .at_end()
                .build(cx),
        )
    }

    #[test]
    fn a_button_row_puts_its_one_primary_last_at_the_end_of_the_line() {
        use crate::Parts;
        use crate::testing::window;
        let mut rt = window(row_view, (500.0, 100.0), true, Parts::Lines);
        let at = |rt: &mut Runtime<Demo>, k: &str| rt.rect_of(k).expect(k);
        let (del, save, cancel) = (
            at(&mut rt, "act-delete"),
            at(&mut rt, "act-save"),
            at(&mut rt, "act-cancel"),
        );
        assert!(
            del.x < cancel.x && cancel.x < save.x,
            "{del:?} {cancel:?} {save:?}"
        );
        let row = at(&mut rt, "acts");
        assert!(
            (save.x + save.w - (row.x + row.w)).abs() < 0.01,
            "at the end"
        );
        let reset = crate::testing::node(&mut rt, "act-delete").expect("the button");
        assert_eq!(reset["tooltip"], "Back to the saved values");
    }

    #[test]
    fn a_select_fits_its_longest_option_and_fields_start_on_one_edge() {
        fn view(_: &Demo, cx: &Cx) -> El<Demo> {
            col().w(400.0).align(Align::Start).children([
                select("sel", "Format")
                    .options(CHOICES)
                    .selected(Some(1))
                    .build(cx),
                field(cx, "one", "One", "a").build(cx),
            ])
        }
        let mut rt = Runtime::new(Demo::default(), view, (600.0, 400.0), 1.0, false);
        crate::testing::english(&mut rt);
        rt.set_fonts(crate::fonts());
        let (light, dark) = penta_pair(Look::default());
        rt.set_themes(light, dark);
        rt.advance(0.1);
        let mut rect = |key: &str| rt.rect_of(key).unwrap();
        // No room is left over beside the longest option, nor is it cut.
        let (sel, words) = (rect("sel"), rect("sel:body"));
        assert_eq!(words.x - sel.x, SELECT_CHROME.0);
        assert_eq!(sel.right() - words.right(), SELECT_CHROME.1);
        // The words of one line and of many start as far in.
        let one = rect("one:input").x - rect("one").x;
        assert_eq!(one, crate::wells::WELL_PAD);
    }
}
