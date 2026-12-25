//! The pieces a pane is laid out with: toolbars, section headers, dividers, empty states.

use std::collections::HashMap;
use std::sync::{Arc, LazyLock, Mutex};

use weft::kit::{CodeEditor, MenuOption};
use weft::{Act, Align, Builtin, Cross, Cx, El, Justify, Role, Side, Theme, col, el, row};
use weft_text::{FontFeatures, FontSystem, LayoutOptions, TextRun, TextStyle};

use super::UiState;
use super::controls::icon_button;
use super::illustration::{Art, illustration};
use super::scroll::{FadeScroll, Surface};
use super::text;
use super::tokens::{Tokens, color, space};

/// One thing in a [`Toolbar`].
pub struct Item<S> {
    el: El<S>,
    width: f32,
    /// Takes the room the other items leave ([`Item::fill`]).
    grows: bool,
    /// `None`: always shown. Otherwise the lowest number leaves first, into "More".
    fold: Option<(u8, MenuOption<S>)>,
}

impl<S: 'static> Item<S> {
    /// A thing that is always shown, `width` wide.
    pub fn new(el: El<S>, width: f32) -> Item<S> {
        Item {
            el,
            width,
            grows: false,
            fold: None,
        }
    }

    /// A thing that takes the room the others leave (a URL field beside a select and a button),
    /// at least `min_w` wide. A start cluster with one has no spacer after it.
    pub fn fill(el: El<S>, min_w: f32) -> Item<S> {
        Item {
            el: el.w(0.0).grow(1.0).min_w(min_w),
            width: min_w,
            grows: true,
            fold: None,
        }
    }

    /// When the toolbar is too narrow it leaves for the "More" menu as `entry`; the lowest
    /// `priority` leaves first.
    pub fn fold(mut self, priority: u8, entry: MenuOption<S>) -> Item<S> {
        self.fold = Some((priority, entry));
        self
    }

    /// An item that only says something (a count, a score): when the toolbar is too narrow it
    /// leaves for "More" as `words`, an entry that reads but takes no press.
    pub fn fold_info(self, priority: u8, words: impl Into<String>) -> Item<S> {
        self.fold(priority, MenuOption::new(words).disabled(true))
    }
}

/// The fonts the window draws with: `main` hands this one to the runtime, so a width measured
/// here is the width drawn.
static FONTS: LazyLock<FontSystem> = LazyLock::new(FontSystem::new);

/// The font system to give the runtime.
pub fn fonts() -> FontSystem {
    FONTS.clone()
}

/// How wide one line of regular sans `words` of `size` px is, as Weft lays it out.
pub fn text_w(size: f32, words: &str) -> f32 {
    measure(words, "system-ui", size, false, super::tokens::REGULAR)
}

/// How wide one line of semibold sans `words` of `size` px is, each digit counted as the widest
/// digit: what a segment keeps for its words so that choosing it (the words go bold) moves
/// nothing, and so that a count in them ("Log 1", then "Log 3") moves nothing while it keeps
/// its number of digits.
pub fn strong_w(size: f32, words: &str) -> f32 {
    if !words.bytes().any(|b| b.is_ascii_digit()) {
        return measure(words, "system-ui", size, false, super::tokens::SEMIBOLD);
    }
    let widest = ('0'..='9')
        .max_by(|a, b| {
            let w = |d: &char| {
                measure(
                    &d.to_string(),
                    "system-ui",
                    size,
                    false,
                    super::tokens::SEMIBOLD,
                )
            };
            w(a).total_cmp(&w(b))
        })
        .unwrap_or('0');
    let held: String = words
        .chars()
        .map(|c| if c.is_ascii_digit() { widest } else { c })
        .collect();
    measure(&held, "system-ui", size, false, super::tokens::SEMIBOLD)
}

/// How wide one line of medium-weight sans `words` of `size` px is: what a tab keeps for its
/// words so that choosing it (the words go medium) moves nothing.
pub fn medium_w(size: f32, words: &str) -> f32 {
    measure(words, "system-ui", size, false, super::tokens::MEDIUM)
}

/// How wide one line of mono `words` with tabular figures ([`super::text::data`]) is.
pub fn data_w(size: f32, words: &str) -> f32 {
    measure(words, "ui-monospace", size, true, super::tokens::REGULAR)
}

type MeasureKey = (String, bool, u32, bool, u16);
const MEASURE_CACHE_CAP: usize = 4096;
static MEASURE_CACHE: LazyLock<Mutex<HashMap<MeasureKey, f32>>> =
    LazyLock::new(|| Mutex::new(HashMap::new()));

fn measure(words: &str, family: &str, size: f32, tabular: bool, weight: u16) -> f32 {
    let clean = text::sanitize_display(words);
    let words = clean.as_str();
    let mono = family == "ui-monospace";
    let key = (clean.clone(), mono, size.to_bits(), tabular, weight);
    if let Ok(cache) = MEASURE_CACHE.lock()
        && let Some(&w) = cache.get(&key)
    {
        return w;
    }
    let style = TextStyle {
        families: Arc::new(vec![family.to_string()]),
        size,
        weight,
        features: FontFeatures {
            tabular_nums: tabular,
            ..FontFeatures::NONE
        },
        ..TextStyle::default()
    };
    let run = TextRun {
        range: 0..words.len(),
        style,
    };
    // A whole pixel more, so a width summed from parts never cuts the last glyph.
    let w = FONTS
        .clone()
        .measure(words, &[run], &LayoutOptions::default())
        .w
        .ceil();
    if let Ok(mut cache) = MEASURE_CACHE.lock() {
        if cache.len() >= MEASURE_CACHE_CAP {
            cache.clear();
        }
        cache.insert(key, w);
    }
    w
}

/// A row of controls one control high that never wraps: a start cluster, an end cluster, and
/// a trailing "More" menu that takes the items that do not fit and the entries that always
/// live there.
pub struct Toolbar<S> {
    key: String,
    width: f32,
    start: Vec<Item<S>>,
    end: Vec<Item<S>>,
    more: Vec<MenuOption<S>>,
}

/// A toolbar keyed `key`, laid out for `width` px (the region it spans, inset included).
/// Its "More" button is `<key>-more` and its entries `<key>-more:menu:<i>`.
pub fn toolbar<S: 'static>(key: &str, width: f32) -> Toolbar<S> {
    Toolbar {
        key: key.to_string(),
        width,
        start: Vec::new(),
        end: Vec::new(),
        more: Vec::new(),
    }
}

/// Where an icon button sits: in a pane body (32) or in a bar (28).
#[derive(Clone, Copy)]
pub(super) enum IconBtnSize {
    Body,
    Chrome,
}

impl IconBtnSize {
    fn of<S: 'static>(
        size: IconBtnSize,
        cx: &Cx,
        key: &str,
        label: &str,
        glyph: impl Into<weft::Icon>,
    ) -> super::IconBtn<S> {
        match size {
            IconBtnSize::Body => icon_button(cx, key, label, glyph),
            IconBtnSize::Chrome => super::chrome_button(key, label, glyph),
        }
    }
}

/// A toolbar button that opens a panel ([`super::popover_panel`]): an icon button keyed
/// `key`, with `count` (when not 0) as a small numeral on its corner, pressed and with
/// `panel` hung under it while the panel is open (`Some`).
pub(super) fn panel_button<S: 'static>(
    cx: &Cx,
    key: &str,
    (label, glyph): (&str, impl Into<weft::Icon>),
    count: usize,
    on_open: impl Fn(&mut S, bool) + 'static,
    panel: Option<El<S>>,
    chrome: IconBtnSize,
) -> El<S> {
    let t = cx.theme();
    let open = panel.is_some();
    let name = if count > 0 {
        format!("{label}, {count} on")
    } else {
        label.to_string()
    };
    let mut b = IconBtnSize::of(chrome, cx, key, &name, glyph)
        .selected(open)
        .expanded(open)
        .on_press(move |s: &mut S, _| on_open(s, !open))
        .build(cx)
        .shrink(0.0);
    if count > 0 {
        let tk = Tokens::of(t);
        b = b.child(
            row()
                .key(format!("{key}-count"))
                .absolute()
                .top(-space::XXS)
                .right(-space::XXS)
                .min_w(tk.text.caption.line)
                .h(tk.text.caption.line)
                .pad_xy(space::XXS, 0.0)
                .radius(tk.text.caption.line / 2.0)
                .fill(t.colors.accent)
                .align(Align::Center)
                .justify(Justify::Center)
                .a11y_hidden(true)
                .child(
                    text::caption(t, count.to_string())
                        .color(t.colors.on_accent)
                        .tabular_nums(),
                ),
        );
    }
    b.children(panel)
}

impl<S: UiState> Toolbar<S> {
    pub fn start(mut self, item: Item<S>) -> Self {
        self.start.push(item);
        self
    }

    pub fn end(mut self, item: Item<S>) -> Self {
        self.end.push(item);
        self
    }

    /// The standard Filter button at the end, keyed `key` (a funnel): `active` is how many
    /// filters are in force, `panel` the pane's filter panel while it is open.
    pub fn filter(
        self,
        cx: &Cx,
        key: &str,
        active: usize,
        on_open: impl Fn(&mut S, bool) + 'static,
        panel: Option<El<S>>,
    ) -> Self {
        let size = IconBtnSize::Body;
        let b = panel_button(
            cx,
            key,
            ("Filter", Builtin::Filter),
            active,
            on_open,
            panel,
            size,
        );
        let w = Tokens::of(cx.theme()).control_h;
        self.end(Item::new(b, w))
    }

    /// The standard Table settings button at the end, keyed `key` (columns), its panel
    /// ([`super::table_settings`] in a [`super::popover_panel`]) while it is open.
    pub fn table_settings(
        self,
        cx: &Cx,
        key: &str,
        on_open: impl Fn(&mut S, bool) + 'static,
        panel: Option<El<S>>,
    ) -> Self {
        let b = panel_button(
            cx,
            key,
            ("Table settings", Builtin::Sliders),
            0,
            on_open,
            panel,
            IconBtnSize::Body,
        );
        let w = Tokens::of(cx.theme()).control_h;
        self.end(Item::new(b, w))
    }

    /// An entry that always lives in "More", after the items that folded into it.
    pub fn more(mut self, entry: MenuOption<S>) -> Self {
        self.more.push(entry);
        self
    }

    pub fn build(self, app: &S, cx: &Cx) -> El<S> {
        let t = cx.theme();
        let tk = Tokens::of(t);
        let Toolbar {
            key,
            width,
            start,
            end,
            more,
        } = self;
        let (inset, gap, more_w) = (tk.inset, tk.gap, tk.control_h);
        let mut items: Vec<(bool, Item<S>)> = start
            .into_iter()
            .map(|i| (true, i))
            .chain(end.into_iter().map(|i| (false, i)))
            .collect();
        let room = width - 2.0 * inset;
        let used = |items: &[(bool, Item<S>)], more: bool| -> f32 {
            let n = items.len() + usize::from(more);
            let widths: f32 = items.iter().map(|(_, i)| i.width).sum();
            // The clusters are a gap apart at least.
            widths + n.saturating_sub(1) as f32 * gap + if more { more_w } else { 0.0 }
        };
        let mut folded: Vec<(usize, MenuOption<S>)> = Vec::new();
        while used(&items, !folded.is_empty() || !more.is_empty()) > room {
            let Some(at) = items
                .iter()
                .enumerate()
                .filter_map(|(at, (_, i))| i.fold.as_ref().map(|(p, _)| (*p, at)))
                .min()
                .map(|(_, at)| at)
            else {
                break;
            };
            let (_, item) = items.remove(at);
            if let Some((_, entry)) = item.fold {
                folded.push((at, entry));
            }
        }
        // The menu lists them in the toolbar's order.
        folded.sort_by_key(|(at, _)| std::cmp::Reverse(*at));
        let mut bar = row()
            .key(key.as_str())
            .role(Role::Toolbar)
            .shrink(0.0)
            .pad_xy(inset, 0.0)
            .gap(gap)
            .align(Align::Center)
            .h(tk.control_h + 2.0 * space::SM);
        let filled = items.iter().any(|(first, i)| *first && i.grows);
        let mut ends = Vec::new();
        for (first, item) in items {
            let el = item.el.shrink(0.0);
            if first {
                bar = bar.child(el);
            } else {
                ends.push(el);
            }
        }
        if !filled {
            bar = bar.child(el().grow(1.0));
        }
        bar = bar.children(ends);
        if !folded.is_empty() || !more.is_empty() {
            let mut entries: Vec<MenuOption<S>> =
                folded.into_iter().rev().map(|(_, e)| e).collect();
            if !entries.is_empty() && !more.is_empty() {
                entries.push(MenuOption::separator());
            }
            entries.extend(more);
            let more_key = format!("{key}-more");
            let open = app.open_overflow() == Some(more_key.as_str());
            let trigger = icon_button(cx, &more_key, "More", Builtin::Dots)
                .build(cx)
                .shrink(0.0);
            let shut = more_key.clone();
            bar = bar.child(
                super::dropdown(cx, &more_key, "More", trigger, open)
                    .items(entries)
                    .placement(Side::Bottom, Cross::End)
                    .on_open(move |s: &mut S, o| {
                        s.set_open_overflow(o.then(|| shut.clone()));
                    })
                    .build(cx),
            );
        }
        bar
    }
}

/// The window's smallest size, which every pane lays out in.
pub const MIN_WINDOW: (f32, f32) = (900.0, 600.0);

/// The title strip of a part (Request, Response, a list): `title` on the inset, `trailing` (view
/// tabs, a count, a tool) at the end, on the strip's tint. No rule under it. Prefer
/// [`super::part`], which builds the strip with its body; this is for a strip that goes to
/// [`super::part::Part::bar`].
pub fn section_header<S: 'static>(
    cx: &Cx,
    key: &str,
    title: &str,
    trailing: impl IntoIterator<Item = El<S>>,
) -> El<S> {
    super::part::title_strip(cx.theme(), key, Some(title), None, None, trailing)
}

/// The line between regions: 1 px across its parent.
pub fn divider<S>(t: &Theme) -> El<S> {
    el().h(1.0).shrink(0.0).fill(color::hairline(t))
}

/// The line between regions side by side: 1 px down its parent.
pub fn vdivider<S>(t: &Theme) -> El<S> {
    el().w(1.0).shrink(0.0).h_full().fill(color::hairline(t))
}

/// The width of an empty state's picture; it is three quarters as high.
const ART_W: f32 = 128.0;

/// The least height of a region that gets the picture: under it the picture would push the
/// words or the action out of sight.
const ART_MIN_H: f32 = 300.0;

/// An empty region: a picture, what belongs here, one sentence, and the one thing that fills
/// it. It takes the region by itself: no table head, search, filter or count over it.
pub fn empty_state<S: 'static>(
    cx: &Cx,
    key: &str,
    title: &str,
    message: Option<&str>,
    action: Option<El<S>>,
) -> El<S> {
    empty_scene(cx, key, Art::NothingHere, title, message, action)
}

/// [`empty_state`] with its own picture: [`Art::NoResults`] for a search with no match.
pub fn empty_scene<S: 'static>(
    cx: &Cx,
    key: &str,
    art: Art,
    title: &str,
    message: Option<&str>,
    action: Option<El<S>>,
) -> El<S> {
    // An empty scroll view laid over the region tells its height, one frame late.
    let probe = format!("{key}-probe");
    let picture = cx
        .scroll(&probe)
        .is_none_or(|s| s.viewport.h >= ART_MIN_H)
        .then(|| illustration(cx, &format!("{key}-art"), art, ART_W));
    // Under the words, so it takes no press from the action.
    let under = weft::el()
        .key(probe)
        .absolute()
        .left(0.0)
        .top(0.0)
        .w_full()
        .h_full()
        .scroll_y();
    centred(cx, key, Some(under), picture, title, message, action)
}

/// Why a viewer has nothing to draw: the words alone, since a picture does not fit its box.
pub fn empty_words<S: 'static>(cx: &Cx, key: &str, title: &str, message: &str) -> El<S> {
    centred(cx, key, None, None, title, Some(message), None)
}

fn centred<S: 'static>(
    cx: &Cx,
    key: &str,
    under: Option<El<S>>,
    art: Option<El<S>>,
    title: &str,
    message: Option<&str>,
    action: Option<El<S>>,
) -> El<S> {
    let t = cx.theme();
    let tk = Tokens::of(t);
    // With a picture there is room to stand the action `LG` under the words, the gap included;
    // a region too short for one keeps the plain gap.
    let apart = if art.is_some() {
        space::LG - space::SM
    } else {
        0.0
    };
    col()
        .key(key)
        .role(weft::Role::Status)
        .label(title.to_string())
        .grow(1.0)
        .pad(tk.inset)
        .align(Align::Center)
        .justify(Justify::Center)
        .children(under)
        .child(
            col()
                .max_w(360.0)
                .gap(space::SM)
                .align(Align::Center)
                .children(art)
                // A narrow region wraps the title rather than cutting it.
                .child(
                    text::title(t, title)
                        .max_lines(3)
                        .text_align(weft::TextAlign::Center),
                )
                .children(message.map(|m| {
                    text::body(t, m)
                        .color(t.colors.text_muted)
                        .text_align(weft::TextAlign::Center)
                }))
                .children(action.map(|a| {
                    col()
                        .align(Align::Center)
                        .pad_edges(weft::Edges {
                            top: apart,
                            right: 0.0,
                            bottom: 0.0,
                            left: 0.0,
                        })
                        .child(a)
                })),
        )
}

/// A region: a [`super::part`] with a title strip (`title`, `trailing`) over `body`.
pub fn region<S: 'static>(
    cx: &Cx,
    key: &str,
    title: &str,
    trailing: Vec<El<S>>,
    body: El<S>,
) -> El<S> {
    super::part::part(key)
        .title(title)
        .actions(trailing)
        .body([body])
        .build(cx.theme())
}

/// A detail strip under a table or over a viewer: the chosen row's words on the inset, in a
/// column the caller fills.
pub fn strip<S: 'static>(cx: &Cx, key: &str) -> El<S> {
    let tk = Tokens::of(cx.theme());
    col()
        .key(key)
        .w_full()
        .shrink(0.0)
        .pad_xy(tk.inset, tk.block)
        .gap(space::XS)
}

/// A strip's first line: `lead` (a tag, a location) and `actions` at its end.
pub fn strip_head<S: 'static>(cx: &Cx, lead: Vec<El<S>>, actions: Vec<El<S>>) -> El<S> {
    let tk = Tokens::of(cx.theme());
    row()
        .w_full()
        .min_h(tk.control_h)
        .gap(tk.gap)
        .align(Align::Center)
        .children(lead)
        .child(el().grow(1.0))
        .children(actions)
}

/// A dialog's closing row: its `actions` at its end, the primary last.
pub fn dialog_footer<S: 'static>(cx: &Cx, actions: Vec<El<S>>) -> El<S> {
    let tk = Tokens::of(cx.theme());
    row()
        .w_full()
        .gap(tk.gap)
        .align(Align::Center)
        .child(el().grow(1.0))
        .children(actions)
}

/// A region's loading state: what it waits for, as one line in the middle.
pub fn loading_state<S: 'static>(cx: &Cx, key: &str, words: &str) -> El<S> {
    centred(cx, key, None, None, words, None, None)
}

/// A region that failed, in place of its content: what failed in red and Try again
/// (`<key>-retry`).
pub fn error_state<S: 'static>(
    cx: &Cx,
    key: &str,
    message: &str,
    retry: impl Fn(&mut S, &mut Act) + 'static,
) -> El<S> {
    let t = cx.theme();
    let tk = Tokens::of(t);
    col()
        .key(key)
        .grow(1.0)
        .pad(tk.inset)
        .gap(tk.block)
        .align(Align::Center)
        .justify(Justify::Center)
        .child(
            failed_words(t, message)
                .max_w(480.0)
                .text_align(weft::TextAlign::Center),
        )
        .child(retry_button(cx, key, retry))
}

/// A part that failed inside a region that keeps its other content: the words in red and Try
/// again (`<key>-retry`) beside them.
pub fn error_line<S: 'static>(
    cx: &Cx,
    key: &str,
    message: impl Into<String>,
    retry: impl Fn(&mut S, &mut Act) + 'static,
) -> El<S> {
    let t = cx.theme();
    row()
        .key(key)
        .w_full()
        .gap(space::SM)
        .align(Align::Center)
        .child(failed_words(t, &message.into()).grow(1.0).min_w(0.0))
        .child(retry_button(cx, key, retry).shrink(0.0))
}

/// The red words of something that failed: up to three lines, all of them in the tooltip.
fn failed_words<S: 'static>(t: &Theme, message: &str) -> El<S> {
    text::body(t, message)
        .color(t.colors.danger)
        .role(Role::Alert)
        .max_lines(3)
        .tooltip(message)
}

fn retry_button<S: 'static>(
    cx: &Cx,
    key: &str,
    retry: impl Fn(&mut S, &mut Act) + 'static,
) -> El<S> {
    super::button(cx, &format!("{key}-retry"), "Try again", super::Kind::Quiet)
        .on_press(retry)
        .build(cx)
}

/// The width a button needs for `words` in the body size, with its `icon` when it has one.
pub fn control_w(t: &Theme, words: &str, icon: bool) -> f32 {
    let tk = Tokens::of(t);
    text_w(tk.text.body.size, words) + 2.0 * tk.block + if icon { tk.icon + tk.gap } else { 0.0 }
}

/// "1 scan", "3 scans": a count before its noun, `plural` past one.
pub fn count_label(n: usize, one: &str, plural: &str) -> String {
    format!("{n} {}", if n == 1 { one } else { plural })
}

/// The kit code editor's header strip (language, lines, Copy) and the line under it.
const CODE_HEADER_H: f32 = 37.0;

/// A kit code editor (colouring, line numbers, its header strip with Copy) laid in its region's
/// well edge to edge: the well takes the place of the kit's frame, so there is no border and no
/// corner, the gutter runs to the region's foot, and longer lines scroll inside the region in
/// `<key>-scroll`.
pub fn code_editor<S: 'static>(cx: &Cx, key: &str, editor: CodeEditor<S>) -> El<S> {
    let well = color::well(cx.theme());
    let scroll = format!("{key}-scroll");
    // The region's height as its fades last said it (`scroll::track`): asking the window for
    // its scroll state would run the view for every line scrolled.
    let editor = match super::scroll::viewport(&scroll) {
        Some((_, h)) => editor.min_height(h - CODE_HEADER_H),
        None => editor,
    };
    col()
        .w_full()
        .grow(1.0)
        .h(0.0)
        .fade_scroll_y(cx, &scroll, Surface::Well)
        .on_scroll_with({
            let scroll = scroll.clone();
            move |_: &mut S, act: &mut weft::Act, st: weft::ScrollState| {
                // The editor is as tall as the region, so a new height is a new view even
                // where no fade changes: it would else keep the height it had before.
                let was = super::scroll::viewport(&scroll).map(|v| v.1);
                if !super::scroll::track(&scroll, &st) && was == Some(st.viewport.h.round()) {
                    act.view_unchanged();
                }
            }
        })
        .fill(well)
        .child(
            editor
                .build(cx)
                .border(0.0, weft::Color::TRANSPARENT)
                .radius(0.0),
        )
}

#[cfg(test)]
mod tests {
    use super::count_label;

    #[test]
    fn a_count_of_one_takes_the_singular() {
        assert_eq!(count_label(1, "scan", "scans"), "1 scan");
        assert_eq!(count_label(0, "scan", "scans"), "0 scans");
        assert_eq!(count_label(3, "scan", "scans"), "3 scans");
    }
}
