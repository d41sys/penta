//! The pieces a pane is laid out with: toolbars, section headers, dividers, empty states.

use std::collections::HashMap;
use std::sync::{Arc, LazyLock, Mutex};

use weft::kit::{CodeEditor, Dropdown, MenuOption};
use weft::{Align, Builtin, Cross, Cx, El, Justify, Role, Side, Theme, col, el, row};
use weft_text::{FontFeatures, FontSystem, LayoutOptions, TextRun, TextStyle};

use super::controls::{chrome_button, icon_button};
use super::text;
use super::tokens::{Tokens, color, space};
use crate::App;

/// One thing in a [`Toolbar`].
pub struct Item {
    el: El<App>,
    width: f32,
    /// `None`: always shown. Otherwise the lowest number leaves first, into "More".
    fold: Option<(u8, MenuOption<App>)>,
}

impl Item {
    /// A thing that is always shown, `width` wide.
    pub fn new(el: El<App>, width: f32) -> Item {
        Item {
            el,
            width,
            fold: None,
        }
    }

    /// When the toolbar is too narrow it leaves for the "More" menu as `entry`; the lowest
    /// `priority` leaves first.
    pub fn fold(mut self, priority: u8, entry: MenuOption<App>) -> Item {
        self.fold = Some((priority, entry));
        self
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
    measure(words, "system-ui", size, false)
}

/// How wide one line of mono `words` with tabular figures ([`super::text::data`]) is.
pub fn data_w(size: f32, words: &str) -> f32 {
    measure(words, "ui-monospace", size, true)
}

type MeasureKey = (String, bool, u32, bool);
const MEASURE_CACHE_CAP: usize = 4096;
static MEASURE_CACHE: LazyLock<Mutex<HashMap<MeasureKey, f32>>> =
    LazyLock::new(|| Mutex::new(HashMap::new()));

fn measure(words: &str, family: &str, size: f32, tabular: bool) -> f32 {
    let clean = text::sanitize_display(words);
    let words = clean.as_str();
    let mono = family == "ui-monospace";
    let key = (clean.clone(), mono, size.to_bits(), tabular);
    if let Ok(cache) = MEASURE_CACHE.lock()
        && let Some(&w) = cache.get(&key)
    {
        return w;
    }
    let style = TextStyle {
        families: Arc::new(vec![family.to_string()]),
        size,
        weight: super::tokens::REGULAR,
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
/// a trailing "More" menu that takes the items that do not fit.
pub struct Toolbar {
    key: String,
    width: f32,
    start: Vec<Item>,
    end: Vec<Item>,
    chrome: bool,
}

/// A toolbar keyed `key`, laid out for `width` px (the region it spans, inset included).
/// Its "More" button is `<key>-more` and its entries `<key>-more:menu:<i>`.
pub fn toolbar(key: &str, width: f32) -> Toolbar {
    Toolbar {
        key: key.to_string(),
        width,
        start: Vec::new(),
        end: Vec::new(),
        chrome: false,
    }
}

impl Toolbar {
    pub fn start(mut self, item: Item) -> Self {
        self.start.push(item);
        self
    }

    pub fn end(mut self, item: Item) -> Self {
        self.end.push(item);
        self
    }

    /// A cluster of the top bar or an island's header: chrome controls a small gap apart, no
    /// inset of its own, as high as the bar it is in.
    pub fn chrome(mut self) -> Self {
        self.chrome = true;
        self
    }

    pub fn build(self, app: &App, cx: &Cx) -> El<App> {
        let t = cx.theme();
        let tk = Tokens::of(t);
        let Toolbar {
            key,
            width,
            start,
            end,
            chrome,
        } = self;
        let (inset, gap, more_w) = if chrome {
            (0.0, space::XS, tk.chrome_h)
        } else {
            (tk.inset, tk.gap, tk.control_h)
        };
        let mut items: Vec<(bool, Item)> = start
            .into_iter()
            .map(|i| (true, i))
            .chain(end.into_iter().map(|i| (false, i)))
            .collect();
        let room = width - 2.0 * inset;
        let used = |items: &[(bool, Item)], more: bool| -> f32 {
            let n = items.len() + usize::from(more);
            let widths: f32 = items.iter().map(|(_, i)| i.width).sum();
            // The clusters are a gap apart at least.
            widths + n.saturating_sub(1) as f32 * gap + if more { more_w } else { 0.0 }
        };
        let mut folded: Vec<(usize, MenuOption<App>)> = Vec::new();
        while used(&items, !folded.is_empty()) > room {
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
            .align(Align::Center);
        bar = if chrome {
            bar.h_full()
        } else {
            bar.h(tk.control_h + 2.0 * space::SM)
        };
        let mut ends = Vec::new();
        for (first, item) in items {
            let el = item.el.shrink(0.0);
            if first {
                bar = bar.child(el);
            } else {
                ends.push(el);
            }
        }
        if !chrome {
            bar = bar.child(el().grow(1.0));
        }
        bar = bar.children(ends);
        if !folded.is_empty() {
            let more_key = format!("{key}-more");
            let open = app.shell.overflow.as_deref() == Some(more_key.as_str());
            let trigger = if chrome {
                chrome_button(&more_key, "More", Builtin::Dots)
            } else {
                icon_button(cx, &more_key, "More", Builtin::Dots)
            }
            .build(cx)
            .shrink(0.0);
            let shut = more_key.clone();
            bar = bar.child(
                Dropdown::custom(more_key.as_str(), "More", trigger)
                    .items(folded.into_iter().rev().map(|(_, e)| e).collect())
                    .open(open)
                    .placement(Side::Bottom, Cross::End)
                    .on_open(move |s: &mut App, o| {
                        s.shell.overflow = o.then(|| shut.clone());
                    })
                    .build(cx),
            );
        }
        bar
    }
}

/// The window's smallest size, which every pane lays out in.
pub const MIN_WINDOW: (f32, f32) = (900.0, 600.0);

/// The width a section header's title keeps beside its trailing controls in either half of a
/// split at the smallest window.
const SECTION_TITLE_ROOM: f32 = MIN_WINDOW.0 / 4.0;

/// The header of a region (Request, Response, a list): `title` on the inset, `trailing` (view
/// tabs, a count, a tool) at the end, a hairline under it.
pub fn section_header(
    cx: &Cx,
    key: &str,
    title: &str,
    trailing: impl IntoIterator<Item = El<App>>,
) -> El<App> {
    let t = cx.theme();
    let tk = Tokens::of(t);
    col()
        .key(key)
        .shrink(0.0)
        .child(
            row()
                .h(tk.control_h + 2.0 * space::XS)
                .pad_xy(tk.inset, 0.0)
                .gap(tk.gap)
                .align(Align::Center)
                .child({
                    let head = text::body_strong(t, title).role(Role::Heading).min_w(0.0);
                    // A title a narrow island can cut carries its whole words.
                    if text_w(tk.text.body.size, title) > SECTION_TITLE_ROOM {
                        head.tooltip(title)
                    } else {
                        head
                    }
                })
                .child(el().grow(1.0))
                .children(trailing),
        )
        .child(divider(t))
}

/// The line between regions: 1 px across its parent.
pub fn divider<S>(t: &Theme) -> El<S> {
    el().h(1.0).shrink(0.0).fill(color::hairline(t))
}

/// The line between regions side by side: 1 px down its parent.
pub fn vdivider<S>(t: &Theme) -> El<S> {
    el().w(1.0).shrink(0.0).h_full().fill(color::hairline(t))
}

/// An empty region: what belongs here, and the one thing that fills it.
pub fn empty_state(
    cx: &Cx,
    key: &str,
    title: &str,
    message: Option<&str>,
    action: Option<El<App>>,
) -> El<App> {
    let t = cx.theme();
    let tk = Tokens::of(t);
    col()
        .key(key)
        .grow(1.0)
        .pad(tk.inset)
        .align(Align::Center)
        .justify(Justify::Center)
        .child(
            col()
                .max_w(360.0)
                .gap(space::SM)
                .align(Align::Center)
                .child(text::title(t, title))
                .children(message.map(|m| {
                    text::body(t, m)
                        .color(t.colors.text_muted)
                        .text_align(weft::TextAlign::Center)
                }))
                .children(action),
        )
}

/// The kit code editor's header strip (language, lines, Copy) and the line under it.
const CODE_HEADER_H: f32 = 37.0;

/// A kit code editor (colouring, line numbers, its header strip with Copy) laid in its region's
/// well edge to edge: the well takes the place of the kit's frame, so there is no border and no
/// corner, the gutter runs to the region's foot, and longer lines scroll inside the region in
/// `<key>-scroll`.
pub fn code_editor(cx: &Cx, key: &str, editor: CodeEditor<App>) -> El<App> {
    let well = color::well(cx.theme());
    let scroll = format!("{key}-scroll");
    let editor = match cx.scroll(&scroll) {
        Some(view) => editor.min_height(view.viewport.h - CODE_HEADER_H),
        None => editor,
    };
    col()
        .key(scroll)
        .w_full()
        .grow(1.0)
        .h(0.0)
        .scroll_y()
        .fill(well)
        .child(
            editor
                .build(cx)
                .border(0.0, weft::Color::TRANSPARENT)
                .radius(0.0),
        )
}
