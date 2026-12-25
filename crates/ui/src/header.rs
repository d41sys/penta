//! The tools of an island's header, always in this order: search, count, filter, table
//! settings, other tools, More, and last the one primary button. When the header is narrow the
//! count goes, then the search becomes an icon that opens its field, then the other tools fold
//! into More. The primary never folds.

use std::rc::Rc;

use weft::kit::{Button, ButtonSize, ButtonVariant, MenuOption};
use weft::{Act, Align, Builtin, Cross, Cx, Edges, El, Icon, Side, row};

use super::UiState;
use super::controls::{chrome_button, field};
use super::layout::{IconBtnSize, panel_button, text_w};
use super::popover::popover_panel;
use super::text;
use super::tokens::Tokens;

/// The search field's width, and the least it gives up to before it becomes an icon.
const SEARCH_W: f32 = 220.0;
const SEARCH_MIN: f32 = 140.0;

type Press<S> = Rc<dyn Fn(&mut S, &mut Act)>;
type Change<S> = Rc<dyn Fn(&mut S, String)>;
type Open<S> = Rc<dyn Fn(&mut S, bool)>;

struct Search<S> {
    key: String,
    label: String,
    value: String,
    change: Change<S>,
}

struct Panel<S> {
    key: String,
    active: usize,
    open: Open<S>,
    panel: Option<El<S>>,
}

struct Tool<S> {
    key: String,
    label: String,
    glyph: Icon,
    disabled: bool,
    press: Press<S>,
}

struct Primary<S> {
    key: String,
    label: String,
    glyph: Option<Builtin>,
    disabled: bool,
    press: Press<S>,
}

/// What a pane puts in its island's header: see the module. Keyed `key`: More is `<key>-more`
/// and its entries `<key>-more:menu:<i>`, the entries given to [`HeaderTools::more`] first.
pub struct HeaderTools<S> {
    key: String,
    controls: Vec<(El<S>, f32)>,
    search: Option<Search<S>>,
    count: Option<String>,
    filter: Option<Panel<S>>,
    table: Option<Panel<S>>,
    tools: Vec<Tool<S>>,
    plain: Vec<El<S>>,
    more: Vec<MenuOption<S>>,
    primary: Option<Primary<S>>,
}

/// An empty set of header tools keyed `key`.
pub fn header_tools<S: 'static>(key: &str) -> HeaderTools<S> {
    HeaderTools {
        key: key.to_string(),
        controls: Vec::new(),
        search: None,
        count: None,
        filter: None,
        table: None,
        tools: Vec::new(),
        plain: Vec::new(),
        more: Vec::new(),
        primary: None,
    }
}

/// Buttons already built (a pane that has not moved to [`header_tools`]).
impl<S: 'static> From<Vec<El<S>>> for HeaderTools<S> {
    fn from(buttons: Vec<El<S>>) -> Self {
        let mut tools = header_tools("");
        tools.plain = buttons;
        tools
    }
}

impl<S: UiState> HeaderTools<S> {
    pub fn search(
        mut self,
        key: &str,
        label: &str,
        value: &str,
        change: impl Fn(&mut S, String) + 'static,
    ) -> Self {
        self.search = Some(Search {
            key: key.to_string(),
            label: label.to_string(),
            value: value.to_string(),
            change: Rc::new(change),
        });
        self
    }

    /// A control of the pane's own `width` px wide (a switch, a two-way choice), before the
    /// search. It never folds: keep it to what the pane cannot be used without.
    pub fn control(mut self, control: El<S>, width: f32) -> Self {
        self.controls.push((control, width));
        self
    }

    /// "12 items"; leave it out when there is nothing.
    pub fn count(mut self, words: impl Into<String>) -> Self {
        self.count = Some(words.into());
        self
    }

    /// Filter, keyed `key`: `active` filters in force, `panel` while it is open.
    pub fn filter(
        mut self,
        key: &str,
        active: usize,
        open: impl Fn(&mut S, bool) + 'static,
        panel: Option<El<S>>,
    ) -> Self {
        self.filter = Some(Panel {
            key: key.to_string(),
            active,
            open: Rc::new(open),
            panel,
        });
        self
    }

    /// Table settings, keyed `key`, its panel while it is open.
    pub fn table_settings(
        mut self,
        key: &str,
        open: impl Fn(&mut S, bool) + 'static,
        panel: Option<El<S>>,
    ) -> Self {
        self.table = Some(Panel {
            key: key.to_string(),
            active: 0,
            open: Rc::new(open),
            panel,
        });
        self
    }

    /// An icon tool; in a narrow header it folds into More.
    pub fn tool(
        mut self,
        key: &str,
        label: &str,
        glyph: impl Into<Icon>,
        disabled: bool,
        press: impl Fn(&mut S, &mut Act) + 'static,
    ) -> Self {
        self.tools.push(Tool {
            key: key.to_string(),
            label: label.to_string(),
            glyph: glyph.into(),
            disabled,
            press: Rc::new(press),
        });
        self
    }

    /// An entry that always lives in More.
    pub fn more(mut self, entry: MenuOption<S>) -> Self {
        self.more.push(entry);
        self
    }

    /// The one primary button, last.
    pub fn primary(
        mut self,
        key: &str,
        label: &str,
        glyph: Option<Builtin>,
        disabled: bool,
        press: impl Fn(&mut S, &mut Act) + 'static,
    ) -> Self {
        self.primary = Some(Primary {
            key: key.to_string(),
            label: label.to_string(),
            glyph,
            disabled,
            press: Rc::new(press),
        });
        self
    }

    /// Whether there is nothing to show.
    pub fn is_empty(&self) -> bool {
        self.search.is_none()
            && self.controls.is_empty()
            && self.count.is_none()
            && self.filter.is_none()
            && self.table.is_none()
            && self.tools.is_empty()
            && self.plain.is_empty()
            && self.more.is_empty()
            && self.primary.is_none()
    }

    /// The least room the tools take once everything that can go or fold has.
    pub fn min_width(&self, t: &weft::Theme) -> f32 {
        let tk = Tokens::of(t);
        let one = tk.chrome_h + tk.gap;
        let buttons = usize::from(self.search.is_some())
            + usize::from(self.filter.is_some())
            + usize::from(self.table.is_some())
            + usize::from(!self.tools.is_empty() || !self.more.is_empty())
            + self.plain.len();
        let controls: f32 = self.controls.iter().map(|c| c.1 + tk.gap).sum();
        controls
            + buttons as f32 * one
            + self.primary.as_ref().map_or(0.0, |p| primary_width(&tk, p))
    }

    /// The header's elements for `room` px.
    pub fn build(self, app: &S, cx: &Cx, room: f32) -> Vec<El<S>> {
        let t = cx.theme();
        let tk = Tokens::of(t);
        let (h, gap) = (tk.chrome_h, tk.gap);
        let primary_w = self.primary.as_ref().map_or(0.0, |p| primary_width(&tk, p));
        let panels = usize::from(self.filter.is_some()) + usize::from(self.table.is_some());
        let fixed = primary_w
            + self.controls.iter().map(|c| c.1 + gap).sum::<f32>()
            + (panels + self.plain.len()) as f32 * (h + gap)
            + if self.more.is_empty() { 0.0 } else { h + gap };
        let count_pad = (h - tk.icon) / 2.0;
        let count_w = self
            .count
            .as_deref()
            .map_or(0.0, |c| text_w(tk.text.label.size, c) + count_pad + gap);
        let tools_w = self.tools.len() as f32 * (h + gap);
        let search_w = if self.search.is_some() {
            SEARCH_MIN + gap
        } else {
            0.0
        };
        let show_count = fixed + tools_w + search_w + count_w <= room;
        let wide_search = fixed + tools_w + search_w <= room;
        let search_icon_w = if self.search.is_some() { h + gap } else { 0.0 };
        // Folding the tools into More costs one button, so it only pays for two or more.
        let fold = self.tools.len() > 1 && !wide_search && fixed + tools_w + search_icon_w > room;

        let mut out: Vec<El<S>> = self.controls.into_iter().map(|c| c.0.shrink(0.0)).collect();
        let mut extra = Vec::new();
        if let Some(s) = self.search {
            if wide_search {
                let taken = fixed + tools_w + if show_count { count_w } else { 0.0 } + gap;
                let w = (room - taken).clamp(SEARCH_MIN, SEARCH_W);
                out.push(search_field(cx, s).w(w).shrink(0.0));
            } else {
                let pop = format!("{}-pop", s.key);
                let open = app.open_overflow() == Some(pop.as_str());
                let (toggle, shut) = (pop.clone(), pop.clone());
                let input = s.key.clone();
                out.push(
                    chrome_button(&format!("{}-open", s.key), &s.label, Builtin::Search)
                        .selected(open || !s.value.is_empty())
                        .expanded(open)
                        .on_press(move |s: &mut S, a| {
                            s.set_open_overflow((!open).then(|| toggle.clone()));
                            if !open {
                                a.focus(input.clone());
                            }
                        })
                        .build(cx)
                        .shrink(0.0),
                );
                if open {
                    let anchor = format!("{}-open", s.key);
                    let title = s.label.clone();
                    extra.push(
                        popover_panel(&pop, &anchor, &title)
                            .width(SEARCH_W + 2.0 * tk.inset)
                            .child(search_field(cx, s).w_full())
                            .on_close(move |s: &mut S, _| {
                                if s.open_overflow() == Some(shut.as_str()) {
                                    s.set_open_overflow(None);
                                }
                            })
                            .build(cx),
                    );
                }
            }
        }
        if show_count && let Some(c) = self.count {
            // An icon button's box pads its glyph; the words keep that much more room, so
            // search, count, More and the primary read as evenly spaced.
            out.push(
                text::label(t, c.clone())
                    .key(format!("{}-count", self.key))
                    .label(c)
                    .color(t.colors.text_muted)
                    .tabular_nums()
                    .pad_edges(Edges {
                        top: 0.0,
                        right: 0.0,
                        bottom: 0.0,
                        left: count_pad,
                    })
                    .shrink(0.0),
            );
        }
        for (panel, label, glyph) in [
            (self.filter, "Filter", Builtin::Filter),
            (self.table, "Table settings", Builtin::Sliders),
        ] {
            if let Some(p) = panel {
                let open = p.open;
                out.push(panel_button(
                    cx,
                    &p.key,
                    (label, glyph),
                    p.active,
                    move |s, o| open(s, o),
                    p.panel,
                    IconBtnSize::Chrome,
                ));
            }
        }
        let mut more = self.more;
        if fold {
            if !more.is_empty() {
                more.push(MenuOption::separator());
            }
            for tool in self.tools {
                let press = tool.press;
                more.push(
                    MenuOption::new(tool.label)
                        .icon(tool.glyph)
                        .disabled(tool.disabled)
                        .on_press(move |s, a| press(s, a)),
                );
            }
        } else {
            for tool in self.tools {
                let press = tool.press;
                out.push(
                    chrome_button(&tool.key, &tool.label, tool.glyph)
                        .disabled(tool.disabled)
                        .on_press(move |s: &mut S, a| press(s, a))
                        .build(cx)
                        .shrink(0.0),
                );
            }
        }
        out.extend(self.plain);
        if !more.is_empty() {
            let more_key = format!("{}-more", self.key);
            let open = app.open_overflow() == Some(more_key.as_str());
            let trigger = chrome_button(&more_key, "More", Builtin::Dots)
                .build(cx)
                .shrink(0.0);
            let shut = more_key.clone();
            out.push(
                super::dropdown(cx, &more_key, "More", trigger, open)
                    .items(more)
                    .placement(Side::Bottom, Cross::End)
                    .on_open(move |s: &mut S, o| s.set_open_overflow(o.then(|| shut.clone())))
                    .build(cx),
            );
        }
        if let Some(p) = self.primary {
            let press = p.press;
            let mut b: Button<S> = Button::new(p.key.as_str(), p.label.as_str())
                .size(ButtonSize::Compact)
                .variant(ButtonVariant::Primary)
                .disabled(p.disabled)
                .on_press(move |s: &mut S, a| press(s, a));
            if let Some(g) = p.glyph {
                b = b.icon(g);
            }
            out.push(b.build(cx).shrink(0.0));
        }
        if !extra.is_empty() {
            out.push(row().align(Align::Center).children(extra));
        }
        out
    }
}

/// The primary button's width and the gap before it.
fn primary_width<S>(tk: &Tokens, p: &Primary<S>) -> f32 {
    let glyph = if p.glyph.is_some() {
        tk.icon + tk.gap
    } else {
        0.0
    };
    text_w(tk.text.body.size, &p.label) + 2.0 * tk.block + glyph + tk.gap
}

/// Escape empties a search that holds words.
fn search_field<S: 'static>(cx: &Cx, s: Search<S>) -> El<S> {
    let change = s.change;
    let clear = Rc::clone(&change);
    let held = !s.value.is_empty();
    let input = field(cx, &s.key, &s.label, s.value)
        .placeholder(s.label.as_str())
        .leading_icon(Builtin::Search)
        .on_change(move |app: &mut S, _, v| change(app, v))
        .build(cx)
        .h(Tokens::of(cx.theme()).chrome_h);
    row()
        .on_key(move |app: &mut S, ev| {
            if ev.key == "Escape" && held {
                clear(app, String::new());
                return true;
            }
            false
        })
        .child(input.w_full())
}
