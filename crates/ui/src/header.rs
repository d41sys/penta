//! The tools of an island's header, always in this order: search, count, filter, table
//! settings, other tools, More, and last the one primary button. When the header is narrow the
//! count goes, then the search becomes an icon that opens its field, then the other tools fold
//! into More. The primary never folds.

use std::rc::Rc;

use weft::kit::{Button, ButtonSize, ButtonVariant, MenuOption};
use weft::{Act, Align, Builtin, Cross, Cx, Edges, El, Icon, Side, row};

use super::UiState;
use super::controls::{chrome_button, field};
use super::layout::{panel_button, text_w};
use super::popover::popover_panel;
use super::space;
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
    detail: Option<String>,
    filter: Option<Panel<S>>,
    table: Option<Panel<S>>,
    tools: Vec<Tool<S>>,
    plain: Vec<El<S>>,
    more: Vec<MenuOption<S>>,
    primary: Option<Primary<S>>,
    /// `(key, words)`: what a button says under the pointer instead of its label.
    hints: Vec<(String, String)>,
}

/// An empty set of header tools keyed `key`.
pub fn header_tools<S: 'static>(key: &str) -> HeaderTools<S> {
    HeaderTools {
        key: key.to_string(),
        controls: Vec::new(),
        search: None,
        count: None,
        detail: None,
        filter: None,
        table: None,
        tools: Vec::new(),
        plain: Vec::new(),
        more: Vec::new(),
        primary: None,
        hints: Vec::new(),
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

    /// More words after the count, shown only where there is room for both.
    pub fn count_detail(mut self, words: impl Into<String>) -> Self {
        self.detail = Some(words.into());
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

    /// The tooltip of the tool or primary keyed `key`, when its label does not say enough: its
    /// shortcut, what it leaves behind.
    pub fn hint(mut self, key: &str, words: impl Into<String>) -> Self {
        self.hints.push((key.to_string(), words.into()));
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

    /// What folds so that the tools fit `room`, a step at a time: search to its button, the
    /// tools into More, then filter and table settings, then search, then the pane's own
    /// controls into a panel More opens, and last the primary to its icon.
    fn plan(&self, tk: &Tokens, room: f32) -> Plan {
        let mut plan = Plan::default();
        if self.width(tk, &plan) <= room {
            return plan;
        }
        plan.search = SearchAt::Button;
        // Folding one tool into a More that is not there yet would save nothing.
        let steps: [fn(&mut Plan); 6] = [
            |p| p.tools = true,
            |p| p.filter = true,
            |p| p.table = true,
            |p| p.search = SearchAt::More,
            |p| p.controls = true,
            |p| p.primary = true,
        ];
        for step in steps {
            if self.width(tk, &plan) <= room {
                break;
            }
            step(&mut plan);
        }
        // A sliver with no room for two buttons keeps More alone. `room` is 0 only when
        // [`HeaderTools::min_width`] asks, which counts the primary's own button.
        if room > 0.0 && self.primary.is_some() && self.width(tk, &plan) > room {
            plan.primary_in_more = true;
        }
        plan
    }

    /// The narrowest the search field is: wide enough that its placeholder is whole.
    fn search_min(&self, tk: &Tokens) -> f32 {
        self.search.as_ref().map_or(SEARCH_MIN, |s| {
            // The magnifier, the field's padding and the gap between them.
            let around = tk.icon + 2.0 * space::MD + space::SM;
            (text_w(tk.text.body.size, &s.label) + around).clamp(SEARCH_MIN, SEARCH_W)
        })
    }

    /// The room the buttons and controls of `plan` take, each with its gap. The count is not
    /// in it: it is left out when there is no room.
    fn width(&self, tk: &Tokens, plan: &Plan) -> f32 {
        let one = tk.chrome_h + tk.gap;
        let controls: f32 = if plan.controls {
            0.0
        } else {
            self.controls.iter().map(|c| c.1 + tk.gap).sum::<f32>() + self.plain.len() as f32 * one
        };
        let search = match plan.search {
            _ if self.search.is_none() => 0.0,
            SearchAt::Field => self.search_min(tk) + tk.gap,
            SearchAt::Button => one,
            SearchAt::More => 0.0,
        };
        let shown = |there: bool, folded: bool| f32::from(u8::from(there && !folded)) * one;
        let more = !self.more.is_empty() || self.folds(plan) || plan.primary_in_more;
        controls
            + search
            + shown(self.filter.is_some(), plan.filter)
            + shown(self.table.is_some(), plan.table)
            + if plan.tools {
                0.0
            } else {
                self.tools.len() as f32 * one
            }
            + shown(more, false)
            + self.primary.as_ref().map_or(0.0, |p| {
                if plan.primary_in_more {
                    0.0
                } else if plan.primary {
                    one
                } else {
                    primary_width(tk, p)
                }
            })
    }

    /// Whether `plan` puts anything into More.
    fn folds(&self, plan: &Plan) -> bool {
        (plan.tools && !self.tools.is_empty())
            || (plan.filter && self.filter.is_some())
            || (plan.table && self.table.is_some())
            || (plan.search == SearchAt::More && self.search.is_some())
            || (plan.controls && !(self.controls.is_empty() && self.plain.is_empty()))
    }

    /// The least room the tools take once everything that can go or fold has.
    pub fn min_width(&self, t: &weft::Theme) -> f32 {
        let tk = Tokens::of(t);
        self.width(&tk, &self.plan(&tk, 0.0))
    }

    /// The room that keeps every button its own, the search a button and the tools in More: a
    /// header gives its title and sections up to it before anything more folds.
    pub fn snug_width(&self, t: &weft::Theme) -> f32 {
        let tk = Tokens::of(t);
        let plan = Plan {
            search: SearchAt::Button,
            tools: self.tools.len() > 1 || !self.more.is_empty(),
            ..Plan::default()
        };
        self.width(&tk, &plan)
    }

    /// The count's words for `room` px beside `taken` of buttons, and the width they take: with
    /// the detail when both fit, none when not even the count does.
    fn counted(&self, tk: &Tokens, plan: &Plan, taken: f32, room: f32) -> Option<(String, f32)> {
        let count = self.count.as_deref()?;
        if plan.search == SearchAt::More {
            return None;
        }
        let pad = (tk.chrome_h - tk.icon) / 2.0 + tk.gap;
        let fitting = |words: String| {
            let w = text_w(tk.text.label.size, &words) + pad;
            (taken + w <= room).then_some((words, w))
        };
        self.detail
            .as_deref()
            .and_then(|detail| fitting(format!("{count} · {detail}")))
            .or_else(|| fitting(count.to_string()))
    }

    /// The width the elements [`HeaderTools::build`] makes for `room` px take, gaps and all.
    pub fn taken(&self, t: &weft::Theme, room: f32) -> f32 {
        let tk = Tokens::of(t);
        let plan = self.plan(&tk, room.max(1.0));
        let taken = self.width(&tk, &plan);
        taken
            + self
                .counted(&tk, &plan, taken, room)
                .map_or(0.0, |(_, w)| w)
    }

    /// The header's elements for `room` px.
    pub fn build(self, app: &S, cx: &Cx, room: f32) -> Vec<El<S>> {
        let t = cx.theme();
        let tk = Tokens::of(t);
        let h = tk.chrome_h;
        let gap = tk.gap;
        let plan = self.plan(&tk, room);
        let taken = self.width(&tk, &plan);
        let search_min = self.search_min(&tk);
        let count_pad = (h - tk.icon) / 2.0;
        let counted = self.counted(&tk, &plan, taken, room);
        let hints = self.hints;
        let hinted = |key: &str, el: El<S>| match hints.iter().find(|h| h.0 == key) {
            Some((_, words)) => el.tooltip(words.clone()),
            None => el,
        };

        let more_key = format!("{}-more", self.key);
        let view_key = format!("{}-aside", self.key);
        let mut more = self.more;
        let mut folded: Vec<MenuOption<S>> = Vec::new();
        // Panels of folded buttons, each hung from an empty element under its button's key.
        let mut extra: Vec<El<S>> = Vec::new();
        let stub = |key: &str| row().key(key.to_string()).w(0.0).h(h);

        let mut out: Vec<El<S>> = Vec::new();
        let mut own: Vec<El<S>> = self.controls.into_iter().map(|c| c.0.shrink(0.0)).collect();
        let mut plain = self.plain;
        if plan.controls {
            own.append(&mut plain);
            if !own.is_empty() {
                let shown = app.open_overflow() == Some(view_key.as_str());
                let open = view_key.clone();
                folded.push(
                    MenuOption::new(cx.text("ui.controls"))
                        .icon(Builtin::Sliders)
                        .on_press(move |s: &mut S, _| s.set_open_overflow(Some(open.clone()))),
                );
                if shown {
                    let anchor = format!("{view_key}-anchor");
                    let shut = view_key.clone();
                    extra.push(
                        stub(&anchor).child(
                            popover_panel(&view_key, &anchor, cx.text("ui.controls"))
                                .child(weft::col().w_full().gap(tk.gap).children(own))
                                .on_close(move |s: &mut S, _| close(s, &shut))
                                .build(cx),
                        ),
                    );
                }
            }
        } else {
            out = own;
        }

        if let Some(s) = self.search {
            let pop = format!("{}-pop", s.key);
            let anchor = format!("{}-open", s.key);
            let open = app.open_overflow() == Some(pop.as_str());
            let panel = |s: Search<S>| {
                let title = s.label.clone();
                let shut = pop.clone();
                popover_panel(&pop, &anchor, &title)
                    .width(SEARCH_W + 2.0 * tk.inset)
                    .child(search_field(cx, s).w_full())
                    .on_close(move |s: &mut S, _| close(s, &shut))
                    .build(cx)
            };
            match plan.search {
                SearchAt::Field => {
                    let beside = taken - search_min + counted.as_ref().map_or(0.0, |c| c.1);
                    let w = (room - beside - gap).clamp(search_min, SEARCH_W);
                    out.push(search_field(cx, s).w(w).shrink(0.0));
                }
                SearchAt::Button => {
                    let toggle = pop.clone();
                    // The panel gives the field the cursor as it opens.
                    out.push(
                        chrome_button(&anchor, &s.label, Builtin::Search)
                            .selected(open || !s.value.is_empty())
                            .expanded(open)
                            .on_press(move |s: &mut S, _| {
                                s.set_open_overflow((!open).then(|| toggle.clone()));
                            })
                            .build(cx)
                            .shrink(0.0),
                    );
                    if open {
                        extra.push(panel(s));
                    }
                }
                SearchAt::More => {
                    let toggle = pop.clone();
                    folded.push(
                        MenuOption::new(s.label.clone())
                            .icon(Builtin::Search)
                            .on_press(move |s: &mut S, _| {
                                s.set_open_overflow(Some(toggle.clone()));
                            }),
                    );
                    if open {
                        extra.push(stub(&anchor).child(panel(s)));
                    }
                }
            }
        }
        if let Some((c, _)) = counted {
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
        for (panel, label, glyph, fold) in [
            (
                self.filter,
                cx.text("ui.filter"),
                Builtin::Filter,
                plan.filter,
            ),
            (
                self.table,
                cx.text("ui.table_settings"),
                Builtin::Sliders,
                plan.table,
            ),
        ] {
            let Some(p) = panel else { continue };
            let open = p.open;
            if !fold {
                out.push(panel_button(
                    cx,
                    &p.key,
                    (label, glyph),
                    p.active,
                    move |s, o| open(s, o),
                    p.panel,
                ));
                continue;
            }
            let words = if p.active > 0 {
                cx.format("ui.label_on", &[("label", &label), ("n", &p.active)])
            } else {
                label.to_string()
            };
            folded.push(
                MenuOption::new(words)
                    .icon(glyph)
                    .on_press(move |s, _| open(s, true)),
            );
            if let Some(panel) = p.panel {
                extra.push(stub(&p.key).child(panel));
            }
        }
        for tool in self.tools {
            let press = tool.press;
            if plan.tools {
                folded.push(
                    MenuOption::new(tool.label)
                        .icon(tool.glyph)
                        .disabled(tool.disabled)
                        .on_press(move |s, a| press(s, a)),
                );
            } else {
                let b = chrome_button(&tool.key, &tool.label, tool.glyph)
                    .disabled(tool.disabled)
                    .on_press(move |s: &mut S, a| press(s, a))
                    .build(cx)
                    .shrink(0.0);
                out.push(hinted(&tool.key, b));
            }
        }
        out.append(&mut plain);
        let mut primary = self.primary;
        if plan.primary_in_more
            && let Some(p) = primary.take()
        {
            let press = p.press;
            let mut entry = MenuOption::new(p.label)
                .disabled(p.disabled)
                .on_press(move |s, a| press(s, a));
            if let Some(g) = p.glyph {
                entry = entry.icon(g);
            }
            folded.push(entry);
        }
        if !folded.is_empty() {
            if !more.is_empty() {
                more.push(MenuOption::separator());
            }
            more.append(&mut folded);
        }
        if !more.is_empty() {
            let open = app.open_overflow() == Some(more_key.as_str());
            let trigger = chrome_button(&more_key, cx.text("ui.more"), Builtin::Dots)
                .build(cx)
                .shrink(0.0);
            let key = more_key.clone();
            out.push(
                super::dropdown(cx, &more_key, cx.text("ui.more"), trigger, open)
                    .items(more)
                    .placement(Side::Bottom, Cross::End)
                    // Closing leaves alone what an entry has just opened.
                    .on_open(move |s: &mut S, o| {
                        if o {
                            s.set_open_overflow(Some(key.clone()));
                        } else {
                            close(s, &key);
                        }
                    })
                    .build(cx),
            );
        }
        if let Some(p) = primary {
            let press = p.press;
            if plan.primary {
                let b = chrome_button(&p.key, &p.label, p.glyph.unwrap_or(Builtin::Play))
                    .selected(true)
                    .disabled(p.disabled)
                    .on_press(move |s: &mut S, a| press(s, a))
                    .build(cx)
                    .shrink(0.0);
                out.push(hinted(&p.key, b));
            } else {
                let mut b: Button<S> = Button::new(p.key.as_str(), p.label.as_str())
                    .size(ButtonSize::Compact)
                    .variant(ButtonVariant::Primary)
                    .disabled(p.disabled)
                    .on_press(move |s: &mut S, a| press(s, a));
                if let Some(g) = p.glyph {
                    b = b.icon(g);
                }
                out.push(hinted(&p.key, b.build(cx).shrink(0.0)));
            }
        }
        if !extra.is_empty() {
            out.push(row().align(Align::Center).shrink(0.0).children(extra));
        }
        out
    }
}

/// Shuts the popup keyed `key`, when it is the one open.
fn close<S: UiState>(s: &mut S, key: &str) {
    if s.open_overflow() == Some(key) {
        s.set_open_overflow(None);
    }
}

/// Where the search is.
#[derive(Clone, Copy, Default, PartialEq)]
enum SearchAt {
    #[default]
    Field,
    Button,
    More,
}

/// What of a header's tools is folded away.
#[derive(Default)]
struct Plan {
    search: SearchAt,
    tools: bool,
    filter: bool,
    table: bool,
    primary: bool,
    controls: bool,
    primary_in_more: bool,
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

#[cfg(test)]
mod tests {
    use std::collections::BTreeSet;

    use weft::kit::{MenuOption, Tone};
    use weft::{Cx, El, Runtime, el, row};

    use super::*;
    use crate::Parts;
    use crate::testing::{Demo, window};

    const ACTIONS: [&str; 8] = [
        "view", "search", "filter", "table", "reload", "send", "clear", "start",
    ];

    fn hit(name: &'static str) -> impl Fn(&mut Demo, &mut weft::Act) {
        move |d: &mut Demo, _| d.toast(Tone::Neutral, name.to_string())
    }

    /// Every kind of tool a pane can ask for, each reporting its use.
    fn full(cx: &Cx) -> HeaderTools<Demo> {
        let view = row()
            .key("t-view")
            .w(160.0)
            .h(Tokens::of(cx.theme()).chrome_h)
            .on_press(|d: &mut Demo| d.toast(Tone::Neutral, "view".to_string()));
        header_tools("t")
            .control(view, 160.0)
            .search("t-search", "Search", "", |_: &mut Demo, _| {})
            .count("12 items")
            .filter(
                "t-filter",
                1,
                |d, _| d.toast(Tone::Neutral, "filter".into()),
                None,
            )
            .table_settings(
                "t-table",
                |d, _| d.toast(Tone::Neutral, "table".into()),
                None,
            )
            .tool("t-reload", "Reload", Builtin::Refresh, false, hit("reload"))
            .tool("t-send", "Send to", Builtin::Plus, false, hit("send"))
            .more(MenuOption::new("Clear").on_press(hit("clear")))
            .primary(
                "t-start",
                "Start attack",
                Some(Builtin::Play),
                false,
                hit("start"),
            )
    }

    fn view(d: &Demo, cx: &Cx) -> El<Demo> {
        // The window is wider than the bar, so what leaves the bar is still laid out.
        let w: f32 = d.toasts.first().and_then(|w| w.parse().ok()).unwrap_or(0.0);
        let gap = Tokens::of(cx.theme()).gap;
        el().w_full().h_full().child(
            row()
                .key("bar")
                .w(w)
                .h(40.0)
                .gap(gap)
                .align(weft::Align::Center)
                .children(full(cx).build(d, cx, w)),
        )
    }

    #[test]
    fn a_count_detail_leaves_before_the_count_does() {
        let t = weft::Theme::dark();
        let tools = || header_tools::<Demo>("t").count("12 items");
        let both = || tools().count_detail("scores at the end");
        let alone = tools().taken(&t, 400.0);
        assert!(both().taken(&t, 400.0) > alone, "both where they fit");
        assert_eq!(both().taken(&t, alone), alone, "the count stays");
    }

    fn open(w: f32) -> Runtime<Demo> {
        let mut rt = window(view, (900.0, 600.0), false, Parts::Lines);
        rt.update(|d, _| d.toasts = vec![w.to_string()]);
        rt.advance(0.5);
        rt
    }

    fn click(rt: &mut Runtime<Demo>, key: &str) -> bool {
        let Some(r) = rt.rect_of(key) else {
            return false;
        };
        rt.pointer_down(r.x + r.w / 2.0, r.y + r.h / 2.0);
        rt.pointer_up(r.x + r.w / 2.0, r.y + r.h / 2.0);
        rt.advance(0.5);
        true
    }

    fn note(rt: &mut Runtime<Demo>, seen: &mut BTreeSet<String>) {
        seen.extend(rt.state().toasts.iter().skip(1).cloned());
        if rt.rect_of("t-search").is_some() {
            seen.insert("search".into());
        }
    }

    #[test]
    fn a_folded_search_opens_with_the_cursor_in_it() {
        let (mut button, mut more) = (0, 0);
        for w in (120..900).step_by(20) {
            let mut rt = open(w as f32);
            if click(&mut rt, "t-search-open") {
                button += 1;
                assert_eq!(rt.focused(), Some("t-search:input".into()), "{w}");
                continue;
            }
            if rt.rect_of("t-search").is_some() {
                continue;
            }
            for i in 0..12 {
                let mut rt = open(w as f32);
                if click(&mut rt, "t-more")
                    && click(&mut rt, &format!("t-more:menu:{i}"))
                    && rt.rect_of("t-search").is_some()
                {
                    more += 1;
                    assert_eq!(rt.focused(), Some("t-search:input".into()), "{w}");
                    break;
                }
            }
        }
        assert!(button > 0 && more > 0, "button {button}, more {more}");
    }

    #[test]
    fn every_action_is_reachable_at_every_width_and_nothing_leaves_the_bar() {
        const PARTS: [&str; 9] = [
            "t-view",
            "t-search",
            "t-search-open",
            "t-filter",
            "t-table",
            "t-reload",
            "t-send",
            "t-more",
            "t-start",
        ];
        for w in [60.0_f32, 180.0, 240.0, 300.0, 400.0, 600.0] {
            let mut seen = BTreeSet::new();
            let mut rt = open(w);
            let Some(bar) = rt.rect_of("bar") else {
                panic!("no bar at {w}");
            };
            for key in PARTS {
                if let Some(r) = rt.rect_of(key) {
                    assert!(
                        r.x >= bar.x - 0.5 && r.x + r.w <= bar.x + bar.w + 0.5,
                        "{w}: {key} {r:?} leaves {bar:?}"
                    );
                }
            }
            note(&mut rt, &mut seen);
            // Directly: each control that is there.
            for key in [
                "t-view", "t-filter", "t-table", "t-reload", "t-send", "t-start",
            ] {
                let mut rt = open(w);
                click(&mut rt, key);
                note(&mut rt, &mut seen);
            }
            let mut rt = open(w);
            click(&mut rt, "t-search-open");
            note(&mut rt, &mut seen);
            // Through More, entry by entry.
            for i in 0..12 {
                let mut rt = open(w);
                if !click(&mut rt, "t-more") || !click(&mut rt, &format!("t-more:menu:{i}")) {
                    continue;
                }
                note(&mut rt, &mut seen);
                // A folded control shows in the panel its entry opens.
                click(&mut rt, "t-view");
                note(&mut rt, &mut seen);
            }
            for action in ACTIONS {
                assert!(
                    seen.contains(action),
                    "{w}: {action} is out of reach: {seen:?}"
                );
            }
        }
    }
}
