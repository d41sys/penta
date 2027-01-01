//! The top bar: the avatar and the workspace button, the tab strip with its group chips and +,
//! and icon tools on the right: held intercepts, the proxy and its certificate, the testing
//! browser, find and replace, the command palette, notifications and Settings.

use weft::kit::{ContextMenu, MenuOption, Tone};
use weft::motion::Motion;
use weft::{
    Act, Align, Color, ContextEvent, Cross, Cx, Edges, El, Icon, Justify, KeyEvent, Role, Side,
    Strings, col, el, icon, row, text_field,
};

use super::appearance::TabsPlace;
use super::tab_drag::{self, Item, Slide};
use super::tabs::{self, TabColor};
use super::{Note, icons, menus, now_ms};
use crate::App;
use crate::panes::Pane;
use ui::{self, FadeScroll, Kind, Tokens, space, text};

/// How often an open phone port is asked how it is.
const PHONE_TICK: f32 = 1.0;
/// A tab's widest.
const TAB_MAX_W: f32 = 220.0;
/// A tab's close button.
const TAB_CLOSE: f32 = 16.0;
/// The bell's unread mark.
const UNREAD_DOT: f32 = space::SM - space::XXS;
/// A group name's field while it is renamed.
const RENAME_W: f32 = 140.0;
/// What a dragged tab carries: this and the tab's id.
pub(super) const TAB_PAYLOAD: &str = "tab:";
/// The colour dot of a group chip.
const GROUP_DOT: f32 = space::SM;
/// The line a group's tabs share.
const GROUP_LINE: f32 = space::XXS;
/// A held tab's opacity.
const HELD_OPACITY: f32 = 0.92;
/// The notifications popover's width.
const NOTES_W: f32 = 380.0;
/// The height of a group chip's count badge.
const GROUP_BADGE_H: f32 = 18.0;
/// The unread mark of a notification.
const NOTE_DOT: f32 = space::SM - space::XXS;
/// A notification's text shows this many lines.
const NOTE_LINES: u32 = 3;

/// The window's three buttons: the first one's left edge from the window's left, and the
/// height the system gives each. The top bar's content centres on `LIGHTS_CENTRE` from the top
/// of the window, so the buttons, the avatar, the workspace button, the tabs, + and the tools
/// share one line.
const LIGHTS_X: f32 = 14.0;
const LIGHTS_BUTTON: f32 = 14.0;
const LIGHTS_CENTRE: f32 = 20.0;
/// The three buttons' width, with the gaps the system leaves between them.
const LIGHTS_W: f32 = 52.0;

/// The title bar the system sets the buttons in, and so the room it leaves under them: it
/// centres a button in 32 px, which puts the button's bottom 9 px up. Weft's
/// `traffic_lights(x, y)` resizes that bar to the button's height plus `y` and leaves the
/// buttons at that offset, so the button's top lands at `y - 9`, not at `y`. Measured on macOS
/// by doing what Weft does to a real window: `y = 13` put the top at 4 px, the centre at 11.
const LIGHTS_STOCK_BAR: f32 = 32.0;

/// What `WindowOptions::traffic_lights` is given so that the buttons' centre is the top bar's
/// centre line: the `y` that adds the stock bar's offset back.
pub fn traffic_lights() -> (f32, f32) {
    let stock_offset = (LIGHTS_STOCK_BAR - LIGHTS_BUTTON) / 2.0;
    (LIGHTS_X, LIGHTS_CENTRE - LIGHTS_BUTTON / 2.0 + stock_offset)
}

/// Where the buttons' top is from the window's top once placed: the marker's place.
fn lights_top() -> f32 {
    LIGHTS_CENTRE - LIGHTS_BUTTON / 2.0
}

/// An icon tool of the bar: a 28 px square, its name as tooltip and accessible label.
fn tool(cx: &Cx, key: &str, label: &str, glyph: Icon, ink: Option<Color>) -> El<App> {
    let t = cx.theme();
    let tk = Tokens::of(t);
    row()
        .key(key)
        .role(Role::Button)
        .label(label)
        .focusable()
        .focus_ring(t.colors.focus_ring)
        .size(tk.chrome_h, tk.chrome_h)
        .shrink(0.0)
        .radius(tk.radius.control)
        .align(Align::Center)
        .justify(Justify::Center)
        .hover_fill(ui::color::hover(t))
        .pressed_fill(ui::color::pressed(t))
        .tooltip(label)
        .child(
            icon(glyph)
                .size(tk.icon)
                .color(ink.unwrap_or(t.colors.text_muted))
                .el(),
        )
}

fn vsep(cx: &Cx) -> El<App> {
    el().w(1.0)
        .h(space::LG)
        .shrink(0.0)
        .fill(ui::color::hairline(cx.theme()))
}

/// The icons of the tab's panes, one per pane, side by side, in the tab's colour when it has
/// one (the only place a tab's colour shows besides its group's line).
fn pane_icons(
    cx: &Cx,
    panes: &[crate::panes::Block],
    active: bool,
    mark: Option<Color>,
) -> El<App> {
    let t = cx.theme();
    let tk = Tokens::of(t);
    let ink = mark.unwrap_or(if active {
        t.colors.text_strong
    } else {
        t.colors.text_muted
    });
    let mut out = row().shrink(0.0).gap(space::XXS).align(Align::Center);
    for p in panes {
        out = out.child(icon(p.icon()).size(tk.icon).color(ink).el());
    }
    out
}

/// The catalog key of a tab colour's name. [`TabColor::label`] is what is saved.
fn color_key(color: TabColor) -> &'static str {
    match color {
        TabColor::Grey => "shell.topbar.gray",
        TabColor::Red => "shell.topbar.red",
        TabColor::Orange => "shell.topbar.orange",
        TabColor::Yellow => "shell.topbar.yellow",
        TabColor::Green => "shell.topbar.green",
        TabColor::Blue => "shell.topbar.blue",
        TabColor::Purple => "shell.topbar.purple",
        TabColor::Pink => "shell.topbar.pink",
    }
}

/// The tab's context menu: its colour, its group, and closing.
fn tab_menu(app: &App, at: usize) -> Vec<MenuOption<App>> {
    let Some(tab) = app.shell.tabs.get(at) else {
        return Vec::new();
    };
    let id = tab.id;
    let many = app.shell.tabs.len() > 1;
    let colors = TabColor::ALL
        .into_iter()
        .map(|c| {
            MenuOption::new(app.text(color_key(c)))
                .checked(tab.color == c)
                .on_press(move |s: &mut App, _| {
                    s.shell.set_tab_color(id, c);
                    s.save_tabs();
                })
        })
        .collect();
    let mut items = vec![
        MenuOption::new(app.text("shell.topbar.colour")).submenu(colors),
        MenuOption::separator(),
        MenuOption::new(app.text("shell.topbar.add_to_new_group")).on_press(
            move |s: &mut App, _| {
                s.shell.add_to_new_group(id);
                s.save_tabs();
            },
        ),
    ];
    let others: Vec<MenuOption<App>> = app
        .shell
        .groups
        .iter()
        .filter(|g| tab.group != Some(g.id))
        .map(|g| {
            let gid = g.id;
            MenuOption::new(g.name.as_str()).on_press(move |s: &mut App, _| {
                s.shell.add_to_group(id, gid);
                s.save_tabs();
            })
        })
        .collect();
    if !others.is_empty() {
        items.push(MenuOption::new(app.text("shell.topbar.add_to_group")).submenu(others));
    }
    if let Some(gid) = tab.group {
        let name = app
            .shell
            .group(gid)
            .map(|g| g.name.clone())
            .unwrap_or_default();
        items.push(
            MenuOption::new(app.text("shell.topbar.remove_from_group")).on_press(
                move |s: &mut App, _| {
                    s.shell.remove_from_group(id);
                    s.save_tabs();
                },
            ),
        );
        items.push(
            MenuOption::new(app.text("shell.topbar.rename_group")).on_press(
                move |s: &mut App, a| {
                    s.shell.chrome.renaming = Some((gid, name.clone()));
                    let key = s.shell.group_key(gid);
                    a.focus(format!("{key}-name"));
                },
            ),
        );
    }
    items.extend([
        MenuOption::separator(),
        MenuOption::new(app.text("shell.topbar.close_tab"))
            .disabled(!many)
            .on_press(move |s: &mut App, a| {
                if let Some(at) = s.shell.tabs.iter().position(|t| t.id == id) {
                    s.close_tab(a, at);
                }
            }),
        MenuOption::new(app.text("shell.topbar.close_other_tabs"))
            .disabled(!many)
            .on_press(move |s: &mut App, a| {
                s.shell.close_other_tabs(id);
                s.opened_active(a);
            }),
    ]);
    items
}

/// The id of the tab a drag carries, when it is one.
pub(super) fn tab_payload(payload: &str) -> Option<u32> {
    payload.strip_prefix(TAB_PAYLOAD)?.parse().ok()
}

/// The free room after the last tab: a tab dropped here goes last and loose. It is the
/// strip's drag handle too.
pub(super) fn end_zone(app: &App, cx: &Cx, key: &str, side: bool) -> El<App> {
    let zone = el()
        .key(key)
        .on_item_drop_with(move |s: &mut App, a: &mut Act, drop| {
            if let Some(moved) = tab_payload(&drop.payload) {
                tab_drag::land(s, a, moved, |sh| sh.drop_at_end(moved));
            }
        });
    match Slide::of(app, cx, side) {
        Some(slide) => slide.end(zone),
        None => zone,
    }
}

/// The strip or the side column around the tabs takes a tab let go over the gap it was given.
pub(super) fn takes_gap_drops(list: El<App>) -> El<App> {
    list.on_item_drop_with(|s: &mut App, a: &mut Act, drop| {
        if let Some(moved) = tab_payload(&drop.payload) {
            tab_drag::land(s, a, moved, |_| false);
        }
    })
}

/// One tab: its panes' icons and title, and a close button (on the active tab, or while the
/// pointer is on it) when there is more than one tab. Its fill is grey, whatever its colour:
/// the colour marks the icons. `side` lays it out for the side column. A secondary press opens
/// its context menu; it is dragged by a press that moves, and dropped on another tab to go
/// before or after it (in or out of that tab's group).
fn tab_button(app: &App, cx: &Cx, at: usize, side: bool, slide: Option<&Slide>) -> El<App> {
    let t = cx.theme();
    let tk = Tokens::of(t);
    let Some(tab) = app.shell.tabs.get(at) else {
        return el();
    };
    let active = at == app.shell.active;
    let title = tab.title_in(app);
    let key = format!("shell-tab-{}", tab.id);
    let closable = app.shell.tabs.len() > 1;
    let mark = (tab.color != TabColor::Grey).then(|| tab.color.ink(t));
    let id = tab.id;
    // Alt with the arrows moves the focused tab by one, the keyboard's way of a drag.
    let (back, forward) = if side {
        ("ArrowUp", "ArrowDown")
    } else {
        ("ArrowLeft", "ArrowRight")
    };
    let mut b = row()
        .key(key.as_str())
        .role(Role::Tab)
        .label(title.as_str())
        .selected(active)
        .focusable()
        .focus_ring(t.colors.focus_ring)
        .h(tk.chrome_h)
        .shrink(0.0)
        .pad_start(space::MD)
        .pad_end(if closable {
            (tk.chrome_h - TAB_CLOSE) / 2.0
        } else {
            space::MD
        })
        .gap(space::SM)
        .radius(tk.radius.control)
        .align(Align::Center)
        .hover_fill(tabs::hover_fill(t))
        .draggable(format!("{TAB_PAYLOAD}{id}"))
        .on_item_drop_with(move |s: &mut App, a: &mut Act, drop| {
            let Some(moved) = tab_payload(&drop.payload) else {
                return;
            };
            let after = if side { drop.after_y() } else { drop.after_x() };
            tab_drag::land(s, a, moved, |sh| sh.drop_tab(moved, id, after));
        })
        .on_key_with(move |s: &mut App, a: &mut Act, ev: &KeyEvent| {
            let m = ev.mods;
            if !m.alt || m.ctrl || m.cmd || m.shift {
                return false;
            }
            let moved = match ev.key.as_str() {
                k if k == back => s.shell.shift_tab(id, false),
                k if k == forward => s.shell.shift_tab(id, true),
                _ => return false,
            };
            if moved {
                s.save_tabs();
                a.scroll_into_view(format!("shell-tab-{id}"));
            }
            true
        })
        .on_press_with(move |s: &mut App, a| s.select_tab(a, at))
        .on_context_menu(move |s: &mut App, ev: ContextEvent| {
            s.shell.chrome.menu_tab = Some(id);
            s.shell.chrome.tab_menu.open_at(ev.at);
        })
        .child(pane_icons(cx, &tab.panes(), active, mark))
        .child(
            text::label(t, title.as_str())
                .color(if active {
                    t.colors.text_strong
                } else {
                    t.colors.text_muted
                })
                .max_lines(1)
                .tooltip(title.as_str())
                .grow(if side { 1.0 } else { 0.0 })
                .min_w(0.0),
        );
    b = if side { b.w_full() } else { b.max_w(TAB_MAX_W) };
    if let Some(fill) = tabs::fill(t, active) {
        b = b.fill(fill);
    }
    b = match slide {
        // The held tab follows the pointer, and lands where it is let go without sliding.
        Some(_)
            if cx
                .drag()
                .is_some_and(|d| d.source.as_ref().is_some_and(|k| k.as_str() == key)) =>
        {
            b.shadow(t.shadows.mid).opacity(HELD_OPACITY)
        }
        Some(slide) => slide
            .item(b, Item::Tab(id))
            .animate(Motion::ease(t.motion.fast)),
        None => tab_drag::forget(b).animate(Motion::ease(t.motion.fast)),
    };
    if closable {
        let mut close = ui::pill_close_button(
            cx,
            &format!("{key}-close"),
            &cx.format("shell.topbar.close_tab_2", &[("title", &title)]),
            TAB_CLOSE,
            icons::close(),
        )
        .on_press_with(move |s: &mut App, a| s.close_tab(a, at));
        if !active {
            close = close.show_on_hover();
        }
        b = b.child(close);
    }
    if app.shell.chrome.menu_tab != Some(id) {
        return b;
    }
    ContextMenu::new("shell-tab-menu", b)
        .items(tab_menu(app, at))
        .bind(&app.shell.chrome.tab_menu, |s: &mut App| {
            &mut s.shell.chrome.tab_menu
        })
        .build(cx)
}

/// A group's tabs with its chip, in one box whose edge carries a line in the group's colour:
/// the tabs that stand under one line belong together.
fn group_box(
    app: &App,
    cx: &Cx,
    group: &tabs::TabGroup,
    members: Vec<El<App>>,
    side: bool,
) -> El<App> {
    let t = cx.theme();
    let key = format!("{}-box", app.shell.group_key(group.id));
    let line = el()
        .key(format!("{key}:line"))
        .absolute()
        .fill(group.color.ink(t));
    let (b, line) = if side {
        (
            col().w_full().gap(space::XXS),
            line.left(0.0).top(0.0).bottom(0.0).w(GROUP_LINE),
        )
    } else {
        (
            row().gap(space::XXS).align(Align::Center).shrink(0.0),
            line.left(0.0).right(0.0).bottom(0.0).h(GROUP_LINE),
        )
    };
    b.key(key).children(members).child(line)
}

/// The tabs in order, each group's chip and tabs in a box of their own and a folded group's
/// tabs left out: for the top strip, or the side column (`side`).
pub(super) fn tab_items(app: &App, cx: &Cx, side: bool) -> Vec<El<App>> {
    let slide = Slide::of(app, cx, side);
    let mut out = Vec::new();
    let mut members: Vec<El<App>> = Vec::new();
    let mut open: Option<&tabs::TabGroup> = None;
    for at in 0..app.shell.tabs.len() {
        let starts = app.shell.starts_group(at);
        let in_group = app.shell.tabs[at].group.and_then(|g| app.shell.group(g));
        if (starts.is_some() || in_group.is_none())
            && let Some(group) = open.take()
        {
            out.push(group_box(
                app,
                cx,
                group,
                std::mem::take(&mut members),
                side,
            ));
        }
        if let Some(group) = starts {
            open = Some(group);
            members.push(group_chip(app, cx, group, side, slide.as_ref()));
        }
        if app.shell.tab_shown(at) {
            let tab = tab_button(app, cx, at, side, slide.as_ref());
            if open.is_some() {
                members.push(tab);
            } else {
                out.push(tab);
            }
        }
    }
    if let Some(group) = open {
        out.push(group_box(app, cx, group, members, side));
    }
    out
}

/// A group's chip before its first tab: its colour as a dot, its name and how many tabs it
/// holds. A press folds or unfolds the tabs in place, a tab dropped on its later half joins
/// the group and on its earlier half stands just before it. While renamed it is a field.
fn group_chip(
    app: &App,
    cx: &Cx,
    group: &super::tabs::TabGroup,
    side: bool,
    slide: Option<&Slide>,
) -> El<App> {
    let t = cx.theme();
    let tk = Tokens::of(t);
    let gid = group.id;
    let ink = group.color.ink(t);
    let key = app.shell.group_key(gid);
    if let Some((_, draft)) = app
        .shell
        .chrome
        .renaming
        .as_ref()
        .filter(|(g, _)| *g == gid)
    {
        let field = text_field(format!("{key}-name"))
            .label(cx.text("shell.topbar.group_name"))
            .value(draft.as_str());
        let field = if side {
            field.w_full()
        } else {
            field.w(RENAME_W)
        };
        return field
            .h(tk.chrome_h)
            .shrink(0.0)
            .pad_xy(space::SM, 0.0)
            .radius(tk.radius.control)
            .fill(ui::color::well(t))
            .font_size(tk.text.label.size)
            .color(t.colors.text_strong)
            .on_change(move |s: &mut App, _, v: &str| {
                if let Some((_, d)) = s.shell.chrome.renaming.as_mut() {
                    *d = v.to_string();
                }
            })
            .on_key_with(move |s: &mut App, _, ev: &KeyEvent| match ev.key.as_str() {
                "Enter" => {
                    if let Some((g, d)) = s.shell.chrome.renaming.take() {
                        s.shell.rename_group(g, &d);
                        s.save_tabs();
                    }
                    true
                }
                "Escape" => {
                    s.shell.chrome.renaming = None;
                    true
                }
                _ => false,
            });
    }
    let count = app.shell.group_len(gid);
    let spoken = if group.collapsed {
        "shell.topbar.group_folded"
    } else {
        "shell.topbar.group_open"
    };
    let mut chip = row()
        .key(key.as_str())
        .role(Role::Button)
        .label(cx.format(
            spoken,
            &[
                ("name", &group.name),
                (
                    "tabs",
                    &cx.plural("shell.palette.tab_count", count as f64, &[]),
                ),
            ],
        ))
        .expanded(!group.collapsed)
        .focusable()
        .focus_ring(t.colors.focus_ring)
        .h(tk.chrome_h)
        .shrink(0.0)
        .pad_xy(space::SM, 0.0)
        .gap(space::XS)
        .radius(tk.radius.control)
        .align(Align::Center)
        .hover_fill(tabs::hover_fill(t))
        .tooltip(if group.collapsed {
            cx.text("shell.topbar.show_groups_tabs")
        } else {
            cx.text("shell.topbar.fold_groups_tabs")
        })
        .on_item_drop_with(move |s: &mut App, a: &mut Act, drop| {
            let Some(moved) = tab_payload(&drop.payload) else {
                return;
            };
            let join = if side { drop.after_y() } else { drop.after_x() };
            tab_drag::land(s, a, moved, |sh| sh.drop_on_chip(moved, gid, join));
        })
        .on_press(move |s: &mut App| {
            s.shell.toggle_group(gid);
            s.save_tabs();
        })
        .child(
            el().size(GROUP_DOT, GROUP_DOT)
                .shrink(0.0)
                .radius(GROUP_DOT / 2.0)
                .fill(ink),
        )
        .child({
            let name = text::label(t, group.name.as_str())
                .key(format!("{key}-title"))
                .color(t.colors.text_strong)
                .max_lines(1)
                .min_w(0.0);
            if side {
                name.grow(1.0)
            } else {
                name.max_w(TAB_MAX_W / 2.0)
            }
        })
        .child(
            // The count is a badge of its own, so it does not read as the end of the name.
            row()
                .key(format!("{key}-count"))
                .h(GROUP_BADGE_H)
                .min_w(GROUP_BADGE_H)
                .shrink(0.0)
                .pad_xy(space::XS, 0.0)
                .radius(tk.radius.tag)
                .fill(ui::color::well(t))
                .align(Align::Center)
                .justify(Justify::Center)
                .child(
                    text::caption(t, count.to_string())
                        .color(t.colors.text_muted)
                        .tabular_nums(),
                ),
        );
    if let Some(fill) = tabs::fill(t, group.collapsed) {
        chip = chip.fill(fill);
    }
    if side {
        chip = chip.w_full();
    }
    match slide {
        Some(slide) => slide.item(chip, Item::Chip(gid)),
        None => chip,
    }
    .animate(Motion::ease(t.motion.fast))
}

/// React's `formatRelativeTime`.
pub(super) fn ago(words: &Strings, at: u64, now: u64) -> String {
    let sec = now.saturating_sub(at) / 1000;
    match sec {
        0..5 => words.get("shell.topbar.just_now").to_string(),
        5..60 => words.format("shell.topbar.seconds_ago", &[("n", &sec)]),
        60..3600 => words.format("shell.topbar.minutes_ago", &[("n", &(sec / 60))]),
        3600..86400 => words.format("shell.topbar.hours_ago", &[("n", &(sec / 3600))]),
        _ => words.format("shell.topbar.days_ago", &[("n", &(sec / 86400))]),
    }
}

/// How long ago a notification was shown, in the groups the panel lists them under.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Age {
    Hour,
    Day,
    Older,
}

impl Age {
    fn of(at: u64, now: u64) -> Age {
        match now.saturating_sub(at) {
            0..3_600_000 => Age::Hour,
            3_600_000..86_400_000 => Age::Day,
            _ => Age::Older,
        }
    }

    fn id(self) -> &'static str {
        match self {
            Age::Hour => "hour",
            Age::Day => "day",
            Age::Older => "older",
        }
    }

    fn title(self) -> &'static str {
        match self {
            Age::Hour => "shell.topbar.age_hour",
            Age::Day => "shell.topbar.age_day",
            Age::Older => "shell.topbar.age_older",
        }
    }
}

/// A group's heading in the notifications list.
fn note_heading(cx: &Cx, age: Age) -> El<App> {
    let t = cx.theme();
    let tk = Tokens::of(t);
    row()
        .key(format!("shell-notes-group-{}", age.id()))
        .w_full()
        .h(tk.control_h)
        .pad_xy(tk.inset, 0.0)
        .align(Align::End)
        .child(text::caption(t, cx.text(age.title())).color(t.colors.text_muted))
}

/// One notification: an unread mark, its tone's icon, the words and how long ago, and a
/// button that dismisses it. A press on the row marks it read.
fn note_row(cx: &Cx, i: usize, n: &Note, now: u64) -> El<App> {
    let t = cx.theme();
    let tk = Tokens::of(t);
    let (glyph, ink) = match n.tone {
        Tone::Success => (icons::verified_check(), t.colors.success),
        Tone::Warning => (icons::shield_warning(), t.colors.warning),
        Tone::Danger => (icons::shield_warning(), t.colors.danger),
        Tone::Neutral | Tone::Accent => (icons::info_circle(), t.colors.text_muted),
    };
    let dot = el().size(NOTE_DOT, NOTE_DOT).radius(NOTE_DOT / 2.0);
    let dot = if n.read {
        dot
    } else {
        dot.key(format!("shell-notes-{i}-unread"))
            .fill(t.colors.accent)
    };
    let mut words = col().grow(1.0).min_w(0.0).gap(space::XXS).child(
        text::body(t, n.text.as_str())
            .color(if n.read {
                t.colors.text_muted
            } else {
                t.colors.text_strong
            })
            .max_lines(NOTE_LINES)
            .tooltip(n.text.as_str()),
    );
    words = words.child(text::caption(t, ago(cx.strings(), n.at, now)));
    row()
        .key(format!("shell-notes-{i}"))
        .w_full()
        .gap(space::SM)
        .pad_xy(tk.inset, space::SM)
        .align(Align::Start)
        .hover_fill(ui::color::hover(t))
        .on_press(move |s: &mut App| {
            if let Some(n) = s.shell.notes.get_mut(i) {
                n.read = true;
            }
        })
        .child(col().shrink(0.0).pad_xy(0.0, space::SM).child(dot))
        .child(icon(glyph).size(tk.icon).color(ink).el())
        .child(words)
        .child(
            ui::chrome_button(
                &format!("shell-notes-{i}-dismiss"),
                cx.text("shell.topbar.dismiss"),
                icons::close(),
            )
            .on_press(move |s: &mut App, _| {
                if i < s.shell.notes.len() {
                    s.shell.notes.remove(i);
                }
            })
            .build(cx)
            .tooltip(cx.text("shell.topbar.dismiss")),
        )
}

/// The notifications popover (React's `NotificationCenter`): the newest first under the
/// time it was shown, an unread mark on each new one, a button on each that dismisses it, and
/// Mark all read and Clear all under the list.
fn notifications(app: &App, cx: &Cx) -> El<App> {
    let t = cx.theme();
    let tk = Tokens::of(t);
    let unread = app.shell.unread();
    let mut tools = Vec::new();
    if unread > 0 {
        tools.push(
            text::caption(t, cx.format("shell.topbar.unread", &[("unread", &unread)]))
                .key("shell-notes-unread")
                .color(t.colors.text_muted),
        );
    }
    tools.push(
        ui::chrome_button(
            "shell-notes-close",
            cx.text("shell.topbar.close_notifications"),
            icons::close(),
        )
        .on_press(|s: &mut App, _| s.shell.bell.close())
        .build(cx),
    );
    let mut list = col()
        .w_full()
        .max_h(360.0)
        .pad_xy(0.0, space::XS)
        .fade_scroll_y(cx, "shell-notes", ui::Surface::Raised);
    if app.shell.notes.is_empty() {
        list = list.child(
            ui::empty_state(
                cx,
                "shell-notes-empty",
                cx.text("shell.topbar.no_notifications_yet"),
                Some(cx.text("shell.topbar.saved_settings_finished_jobs_and")),
                None,
            )
            .pad_xy(tk.inset, space::XL),
        );
    }
    let now = now_ms();
    let mut group = None;
    for (i, n) in app.shell.notes.iter().enumerate() {
        let age = Age::of(n.at, now);
        if group != Some(age) {
            group = Some(age);
            list = list.child(note_heading(cx, age));
        }
        list = list.child(note_row(cx, i, n, now));
    }
    let mut panel = col()
        .w(NOTES_W)
        .child(ui::section_header(
            cx,
            "shell-notes-head",
            cx.text("shell.topbar.notifications"),
            tools,
        ))
        .child(list);
    if !app.shell.notes.is_empty() {
        panel = panel.child(ui::divider(t)).child(
            ui::dialog_footer(
                cx,
                vec![
                    ui::button(
                        cx,
                        "shell-notes-read",
                        cx.text("shell.topbar.mark_all_read"),
                        Kind::Ghost,
                    )
                    .icon(icons::check())
                    .disabled(unread == 0)
                    .on_press(|s: &mut App, _| {
                        for n in &mut s.shell.notes {
                            n.read = true;
                        }
                    })
                    .build(cx),
                    ui::button(
                        cx,
                        "shell-notes-clear",
                        cx.text("shell.topbar.clear_all"),
                        Kind::Danger,
                    )
                    .on_press(|s: &mut App, _| s.shell.notes.clear())
                    .build(cx),
                ],
            )
            .pad_xy(tk.inset, space::SM),
        );
    }
    panel
}

/// The proxy tool's menu: start or stop it, the CA certificate, and its settings.
fn proxy_items(app: &App) -> Vec<MenuOption<App>> {
    let toggle = if app.proxy_addr.is_some() {
        app.text("shell.topbar.stop_proxy")
    } else {
        app.text("shell.topbar.start_proxy")
    };
    vec![
        MenuOption::new(toggle)
            .icon(icons::radio())
            .disabled(app.proxy_busy)
            .on_press(|s: &mut App, _| s.toggle_proxy()),
        MenuOption::separator(),
        MenuOption::new(app.text("shell.topbar.copy_ca_certificate_pem"))
            .icon(icons::copy())
            .on_press(|s: &mut App, _| s.copy_ca()),
        MenuOption::new(app.text("shell.topbar.show_ca_certificate_in_finder"))
            .icon(icons::folder_2())
            .on_press(|s: &mut App, _| s.reveal_ca()),
        MenuOption::new(app.text("shell.topbar.proxy_listener_settings"))
            .icon(icons::settings())
            .on_press(|s: &mut App, a| {
                crate::panes::settings::open_section(s, a, crate::panes::settings::Section::Proxy)
            }),
    ]
}

/// Open browser: with accounts to open one for, a menu of them.
/// The mark that a port is open to the network, there for as long as it is, with the way to
/// close it. It also keeps the window up to date with the port.
fn phone_tool(app: &App, cx: &Cx, status: &proxy::PhoneStatus) -> El<App> {
    let t = cx.theme();
    let key = if status.waiting.is_empty() {
        "phone.mark"
    } else {
        "phone.mark_waiting"
    };
    let label = cx.format(key, &[("addr", &status.addr.to_string())]);
    let button = tool(
        cx,
        "shell-phone",
        &label,
        icons::smartphone(),
        Some(t.colors.warning),
    )
    .fill(t.colors.warning.with_alpha(0.14))
    .on_interval_with(PHONE_TICK, super::phone::tick);
    ui::dropdown(
        cx,
        "shell-phone",
        label.as_str(),
        button,
        app.phone.menu.is_open(),
    )
    .items(vec![
        MenuOption::new(cx.text("phone.close"))
            .icon(icons::radio())
            .on_press(|s: &mut App, _| super::phone::close(s)),
        MenuOption::new(cx.text("phone.manage"))
            .icon(icons::settings())
            .on_press(|s: &mut App, a| {
                crate::panes::settings::open_section(s, a, crate::panes::settings::Section::Proxy)
            }),
    ])
    .bind(&app.phone.menu, |s: &mut App| &mut s.phone.menu)
    .placement(Side::Bottom, Cross::End)
    .build(cx)
}

fn browser_tool(app: &App, cx: &Cx) -> El<App> {
    let label = cx.text("shell.topbar.open_browser_through_proxy");
    let button = tool(cx, "shell-browser", label, icons::global(), None);
    if app.shell.accounts.is_empty() {
        return if app.shell.opening_browser {
            button
        } else {
            button.on_press(|s: &mut App| s.open_browser())
        };
    }
    let busy = app.shell.opening_browser;
    let mut items = vec![
        MenuOption::new(cx.text("shell.topbar.browser_no_account"))
            .disabled(busy)
            .on_press(|s: &mut App, _| s.open_browser()),
        MenuOption::separator(),
        MenuOption::heading(cx.text("shell.topbar.browser_as")),
    ];
    let t = cx.theme();
    items.extend(app.shell.accounts.iter().map(|account| {
        let name = account.name.clone();
        let rgb = super::rgb(
            ui::theme::highlight_color(t, &account.color).unwrap_or(t.colors.text_faint),
        );
        MenuOption::new(account.name.as_str())
            .disabled(busy)
            .on_press(move |s: &mut App, _| s.open_account_browser(name.clone(), rgb))
    }));
    ui::dropdown(
        cx,
        "shell-browser",
        label,
        button,
        app.shell.browser_menu.is_open(),
    )
    .items(items)
    .bind(&app.shell.browser_menu, |s: &mut App| {
        &mut s.shell.browser_menu
    })
    .placement(Side::Bottom, Cross::End)
    .build(cx)
}

/// The narrowest window the list of tabs is offered in.
const TAB_LIST_W: f32 = 600.0;

/// The tab strip with its group chips, and + right after the last tab.
fn tab_strip(app: &App, cx: &Cx) -> El<App> {
    let _t = cx.theme();
    let mut strip = takes_gap_drops(
        row()
            .key("shell-tabs")
            .role(Role::TabList)
            .label(cx.text("shell.topbar.workspace_tabs"))
            .gap(space::XXS)
            .align(Align::Center),
    );
    for item in tab_items(app, cx, false) {
        strip = strip.child(item);
    }
    let scroller = row()
        .min_w(0.0)
        .shrink(1.0)
        .h_full()
        .align(Align::Center)
        .fade_scroll_x(cx, "shell-tab-scroll", ui::Surface::Page)
        // The window or the tabs changed size: the active tab stays in view.
        .on_scroll_with(|s: &mut App, a, st| {
            let fades = ui::track("shell-tab-scroll", &st);
            let size = (st.viewport.w, st.content.w);
            if s.shell.tab_strip != size {
                s.shell.tab_strip = size;
                if let Some(tab) = s.shell.active_tab() {
                    a.scroll_into_view(format!("shell-tab-{}", tab.id));
                }
            } else if !fades {
                a.view_unchanged();
            }
        })
        .child(strip);
    let add = super::launcher::add(
        app,
        cx,
        tool(
            cx,
            "shell-add",
            cx.text("shell.topbar.open_tab_or_split"),
            icons::add(),
            None,
        ),
    );
    let (view, content) = app.shell.tab_strip;
    // Under the smallest width the top bar has no room for one more button.
    let list = (content > view + 0.5 && cx.size().0 >= TAB_LIST_W).then(|| tab_list(app, cx));
    row()
        .key("shell-strip")
        .min_w(0.0)
        .shrink(1.0)
        .h_full()
        .gap(space::XXS)
        .align(Align::Center)
        .child(scroller)
        .children(list)
        .child(add)
}

/// Every tab by name, for when some are scrolled out of the strip.
fn tab_list(app: &App, cx: &Cx) -> El<App> {
    let label = cx.text("shell.topbar.all_tabs");
    let items = app
        .shell
        .tabs
        .iter()
        .enumerate()
        .map(|(at, tab)| {
            MenuOption::new(tab.title_in(app))
                .checked(at == app.shell.active)
                .on_press(move |s: &mut App, act| s.select_tab(act, at))
        })
        .collect();
    ui::dropdown(
        cx,
        "shell-tab-list",
        label,
        tool(
            cx,
            "shell-tab-list",
            label,
            weft::Builtin::ChevronDown.icon(),
            None,
        ),
        app.shell.tab_list.is_open(),
    )
    .items(items)
    .bind(&app.shell.tab_list, |s: &mut App| &mut s.shell.tab_list)
    .placement(Side::Bottom, Cross::End)
    .build(cx)
}

fn tools(app: &App, cx: &Cx) -> El<App> {
    let t = cx.theme();
    let mut out = row()
        .key("shell-tools")
        .shrink(0.0)
        .gap(space::XXS)
        .align(Align::Center);
    let held = app.intercept.held;
    if app.intercept.settings.enabled || held > 0 {
        let label = cx.format("shell.topbar.intercept_on_held", &[("held", &held)]);
        out = out.child(
            tool(
                cx,
                "shell-held",
                &label,
                icons::shield_warning(),
                Some(t.colors.warning),
            )
            .fill(t.colors.warning.with_alpha(0.14))
            .on_press_with(|s: &mut App, a| s.open_pane(a, Pane::Intercept)),
        );
    }
    let (proxy_label, proxy_ink) = match &app.proxy_addr {
        Some(addr) => (
            cx.format("shell.topbar.proxy_listening_on", &[("addr", &addr)]),
            Some(t.colors.success),
        ),
        None => (cx.text("shell.topbar.proxy_off").to_string(), None),
    };
    out = out.child(
        ui::dropdown(
            cx,
            "shell-proxy",
            proxy_label.as_str(),
            tool(cx, "shell-proxy", &proxy_label, icons::radio(), proxy_ink),
            app.shell.ca_menu.is_open(),
        )
        .items(proxy_items(app))
        .bind(&app.shell.ca_menu, |s: &mut App| &mut s.shell.ca_menu)
        .placement(Side::Bottom, Cross::End)
        .build(cx),
    );
    if let Some(status) = &app.phone.status {
        out = out.child(phone_tool(app, cx, status));
    }
    out = out.child(browser_tool(app, cx)).child(vsep(cx));
    out = out
        .child(
            tool(
                cx,
                "shell-find",
                cx.text("shell.topbar.find_and_replace_f"),
                icons::magnifier(),
                None,
            )
            .on_press_with(super::find::toggle),
        )
        .child(
            tool(
                cx,
                "shell-search",
                cx.text("shell.topbar.command_palette_or_k"),
                icons::slash(),
                None,
            )
            .on_press(|s: &mut App| s.open_palette()),
        );
    let mut bell = tool(
        cx,
        "shell-bell",
        cx.text("shell.topbar.notifications"),
        icons::bell(),
        app.shell.bell.is_open().then_some(t.colors.text_strong),
    );
    if app.shell.unread() > 0 {
        let dot = UNREAD_DOT;
        bell = bell.child(
            el().key("shell-bell-dot")
                .absolute()
                .top(space::XS)
                .right(space::XS)
                .size(dot, dot)
                .radius(dot / 2.0)
                .fill(t.colors.accent),
        );
    }
    out.child(
        ui::dropdown(
            cx,
            "shell-bell",
            cx.text("shell.topbar.notifications"),
            bell,
            app.shell.bell.is_open(),
        )
        .rows(notifications(app, cx))
        .bind(&app.shell.bell, |s: &mut App| &mut s.shell.bell)
        .placement(Side::Bottom, Cross::End)
        .build(cx),
    )
    .child(
        tool(
            cx,
            "shell-settings",
            cx.text("shell.topbar.settings"),
            icons::settings(),
            None,
        )
        .on_press_with(crate::panes::settings::open),
    )
}

pub fn top_bar(app: &App, cx: &Cx) -> El<App> {
    let t = cx.theme();
    let tk = Tokens::of(t);
    let inset = cx.titlebar_inset().leading.max(80.0);
    let (lights_x, lights_y) = (LIGHTS_X, lights_top());
    app.shell.chrome.dark.set(cx.is_dark());
    let mut left = row()
        .key("shell-left")
        .h_full()
        .grow(1.0)
        .min_w(0.0)
        .gap(space::XXS)
        .align(Align::Center)
        .child(
            // The room of the window's buttons; `shell-lights` is where they are placed.
            el().w(inset - space::MD - space::XXS)
                .h_full()
                .shrink(0.0)
                .titlebar()
                .child(
                    el().key("shell-lights")
                        .absolute()
                        .left(lights_x - space::MD)
                        .top(lights_y)
                        .size(LIGHTS_W, LIGHTS_BUTTON),
                ),
        )
        .child(menus::avatar(app, cx))
        .child(menus::workspace(app, cx))
        .child(el().w(space::XS).shrink(0.0))
        .child(vsep(cx))
        .child(el().w(space::XS).shrink(0.0));
    if app.shell.appearance.tabs == TabsPlace::Top {
        left = left.child(tab_strip(app, cx));
    } else {
        left = left.child(super::launcher::add(
            app,
            cx,
            tool(
                cx,
                "shell-add",
                cx.text("shell.topbar.open_tab_or_split"),
                icons::add(),
                None,
            ),
        ));
    }
    // `.tern-drag-spacer`: the bar's free room moves the window, and takes a tab dropped on it.
    left = left.child(
        end_zone(app, cx, "shell-tabs-end", false)
            .grow(1.0)
            .h_full()
            .titlebar(),
    );
    // The content is centred on the window's buttons: what a taller bar (a larger UI font)
    // adds goes below it. Any room of the bar no control takes (its padding, the gaps between
    // its parts) moves the window and zooms it on a double click.
    row()
        .key("shell-topbar")
        .titlebar()
        .w_full()
        .h(tk.bar_h)
        .shrink(0.0)
        .pad_edges(Edges {
            top: 0.0,
            right: space::MD,
            bottom: tk.bar_h - 2.0 * LIGHTS_CENTRE,
            left: space::MD,
        })
        .gap(space::SM)
        .align(Align::Center)
        .child(left)
        .child(tools(app, cx))
        .children(menus::about(app, cx))
}

/// The labelled way to get traffic, for the places a person with none looks. Busy while a
/// browser is being opened.
pub fn open_browser_button(app: &App, cx: &Cx, key: &str) -> El<App> {
    ui::button(
        cx,
        key,
        cx.text("shell.palette.open_browser"),
        Kind::Primary,
    )
    .disabled(app.shell.opening_browser)
    .on_press(|s: &mut App, _| s.open_browser())
    .build(cx)
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::ago;

    #[test]
    fn relative_times_read_as_react_writes_them() {
        let words = crate::i18n::catalogs().unwrap().strings_for::<&str>(&[]);
        assert_eq!(ago(&words, 10_000, 12_000), "just now");
        assert_eq!(ago(&words, 0, 42_000), "42s ago");
        assert_eq!(ago(&words, 0, 5 * 60_000), "5m ago");
        assert_eq!(ago(&words, 0, 3 * 3_600_000), "3h ago");
        assert_eq!(ago(&words, 0, 2 * 86_400_000), "2d ago");
    }

    use weft::Runtime;

    use crate::App;
    use crate::backend::workspace_catalog::create_workspace_dir;

    /// A group chip shows its name and its tab count as two elements with room between them:
    /// "Group 1" and "1" never read as one name.
    #[test]
    fn a_group_chip_keeps_its_name_and_its_count_apart() {
        let temp = tempfile::tempdir().unwrap();
        let dir = create_workspace_dir(&temp.path().join("w"), "W").unwrap();
        let mut rt = Runtime::new(
            App::new(&dir, true),
            crate::view,
            (1280.0, 800.0),
            1.0,
            false,
        );
        crate::setup(&mut rt, true);
        rt.update(|app, _| {
            let tab = app.shell.tabs[0].id;
            app.shell.add_to_new_group(tab);
        });
        for _ in 0..10 {
            rt.advance(0.1);
        }
        let name = rt.rect_of("shell-group-1-title").expect("the name");
        let count = rt.rect_of("shell-group-1-count").expect("the count");
        assert!(name.w > 0.0 && count.w > 0.0);
        assert!(
            count.x - (name.x + name.w) >= 4.0,
            "name {name:?} and count {count:?} touch"
        );
    }
}
