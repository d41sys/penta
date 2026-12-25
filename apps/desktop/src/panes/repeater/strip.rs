//! The request tabs: one strip that scrolls sideways with the wheel and the trackpad (the
//! vertical wheel too) and keeps the active tab in view, the tabs' groups and the menus of a
//! tab and of a group.

use weft::kit::{ContextMenu, MenuOption};
use weft::{Act, Align, Builtin, ContextEvent, Cx, El, ScrollState, WheelEvent, el, row};

use super::groups::{self, TabGroup};
use super::wire::method_of;
use super::{
    RACE_MAX, Tab, close_others, close_tab, commit_rename, duplicate_tab, move_tab, select_tab,
    start_rename,
};
use crate::App;
use proxy::group_send::GroupSendMode;
use ui::{self, FadeScroll, Tokens, space};

/// The request tabs: one compact strip that scrolls sideways when they do not fit.
pub(super) fn tab_strip(app: &App, cx: &Cx) -> El<App> {
    let t = cx.theme();
    let tk = Tokens::of(t);
    let r = &app.repeater;
    let many = r.tabs.len() > 1;
    let mut tabs = row()
        .h_full()
        .shrink(0.0)
        .gap(space::XS)
        .align(Align::Center);
    let mut last_group: Option<&str> = None;
    // The tab drawn just before, if a tab (not a group's chip) was: whether it is the active one.
    let mut before: Option<bool> = None;
    for (at, tab) in r.tabs.iter().enumerate() {
        let group = tab
            .group
            .as_deref()
            .and_then(|g| r.groups.iter().find(|x| x.id == g));
        if let Some(g) = group
            && last_group != Some(g.id.as_str())
        {
            tabs = tabs.child(group_chip(app, g, cx));
            before = None;
        }
        last_group = group.map(|g| g.id.as_str());
        if group.is_some_and(|g| g.collapsed) && at != r.active {
            continue;
        }
        if let Some(prev) = before {
            tabs = tabs.child(ui::tab_divider(t, prev || at == r.active));
        }
        before = Some(at == r.active);
        tabs = tabs.child(tab_pill_el(app, at, tab, many, cx));
    }
    let sc = &r.strip;
    if let Some((goal, right)) = sc.goal {
        // Where the wheel is taking the strip: `scroll_into_view` brings this mark in, the
        // margin it keeps at the edge it comes in by included.
        let margin = t.spacing.s2;
        let at = if right {
            goal + sc.view - margin
        } else {
            goal + margin
        };
        tabs = tabs.child(
            el().key(MARK)
                .absolute()
                .left(at)
                .top(0.0)
                .w(1.0)
                .h(1.0)
                .a11y_hidden(true),
        );
    }
    // The kit strip: the tabs over one full-width rule (`repeater-tab-strip-rule`); the row
    // that scrolls sideways is ours.
    ui::tab_strip(
        cx,
        "repeater-tab-strip",
        "Repeater tabs",
        strip_h(&tk) - 1.0,
        [row()
            .w_full()
            .min_w(0.0)
            .h_full()
            .align(Align::Stretch)
            .fade_scroll_x(cx, SCROLL, ui::Surface::Island)
            .on_scroll_with(|s: &mut App, act: &mut Act, st: ScrollState| {
                let fades = ui::track(SCROLL, &st);
                let moved = s.repeater.strip.read(&st);
                if !fades && !moved {
                    act.view_unchanged();
                }
            })
            .on_wheel_with(|s: &mut App, act: &mut Act, ev: WheelEvent| {
                s.repeater.strip.wheel(act, &ev);
            })
            .child(tabs)],
    )
}

/// The strip's height with its rule: what the pane's other parts leave out.
pub(super) fn strip_h(tk: &Tokens) -> f32 {
    tk.control_h + 2.0 * space::XS + 1.0
}

/// A group's send modes, in its menu's order.
const GROUP_SENDS: [(GroupSendMode, &str); 3] = [
    (
        GroupSendMode::SingleConnection,
        "In sequence, one connection",
    ),
    (
        GroupSendMode::SeparateConnections,
        "In sequence, separate connections",
    ),
    (GroupSendMode::Parallel, "In parallel"),
];

/// The strip's scroll view.
const SCROLL: &str = "repeater-tab-scroll";
/// The mark the wheel scrolls the strip to.
const MARK: &str = "repeater-tab-goal";

/// What the strip last said of its scroll, and where the wheel is taking it. A sideways scroll
/// view ignores the vertical wheel, so the strip takes the wheel itself: both axes move it
/// sideways, a pixel for a pixel, by bringing a mark at the place it is going into view.
#[derive(Default)]
pub(super) struct Scroll {
    x: f32,
    content: f32,
    view: f32,
    /// The offset the wheel is taking the strip to, and whether that is to the right.
    goal: Option<(f32, bool)>,
}

impl Scroll {
    /// Record the strip's scroll; true when the mark has to move with it.
    fn read(&mut self, st: &ScrollState) -> bool {
        let before = (self.content, self.view);
        self.x = st.offset.x;
        self.content = st.content.w;
        self.view = st.viewport.w;
        before != (self.content, self.view)
    }

    fn wheel(&mut self, act: &mut Act, ev: &WheelEvent) {
        let max = (self.content - self.view).max(0.0);
        // The content goes the way the wheel turns: the offset the other.
        let to = (self.x - ev.dx - ev.dy).clamp(0.0, max);
        if (to - self.x).abs() < 0.5 {
            return;
        }
        self.goal = Some((to, to > self.x));
        self.x = to;
        act.scroll_into_view(MARK);
    }
}

/// Bring the active tab into view, once each time the active tab changes: an element that
/// is in the view only until it has done so.
pub(super) fn reveal(app: &App) -> Option<El<App>> {
    let r = &app.repeater;
    let id = r.tab()?.id.clone();
    if r.revealed.as_deref() == Some(id.as_str()) {
        return None;
    }
    Some(el().key(format!("repeater-reveal-{id}")).on_interval_with(
        0.001,
        move |s: &mut App, act: &mut Act| {
            s.repeater.revealed = Some(id.clone());
            act.scroll_into_view(format!("repeater-tab-{id}"));
        },
    ))
}

fn tab_pill_el(app: &App, at: usize, tab: &Tab, many: bool, cx: &Cx) -> El<App> {
    let t = cx.theme();
    let tk = Tokens::of(t);
    let r = &app.repeater;
    let active = at == r.active;
    let method = method_of(&tab.text);
    let key = format!("repeater-tab-{}", tab.id);
    let gap = space::SM;
    let mut pill = ui::tab_cell(cx, &key, &tab.name, active)
        .gap(gap)
        .pad_edges(weft::Edges {
            top: 0.0,
            right: if many { space::XS } else { space::MD },
            bottom: 0.0,
            // The strip pads the pane inset: the first tab's words start on it.
            left: if at == 0 { 0.0 } else { space::MD },
        })
        .child(ui::text::method(t, method));
    let renaming = r
        .renaming
        .as_ref()
        .filter(|(id, _)| *id == tab.id)
        .map(|(_, name)| name.clone());
    pill = match renaming {
        Some(name) => pill.child(
            ui::field(cx, "repeater-rename", "Tab name", name)
                .on_change(|s: &mut App, _, v| {
                    if let Some((_, name)) = s.repeater.renaming.as_mut() {
                        *name = v;
                    }
                })
                .on_submit(|s: &mut App, _| commit_rename(s))
                .build(cx)
                .w(ui::text_w(tk.text.label.size, "Request name here"))
                // Leaving the field keeps the name typed, as Enter does.
                .on_focus_change(|s: &mut App, inside| {
                    if !inside {
                        commit_rename(s);
                    }
                }),
        ),
        None => pill.child(ui::tab_words(t, &tab.name, active)),
    };
    if many {
        let id = tab.id.clone();
        let close_sz = tk.control_h - 2.0 * space::XS;
        pill = pill.child(
            ui::pill_close_button(
                cx,
                &format!("{key}-close"),
                &format!("Close {}", tab.name),
                close_sz,
                Builtin::Close,
            )
            .on_press(move |s: &mut App| close_tab(s, &id)),
        );
    }
    let rename_id = tab.id.clone();
    let menu_id = tab.id.clone();
    if r.renaming.as_ref().is_none_or(|(id, _)| *id != tab.id) {
        pill = pill.tooltip("Double-click to rename; right-click for tab actions");
    }
    pill = pill
        .on_press(move |s: &mut App| select_tab(s, at))
        .on_double_click_with(move |s: &mut App, act| start_rename(s, act, &rename_id))
        .on_context_menu(move |s: &mut App, ev: ContextEvent| {
            s.repeater.menu_tab = Some(menu_id.clone());
            s.repeater.tab_menu.open_at(ev.at);
        });
    if r.menu_tab.as_deref() != Some(tab.id.as_str()) {
        return pill;
    }
    let last = r.tabs.len() - 1;
    let item = |label: &str, f: fn(&mut App, &str)| {
        let id = tab.id.clone();
        MenuOption::new(label).on_press(move |s: &mut App, _| {
            s.repeater.tab_menu.close();
            f(s, &id);
        })
    };
    let rename_id = tab.id.clone();
    let busy = r.busy.is_some();
    let send_all = |label: &str, mode: GroupSendMode| {
        MenuOption::new(label)
            .disabled(busy || (mode == GroupSendMode::Parallel && r.tabs.len() > RACE_MAX))
            .on_press(move |s: &mut App, _| {
                s.repeater.tab_menu.close();
                let ids = groups::all_tabs(&s.repeater);
                groups::send_tabs(s, ids, mode);
            })
    };
    let items = vec![
        MenuOption::new("Rename").on_press(move |s: &mut App, act| {
            s.repeater.tab_menu.close();
            start_rename(s, act, &rename_id);
        }),
        item("Duplicate", duplicate_tab),
        item("Move left", |s, id| move_tab(s, id, -1)).disabled(at == 0),
        item("Move right", |s, id| move_tab(s, id, 1)).disabled(at == last),
        MenuOption::new("Add to group").submenu(group_choices(app, tab)),
        MenuOption::separator(),
        send_all(
            "Send all tabs in sequence",
            GroupSendMode::SeparateConnections,
        ),
        send_all("Send all tabs in parallel", GroupSendMode::Parallel),
        MenuOption::separator(),
        item("Close", close_tab).disabled(!many),
        item("Close tabs to the left", groups::close_left).disabled(at == 0),
        item("Close tabs to the right", groups::close_right).disabled(at == last),
        item("Close others", close_others)
            .disabled(!many)
            .danger(true),
        MenuOption::new("Close all")
            .danger(true)
            .on_press(|s: &mut App, _| {
                s.repeater.tab_menu.close();
                groups::close_all(s);
            }),
        MenuOption::new("Reopen closed tab")
            .disabled(r.closed.is_empty())
            .on_press(|s: &mut App, _| {
                s.repeater.tab_menu.close();
                groups::reopen_closed(s);
            }),
    ];
    ContextMenu::new("repeater-tab-menu", pill)
        .items(items)
        .bind(&r.tab_menu, |s: &mut App| &mut s.repeater.tab_menu)
        .build(cx)
}

/// Add to group › New group, then each other group, then Remove from group.
fn group_choices(app: &App, tab: &Tab) -> Vec<MenuOption<App>> {
    let new_id = tab.id.clone();
    let mut items = vec![
        MenuOption::new("New group").on_press(move |s: &mut App, _| {
            s.repeater.tab_menu.close();
            groups::new_group(s, &new_id);
        }),
    ];
    for g in &app.repeater.groups {
        let (id, gid) = (tab.id.clone(), g.id.clone());
        items.push(
            MenuOption::new(g.name.clone())
                .checked(tab.group.as_deref() == Some(g.id.as_str()))
                .on_press(move |s: &mut App, _| {
                    s.repeater.tab_menu.close();
                    groups::set_group(s, &id, Some(gid.clone()));
                }),
        );
    }
    let id = tab.id.clone();
    items.push(MenuOption::separator());
    items.push(
        MenuOption::new("Remove from group")
            .disabled(tab.group.is_none())
            .on_press(move |s: &mut App, _| {
                s.repeater.tab_menu.close();
                groups::set_group(s, &id, None);
            }),
    );
    items
}

/// A group's head in the strip: its colour, its name (and how many tabs it folds), pressed
/// to fold or unfold, double-clicked to rename, right-clicked for the group menu.
fn group_chip(app: &App, g: &TabGroup, cx: &Cx) -> El<App> {
    let t = cx.theme();
    let tk = Tokens::of(t);
    let r = &app.repeater;
    let key = format!("repeater-group-{}", g.id);
    let color = ui::theme::highlight_color(t, &g.color).unwrap_or(t.colors.text_faint);
    let count = groups::group_tabs(r, &g.id).len();
    let dot = tk.icon / 2.0;
    let mut chip = row()
        .key(key.clone())
        .role(weft::Role::Button)
        .label(format!(
            "{} group, {count} tabs, {}",
            g.name,
            if g.collapsed { "collapsed" } else { "expanded" }
        ))
        .h(tk.control_h)
        .shrink(0.0)
        .gap(space::SM)
        .align(Align::Center)
        .pad_edges(weft::Edges {
            top: 0.0,
            right: space::SM,
            bottom: 0.0,
            left: space::SM,
        })
        .radius(tk.radius.control)
        .hover_fill(ui::color::hover(t))
        .child(el().w(dot).h(dot).radius(dot / 2.0).fill(color));
    let renaming = r
        .renaming_group
        .as_ref()
        .filter(|(id, _)| *id == g.id)
        .map(|(_, name)| name.clone());
    chip = match renaming {
        Some(name) => chip.child(
            ui::field(cx, "repeater-group-rename", "Group name", name)
                .on_change(|s: &mut App, _, v| {
                    if let Some((_, name)) = s.repeater.renaming_group.as_mut() {
                        *name = v;
                    }
                })
                .on_submit(|s: &mut App, _| groups::commit_rename(s))
                .build(cx)
                .w(ui::text_w(tk.text.label.size, "Group name here"))
                .on_focus_change(|s: &mut App, inside| {
                    if !inside {
                        groups::commit_rename(s);
                    }
                }),
        ),
        None => chip.child(ui::text::label(t, g.name.clone()).color(color)),
    };
    if g.collapsed {
        chip = chip.child(ui::text::caption(t, count.to_string()).color(t.colors.text_muted));
    }
    let (fold_id, rename_id, menu_id) = (g.id.clone(), g.id.clone(), g.id.clone());
    chip = chip
        .tooltip("Press to fold or unfold; double-click to rename; right-click for group actions")
        .on_press(move |s: &mut App| groups::toggle_collapsed(s, &fold_id))
        .on_double_click_with(move |s: &mut App, act| groups::start_rename(s, act, &rename_id))
        .on_context_menu(move |s: &mut App, ev: ContextEvent| {
            s.repeater.menu_group = Some(menu_id.clone());
            s.repeater.group_menu.open_at(ev.at);
        });
    if r.menu_group.as_deref() != Some(g.id.as_str()) {
        return chip;
    }
    let busy = r.busy.is_some();
    let sends = GROUP_SENDS
        .iter()
        .map(|&(mode, label)| {
            let gid = g.id.clone();
            MenuOption::new(label)
                .disabled(busy || (mode == GroupSendMode::Parallel && count > RACE_MAX))
                .on_press(move |s: &mut App, _| {
                    s.repeater.group_menu.close();
                    let ids = groups::group_tabs(&s.repeater, &gid);
                    groups::send_tabs(s, ids, mode);
                })
        })
        .collect();
    let colors = ui::theme::HIGHLIGHTS
        .iter()
        .map(|&name| {
            let gid = g.id.clone();
            let mut title = name.to_string();
            title[..1].make_ascii_uppercase();
            MenuOption::new(title)
                .checked(g.color == name)
                .on_press(move |s: &mut App, _| {
                    s.repeater.group_menu.close();
                    groups::set_color(s, &gid, name);
                })
        })
        .collect();
    let (rename, fold, ungroup) = (g.id.clone(), g.id.clone(), g.id.clone());
    let items = vec![
        MenuOption::new("Send group").submenu(sends),
        MenuOption::separator(),
        MenuOption::new("Rename").on_press(move |s: &mut App, act| {
            s.repeater.group_menu.close();
            groups::start_rename(s, act, &rename);
        }),
        MenuOption::new("Colour").submenu(colors),
        MenuOption::new(if g.collapsed { "Expand" } else { "Collapse" }).on_press(
            move |s: &mut App, _| {
                s.repeater.group_menu.close();
                groups::toggle_collapsed(s, &fold);
            },
        ),
        MenuOption::separator(),
        MenuOption::new("Ungroup").on_press(move |s: &mut App, _| {
            s.repeater.group_menu.close();
            groups::ungroup(s, &ungroup);
        }),
    ];
    ContextMenu::new("repeater-group-menu", chip)
        .items(items)
        .bind(&r.group_menu, |s: &mut App| &mut s.repeater.group_menu)
        .build(cx)
}
