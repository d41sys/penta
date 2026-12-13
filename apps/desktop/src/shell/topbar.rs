//! The top bar: the avatar and the workspace button, the tab strip with its group chips and +,
//! and icon tools on the right: held intercepts, the proxy and its certificate, the testing
//! browser, find and replace, the command palette, notifications and Settings.

use weft::kit::{ContextMenu, Dropdown, MenuOption, Tone};
use weft::{
    Align, Color, ContextEvent, Cross, Cx, El, Icon, Justify, KeyEvent, Role, Side, col, el, icon,
    row, text_field,
};

use super::appearance::TabsPlace;
use super::tabs::TabColor;
use super::{Axis, Note, icons, menus, now_ms};
use crate::App;
use crate::panes::Pane;
use crate::ui::{self, Kind, Tokens, space, text};

/// A tab's widest.
const TAB_MAX_W: f32 = 220.0;
/// The popovers' width.
const POPOVER_W: f32 = 320.0;
/// The fade over a tab the strip's edge cuts.
const TAB_FADE_W: f32 = space::XL;
/// A tab's close button.
const TAB_CLOSE: f32 = 16.0;
/// The bell's unread mark.
const UNREAD_DOT: f32 = space::SM - space::XXS;
/// A group name's field while it is renamed.
const RENAME_W: f32 = 140.0;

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

/// The icons of the tab's panes, one per pane, side by side.
fn pane_icons(cx: &Cx, panes: &[Pane], active: bool) -> El<App> {
    let t = cx.theme();
    let tk = Tokens::of(t);
    let ink = if active {
        t.colors.text_strong
    } else {
        t.colors.text_muted
    };
    let mut out = row().shrink(0.0).gap(space::XXS).align(Align::Center);
    for p in panes {
        out = out.child(icon(p.icon()).size(tk.icon).color(ink).el());
    }
    out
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
            MenuOption::new(c.label())
                .checked(tab.color == c)
                .on_press(move |s: &mut App, _| s.shell.set_tab_color(id, c))
        })
        .collect();
    let mut items = vec![
        MenuOption::new("Colour").submenu(colors),
        MenuOption::separator(),
        MenuOption::new("Add to new group").on_press(move |s: &mut App, _| {
            s.shell.add_to_new_group(id);
        }),
    ];
    let others: Vec<MenuOption<App>> = app
        .shell
        .groups
        .iter()
        .filter(|g| tab.group != Some(g.id))
        .map(|g| {
            let gid = g.id;
            MenuOption::new(g.name.as_str())
                .on_press(move |s: &mut App, _| s.shell.add_to_group(id, gid))
        })
        .collect();
    if !others.is_empty() {
        items.push(MenuOption::new("Add to group").submenu(others));
    }
    if let Some(gid) = tab.group {
        let name = app
            .shell
            .group(gid)
            .map(|g| g.name.clone())
            .unwrap_or_default();
        items.push(
            MenuOption::new("Remove from group")
                .on_press(move |s: &mut App, _| s.shell.remove_from_group(id)),
        );
        items.push(
            MenuOption::new("Rename group").on_press(move |s: &mut App, a| {
                s.shell.chrome.renaming = Some((gid, name.clone()));
                let key = s.shell.group_key(gid);
                a.focus(format!("{key}-name"));
            }),
        );
    }
    items.extend([
        MenuOption::separator(),
        MenuOption::new("Close tab")
            .disabled(!many)
            .on_press(move |s: &mut App, a| {
                if let Some(at) = s.shell.tabs.iter().position(|t| t.id == id) {
                    s.close_tab(a, at);
                }
            }),
        MenuOption::new("Close other tabs")
            .disabled(!many)
            .on_press(move |s: &mut App, a| {
                s.shell.close_other_tabs(id);
                s.opened_active(a);
            }),
    ]);
    items
}

/// One tab: its panes' icons and title, its colour, and a close button (on the active tab, or
/// while the pointer is on it) when there is more than one tab. `side` lays it out for the
/// side column. A secondary press opens its context menu.
pub(super) fn tab_button(app: &App, cx: &Cx, at: usize, side: bool) -> El<App> {
    let t = cx.theme();
    let tk = Tokens::of(t);
    let Some(tab) = app.shell.tabs.get(at) else {
        return el();
    };
    let active = at == app.shell.active;
    let title = tab.title();
    let key = format!("shell-tab-{}", tab.id);
    let closable = app.shell.tabs.len() > 1;
    let colored = tab.color != TabColor::Grey;
    let ink = tab.color.ink(t);
    let id = tab.id;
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
        .hover_fill(ui::color::hover(t))
        .on_press_with(move |s: &mut App, a| s.select_tab(a, at))
        .on_context_menu(move |s: &mut App, ev: ContextEvent| {
            s.shell.chrome.menu_tab = Some(id);
            s.shell.chrome.tab_menu.open_at(ev.at);
        })
        .child(pane_icons(cx, &tab.panes(), active))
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
    // A colour tints the tab: stronger while it is the active one.
    if colored {
        b = b.fill(ink.with_alpha(if active { 0.18 } else { 0.1 }));
    } else if active {
        b = b.fill(ui::color::selection(t));
    }
    if closable {
        let mut close = ui::pill_close_button(
            cx,
            &format!("{key}-close"),
            &format!("Close tab {title}"),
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

/// The tabs in order, each group's chip before its first tab and a folded group's tabs left
/// out: for the top strip, or the side column (`side`).
pub(super) fn tab_items(app: &App, cx: &Cx, side: bool) -> Vec<El<App>> {
    let mut out = Vec::new();
    for at in 0..app.shell.tabs.len() {
        if let Some(group) = app.shell.starts_group(at) {
            out.push(group_chip(app, cx, group, side));
        }
        if app.shell.tab_shown(at) {
            out.push(tab_button(app, cx, at, side));
        }
    }
    out
}

/// A group's chip before its first tab, in the group's colour: a press folds or unfolds its
/// tabs. While renamed it is a field.
fn group_chip(app: &App, cx: &Cx, group: &super::tabs::TabGroup, side: bool) -> El<App> {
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
            .label("Group name")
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
    let hidden = app
        .shell
        .tabs
        .iter()
        .enumerate()
        .filter(|(at, tab)| tab.group == Some(gid) && !app.shell.tab_shown(*at))
        .count();
    let state = if group.collapsed { "folded" } else { "open" };
    let mut chip = row()
        .key(key.as_str())
        .role(Role::Button)
        .label(format!("{}, {state}", group.name))
        .expanded(!group.collapsed)
        .focusable()
        .focus_ring(t.colors.focus_ring)
        .h(tk.chrome_h)
        .shrink(0.0)
        .pad_xy(space::SM, 0.0)
        .gap(space::XS)
        .radius(tk.radius.control)
        .align(Align::Center)
        .fill(ink.with_alpha(0.18))
        .hover_fill(ink.with_alpha(0.26))
        .tooltip(if group.collapsed {
            "Show the group's tabs"
        } else {
            "Fold the group's tabs"
        })
        .on_press(move |s: &mut App| s.shell.toggle_group(gid))
        .child({
            let name = text::label(t, group.name.as_str())
                .color(t.colors.text_strong)
                .max_lines(1)
                .min_w(0.0);
            if side {
                name.grow(1.0)
            } else {
                name.max_w(TAB_MAX_W / 2.0)
            }
        });
    if side {
        chip = chip.w_full();
    }
    if hidden > 0 {
        chip = chip.child(text::label(t, hidden.to_string()).color(t.colors.text_muted));
    }
    chip
}

/// React's `formatRelativeTime`.
pub(super) fn ago(at: u64, now: u64) -> String {
    let sec = now.saturating_sub(at) / 1000;
    match sec {
        0..5 => "just now".to_string(),
        5..60 => format!("{sec}s ago"),
        60..3600 => format!("{}m ago", sec / 60),
        3600..86400 => format!("{}h ago", sec / 3600),
        _ => format!("{}d ago", sec / 86400),
    }
}

fn note_row(cx: &Cx, i: usize, n: &Note, now: u64) -> El<App> {
    let t = cx.theme();
    let tk = Tokens::of(t);
    let (glyph, ink) = match n.tone {
        Tone::Success => (icons::verified_check(), t.colors.success),
        Tone::Warning => (icons::shield_warning(), t.colors.warning),
        Tone::Danger => (icons::shield_warning(), t.colors.danger),
        Tone::Neutral | Tone::Accent => (icons::info_circle(), t.colors.text_muted),
    };
    row()
        .key(format!("shell-notes-{i}"))
        .w_full()
        .gap(space::SM)
        .pad_xy(tk.inset, space::SM)
        .align(Align::Start)
        .child(icon(glyph).size(tk.icon).color(ink).el())
        .child(
            text::body(t, n.text.as_str())
                .color(if n.read {
                    t.colors.text_muted
                } else {
                    t.colors.text_strong
                })
                .grow(1.0)
                .min_w(0.0),
        )
        .child(text::caption(t, ago(n.at, now)).shrink(0.0))
}

/// The notifications popover (React's `NotificationCenter`).
fn notifications(app: &App, cx: &Cx) -> El<App> {
    let unread = app.shell.unread();
    let mut tools = Vec::new();
    if unread > 0 {
        let t = cx.theme();
        tools.push(
            text::caption(t, unread.to_string())
                .key("shell-notes-unread")
                .color(t.colors.on_accent)
                .pad_xy(space::XS, space::XXS)
                .radius(Tokens::of(t).radius.tag)
                .fill(t.colors.accent),
        );
        tools.push(
            ui::button(cx, "shell-notes-read", "Mark read", Kind::Ghost)
                .icon(icons::check())
                .on_press(|s: &mut App, _| {
                    for n in &mut s.shell.notes {
                        n.read = true;
                    }
                })
                .build(cx),
        );
    }
    if !app.shell.notes.is_empty() {
        tools.push(
            ui::button(cx, "shell-notes-clear", "Clear", Kind::Danger)
                .on_press(|s: &mut App, _| s.shell.notes.clear())
                .build(cx),
        );
    }
    tools.push(
        ui::chrome_button("shell-notes-close", "Close notifications", icons::close())
            .on_press(|s: &mut App, _| s.shell.bell.close())
            .build(cx),
    );
    let mut list = col()
        .key("shell-notes")
        .w_full()
        .max_h(360.0)
        .pad_xy(0.0, space::XS)
        .scroll_y();
    if app.shell.notes.is_empty() {
        list = list.child(
            ui::empty_state(cx, "shell-notes-empty", "No notifications yet", None, None)
                .pad_xy(space::MD, space::LG),
        );
    }
    let now = now_ms();
    for (i, n) in app.shell.notes.iter().enumerate() {
        list = list.child(note_row(cx, i, n, now));
    }
    col()
        .w(POPOVER_W)
        .child(ui::section_header(
            cx,
            "shell-notes-head",
            "Notifications",
            tools,
        ))
        .child(list)
}

/// The + popover: "Open tab or split", one row per pane with its split buttons.
fn add_menu(cx: &Cx) -> El<App> {
    let t = cx.theme();
    let tk = Tokens::of(t);
    let mut rows = col()
        .w(POPOVER_W)
        .max_h(440.0)
        .pad_xy(space::XS, space::XS)
        .gap(space::XXS)
        .scroll_y()
        .child(
            row()
                .w_full()
                .h(tk.control_h)
                .pad_xy(space::SM, 0.0)
                .gap(space::SM)
                .align(Align::Center)
                .child(text::caption(t, "Open tab or split").grow(1.0))
                .child(ui::key_hint(cx, ["⌘", "K"])),
        );
    for pane in Pane::ALL {
        let id = pane.id();
        let main = row()
            .key(format!("shell-add:open-{id}"))
            .role(Role::MenuItem)
            .label(format!("Open {} in a new tab", pane.title()))
            .focusable()
            .focus_ring(t.colors.focus_ring)
            .grow(1.0)
            .min_w(0.0)
            .h(tk.control_h)
            .pad_xy(space::SM, 0.0)
            .gap(space::SM)
            .radius(tk.radius.control)
            .align(Align::Center)
            .hover_fill(ui::color::hover(t))
            .on_press_with(move |s: &mut App, a| {
                s.shell.add_menu.close();
                s.open_in_new_tab(a, pane);
            })
            .child(
                icon(pane.icon())
                    .size(tk.icon)
                    .color(t.colors.text_muted)
                    .el(),
            )
            .child(
                text::body(t, pane.title())
                    .color(t.colors.text_strong)
                    .max_lines(1)
                    .grow(1.0)
                    .min_w(0.0),
            )
            .children(pane.shortcut().map(|s| ui::key_hint(cx, [s])));
        let split = |axis: Axis, glyph: Icon| {
            ui::chrome_button(
                &format!("shell-add:{}-{id}", axis.label()),
                &format!("Split {} {}", pane.title(), axis.label()),
                glyph,
            )
            .on_press(move |s: &mut App, a| {
                s.shell.add_menu.close();
                s.split(a, axis, pane);
            })
            .build(cx)
        };
        rows = rows.child(
            row()
                .w_full()
                .gap(space::XXS)
                .align(Align::Center)
                .child(main)
                .child(split(Axis::Right, icons::columns_2()))
                .child(split(Axis::Down, icons::rows_2())),
        );
    }
    rows
}

/// The proxy tool's menu: start or stop it, the CA certificate, and its settings.
fn proxy_items(app: &App) -> Vec<MenuOption<App>> {
    let toggle = if app.proxy_addr.is_some() {
        "Stop proxy"
    } else {
        "Start proxy"
    };
    vec![
        MenuOption::new(toggle)
            .icon(icons::radio())
            .disabled(app.proxy_busy)
            .on_press(|s: &mut App, _| s.toggle_proxy()),
        MenuOption::separator(),
        MenuOption::new("Copy CA certificate (PEM)")
            .icon(icons::copy())
            .on_press(|s: &mut App, _| s.copy_ca()),
        MenuOption::new("Show CA certificate in Finder")
            .icon(icons::folder_2())
            .on_press(|s: &mut App, _| s.reveal_ca()),
        MenuOption::new("Proxy listener settings")
            .icon(icons::settings())
            .on_press(|s: &mut App, a| {
                crate::panes::settings::open_section(s, a, crate::panes::settings::Section::Proxy)
            }),
    ]
}

/// The tab strip with its group chips, and + right after the last tab.
fn tab_strip(app: &App, cx: &Cx) -> El<App> {
    let t = cx.theme();
    let tk = Tokens::of(t);
    let mut strip = row()
        .key("shell-tabs")
        .role(Role::TabList)
        .label("Workspace tabs")
        .gap(space::XXS)
        .align(Align::Center);
    for item in tab_items(app, cx, false) {
        strip = strip.child(item);
    }
    let mut scroller = row()
        .key("shell-tab-scroll")
        .min_w(0.0)
        .shrink(1.0)
        .h_full()
        .align(Align::Center)
        .scroll_x()
        .hide_bar_x()
        // The window or the tabs changed size: the active tab stays in view.
        .on_scroll_with(|s: &mut App, a, st| {
            let size = (st.viewport.w, st.content.w);
            if s.shell.tab_strip != size {
                s.shell.tab_strip = size;
                if let Some(tab) = s.shell.active_tab() {
                    a.scroll_into_view(format!("shell-tab-{}", tab.id));
                }
            }
        })
        .child(strip);
    // A tab cut by an edge of the strip fades out there, so the cut reads as "more".
    if let Some(st) = cx.scroll("shell-tab-scroll") {
        let page = t.colors.page;
        let fade = |left: f32, angle: f32| {
            el().absolute()
                .left(left)
                .top(0.0)
                .w(TAB_FADE_W)
                .h(tk.bar_h)
                .linear_gradient(angle, [(0.0, page), (1.0, page.with_alpha(0.0))])
        };
        let max = st.content.w - st.viewport.w;
        if st.offset.x > 0.5 {
            scroller = scroller.child(fade(st.offset.x, 90.0));
        }
        if st.offset.x < max - 0.5 {
            scroller = scroller.child(fade(st.offset.x + st.viewport.w - TAB_FADE_W, 270.0));
        }
    }
    let add = Dropdown::custom(
        "shell-add",
        "Open tab or split",
        tool(cx, "shell-add", "Open tab or split", icons::add(), None),
    )
    .rows(add_menu(cx))
    .bind(&app.shell.add_menu, |s: &mut App| &mut s.shell.add_menu)
    .build(cx);
    row()
        .key("shell-strip")
        .min_w(0.0)
        .shrink(1.0)
        .h_full()
        .gap(space::XXS)
        .align(Align::Center)
        .child(scroller)
        .child(add)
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
        let label = format!("Intercept on, {held} held");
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
        Some(addr) => (format!("Proxy listening on {addr}"), Some(t.colors.success)),
        None => ("Proxy off".to_string(), None),
    };
    out = out.child(
        Dropdown::custom(
            "shell-proxy",
            proxy_label.as_str(),
            tool(cx, "shell-proxy", &proxy_label, icons::radio(), proxy_ink),
        )
        .items(proxy_items(app))
        .bind(&app.shell.ca_menu, |s: &mut App| &mut s.shell.ca_menu)
        .placement(Side::Bottom, Cross::End)
        .build(cx),
    );
    let mut browser = tool(
        cx,
        "shell-browser",
        "Open a browser through the proxy",
        icons::global(),
        None,
    );
    if !app.shell.opening_browser {
        browser = browser.on_press(|s: &mut App| s.open_browser());
    }
    out = out.child(browser).child(vsep(cx));
    out = out
        .child(
            tool(
                cx,
                "shell-find",
                "Find and replace (⌘F)",
                icons::magnifier(),
                None,
            )
            .on_press_with(super::find::toggle),
        )
        .child(
            tool(
                cx,
                "shell-search",
                "Command palette (/ or ⌘K)",
                icons::slash(),
                None,
            )
            .on_press(|s: &mut App| s.open_palette()),
        );
    let mut bell = tool(
        cx,
        "shell-bell",
        "Notifications",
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
        Dropdown::custom("shell-bell", "Notifications", bell)
            .rows(notifications(app, cx))
            .bind(&app.shell.bell, |s: &mut App| &mut s.shell.bell)
            .placement(Side::Bottom, Cross::End)
            .build(cx),
    )
    .child(
        tool(
            cx,
            "shell-settings",
            "Settings (⌘,)",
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
    let mut left = row()
        .key("shell-left")
        .h_full()
        .grow(1.0)
        .min_w(0.0)
        .gap(space::XXS)
        .align(Align::Center)
        .child(
            el().w(inset - space::MD - space::XXS)
                .h_full()
                .shrink(0.0)
                .titlebar(),
        )
        .child(menus::avatar(app, cx))
        .child(menus::workspace(app, cx))
        .child(el().w(space::XS).shrink(0.0))
        .child(vsep(cx))
        .child(el().w(space::XS).shrink(0.0));
    if app.shell.appearance.tabs == TabsPlace::Top {
        left = left.child(tab_strip(app, cx));
    } else {
        left = left.child(
            Dropdown::custom(
                "shell-add",
                "Open tab or split",
                tool(cx, "shell-add", "Open tab or split", icons::add(), None),
            )
            .rows(add_menu(cx))
            .bind(&app.shell.add_menu, |s: &mut App| &mut s.shell.add_menu)
            .build(cx),
        );
    }
    // `.tern-drag-spacer`: the bar's free room moves the window.
    left = left.child(el().grow(1.0).h_full().titlebar());
    row()
        .key("shell-topbar")
        .w_full()
        .h(tk.bar_h)
        .shrink(0.0)
        .pad_xy(space::MD, 0.0)
        .gap(space::SM)
        .align(Align::Center)
        .child(left)
        .child(tools(app, cx))
        .children(menus::about(app, cx))
}

#[cfg(test)]
mod tests {
    use super::ago;

    #[test]
    fn relative_times_read_as_react_writes_them() {
        assert_eq!(ago(10_000, 12_000), "just now");
        assert_eq!(ago(0, 42_000), "42s ago");
        assert_eq!(ago(0, 5 * 60_000), "5m ago");
        assert_eq!(ago(0, 3 * 3_600_000), "3h ago");
        assert_eq!(ago(0, 2 * 86_400_000), "2d ago");
    }
}
