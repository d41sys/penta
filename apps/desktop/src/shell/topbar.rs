//! The top bar (React's `.tern-tabbar`): the workspace badge, the tabs, the + popover, and the
//! tools on the right: split, palette, held intercepts, the proxy, the testing browser, the CA
//! certificate, notifications and the theme.

use weft::kit::{Banner, Dialog, Dropdown, MenuOption, Tone};
use weft::{
    Act, Align, Color, Cross, Cx, Edges, El, Icon, Justify, OpenOptions, Role, Side, col, el, icon,
    row,
};

use super::appearance::TabsPlace;
use super::{Axis, Note, icons, now_ms};
use crate::App;
use crate::panes::Pane;
use crate::ui::{self, Item, Kind, Tokens, space, text};

/// `.tern-tab` max width.
const TAB_MAX_W: f32 = 220.0;
/// The least room the tabs keep before the tools fold into "More".
const TABS_MIN_W: f32 = 240.0;
/// The popovers' width.
const POPOVER_W: f32 = 320.0;
/// The fade over a tab the strip's edge cuts.
const TAB_FADE_W: f32 = space::XL;

/// `.tern-tool-icon`: a chrome control of an icon and words after it, in `ink` (`.live`
/// green, `.warn` amber). `words` are mono when they are data (an address, a count).
fn tool(
    cx: &Cx,
    key: &str,
    label: &str,
    glyph: Icon,
    words: Option<(String, bool)>,
    ink: Option<Color>,
) -> El<App> {
    let t = cx.theme();
    let tk = Tokens::of(t);
    let ink = ink.unwrap_or(t.colors.text_muted);
    let pad = (tk.chrome_h - tk.icon) / 2.0;
    let mut b = row()
        .key(key)
        .role(Role::Button)
        .label(label)
        .focusable()
        .focus_ring(t.colors.focus_ring)
        .h(tk.chrome_h)
        .min_w(tk.chrome_h)
        .pad_xy(pad, 0.0)
        .gap(space::XS)
        .radius(tk.radius.control)
        .align(Align::Center)
        .justify(Justify::Center)
        .hover_fill(ui::color::hover(t))
        .pressed_fill(ui::color::pressed(t))
        .child(icon(glyph).size(tk.icon).color(ink).el());
    if let Some((words, mono)) = words {
        let w = if mono {
            text::data(t, words)
        } else {
            text::label(t, words)
        };
        b = b.child(w.color(ink));
    }
    b
}

/// How wide a [`tool`] with these words is.
fn tool_w(cx: &Cx, words: Option<&str>) -> f32 {
    let tk = Tokens::of(cx.theme());
    match words {
        None => tk.chrome_h,
        Some(w) => tk.chrome_h + space::XS + ui::text_w(tk.text.label.size, w),
    }
}

fn vsep(cx: &Cx) -> El<App> {
    el().w(1.0)
        .h(space::LG)
        .shrink(0.0)
        .fill(ui::color::hairline(cx.theme()))
}

/// One tab: its title, and a close button when there is more than one tab (on the active tab,
/// or while the pointer is on it). `side` lays it out for the side column.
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
    let mut b = row()
        .key(key.as_str())
        .role(Role::Tab)
        .label(title.as_str())
        .selected(active)
        .focusable()
        .focus_ring(t.colors.focus_ring)
        .h(tk.chrome_h)
        .shrink(0.0)
        .pad_edges(Edges {
            top: 0.0,
            right: if closable { space::XS } else { space::MD },
            bottom: 0.0,
            left: space::MD,
        })
        .gap(if closable { space::SM } else { space::XS })
        .radius(tk.radius.control)
        .align(Align::Center)
        .hover_fill(ui::color::hover(t))
        .on_press_with(move |s: &mut App, a| s.select_tab(a, at))
        .child(
            text::label(t, title.as_str())
                .color(if active {
                    t.colors.text_strong
                } else {
                    t.colors.text_muted
                })
                .tooltip(title.as_str())
                .grow(if side { 1.0 } else { 0.0 })
                .min_w(0.0),
        );
    b = if side { b.w_full() } else { b.max_w(TAB_MAX_W) };
    if active {
        b = b.fill(ui::color::selection(t));
    }
    if closable {
        let close_sz = tk.chrome_h - 2.0 * space::XS;
        let mut close = ui::pill_close_button(
            cx,
            &format!("{key}-close"),
            &format!("Close tab {title}"),
            close_sz,
            icons::close(),
        )
        .on_press_with(move |s: &mut App, a| s.close_tab(a, at));
        if !active {
            close = close.show_on_hover();
        }
        b = b.child(close);
    }
    b
}

/// React's `formatRelativeTime`.
fn ago(at: u64, now: u64) -> String {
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

/// The pane picker of a top-bar split button.
fn split_items(axis: Axis) -> Vec<MenuOption<App>> {
    Pane::ALL
        .into_iter()
        .map(|pane| {
            MenuOption::new(pane.title())
                .icon(pane.icon())
                .on_press(move |s: &mut App, a| s.split(a, axis, pane))
        })
        .collect()
}

fn ca_items() -> Vec<MenuOption<App>> {
    vec![
        MenuOption::new("Copy CA certificate (PEM)")
            .icon(icons::copy())
            .on_press(|s: &mut App, _| s.copy_ca()),
        MenuOption::new("Show CA certificate in Finder")
            .icon(icons::folder_2())
            .on_press(|s: &mut App, _| s.reveal_ca()),
        MenuOption::new("Proxy listener settings")
            .icon(icons::settings())
            .on_press(|s: &mut App, a| {
                crate::panes::settings::open_page(s, a, crate::panes::settings::Page::Proxy)
            }),
    ]
}

fn split_button(app: &App, cx: &Cx, axis: Axis) -> Item {
    let (key, glyph, model) = match axis {
        Axis::Right => (
            "shell-split-right",
            icons::columns_2(),
            &app.shell.split_right_menu,
        ),
        Axis::Down => (
            "shell-split-down",
            icons::rows_2(),
            &app.shell.split_down_menu,
        ),
    };
    let label = format!("Split {}", axis.label());
    let el = Dropdown::custom(
        key,
        label.as_str(),
        tool(cx, key, &label, glyph.clone(), None, None).tooltip(label.as_str()),
    )
    .items(split_items(axis))
    .open(model.is_open())
    .on_open(move |s: &mut App, open| match axis {
        Axis::Right => s.shell.split_right_menu.set_open(open),
        Axis::Down => s.shell.split_down_menu.set_open(open),
    })
    .placement(Side::Bottom, Cross::End)
    .build(cx);
    let priority = match axis {
        Axis::Down => 1,
        Axis::Right => 2,
    };
    Item::new(el, tool_w(cx, None)).fold(
        priority,
        MenuOption::new(label)
            .icon(glyph)
            .submenu(split_items(axis)),
    )
}

/// The left side's least width: the window controls' room, the workspace badge, the tabs at
/// their least, and +.
fn left_min_w(app: &App, cx: &Cx, inset: f32, name: &str) -> f32 {
    let tk = Tokens::of(cx.theme());
    let badge = tk.chrome_h + space::SM + ui::text_w(tk.text.label.size, name);
    let tabs: f32 = app
        .shell
        .tabs
        .iter()
        .map(|tab| {
            (2.0 * space::MD + ui::text_w(tk.text.label.size, &tab.title()) + tk.icon)
                .min(TAB_MAX_W)
                + space::XXS
        })
        .sum();
    let tabs = if app.shell.appearance.tabs == TabsPlace::Top {
        tabs.min(TABS_MIN_W) + 1.0 + 2.0 * space::SM
    } else {
        0.0
    };
    (inset - space::MD) + badge + tabs + tk.chrome_h + 3.0 * space::SM
}

pub fn top_bar(app: &App, cx: &Cx) -> El<App> {
    let t = cx.theme();
    let tk = Tokens::of(t);
    let inset = cx.titlebar_inset().leading.max(80.0);

    // Left: the workspace badge, the tabs, +.
    let name = app.host.as_ref().map_or("Penta", |h| h.name());
    let badge = row()
        .h(tk.chrome_h)
        .pad_xy(space::SM, 0.0)
        .gap(space::SM)
        .radius(tk.radius.control)
        .align(Align::Center)
        .hover_fill(ui::color::hover(t))
        .child(
            icon(icons::home_2())
                .size(tk.icon)
                .color(t.colors.text_muted)
                .el(),
        )
        .child(text::label(t, name).color(t.colors.text_body).tooltip(name));
    let badge = Dropdown::custom("shell-workspace", format!("Workspace: {name}"), badge)
        .rows(workspace_menu(cx))
        .open(app.shell.workspace_menu.is_open())
        .on_open(|s: &mut App, open| s.shell.workspace_menu.set_open(open))
        .build(cx);

    let mut left = row()
        .key("shell-left")
        .h_full()
        .grow(1.0)
        .min_w(0.0)
        .gap(space::SM)
        .align(Align::Center)
        .child(
            el().w(inset - space::MD - space::SM)
                .h_full()
                .shrink(0.0)
                .titlebar(),
        )
        .child(badge);
    if app.shell.appearance.tabs == TabsPlace::Top {
        let mut strip = row()
            .key("shell-tabs")
            .role(Role::TabList)
            .label("Workspace tabs")
            .pad_xy(space::XXS, 0.0)
            .gap(space::XXS)
            .align(Align::Center);
        for at in 0..app.shell.tabs.len() {
            strip = strip.child(tab_button(app, cx, at, false));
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
        left = left.child(vsep(cx)).child(scroller);
    }
    let add = Dropdown::custom(
        "shell-add",
        "Open tab or split block",
        tool(
            cx,
            "shell-add",
            "Open tab or split block",
            icons::add(),
            None,
            None,
        )
        .tooltip("Open tab or split block"),
    )
    .rows(add_menu(cx))
    .open(app.shell.add_menu.is_open())
    .on_open(|s: &mut App, open| s.shell.add_menu.set_open(open))
    .build(cx);
    left = left
        .child(add)
        // `.tern-drag-spacer`: the bar's free room moves the window.
        .child(el().grow(1.0).h_full().titlebar());

    // Right: the tools, the least needed first into "More" when the window is narrow.
    let room = cx.size().0 - 2.0 * space::MD - space::SM - left_min_w(app, cx, inset, name);
    let mut tools = ui::toolbar("shell-tools", room)
        .chrome()
        .end(split_button(app, cx, Axis::Right))
        .end(split_button(app, cx, Axis::Down))
        .end(Item::new(
            tool(
                cx,
                "shell-search",
                "Open command palette",
                icons::magnifier(),
                None,
                None,
            )
            .tooltip("Command palette (⌘K)")
            .on_press(|s: &mut App| s.palette.open()),
            tool_w(cx, None),
        ))
        .end(Item::new(vsep(cx), 1.0));
    let held = app.intercept.held;
    if app.intercept.settings.enabled || held > 0 {
        let label = format!("Intercept on, {held} held");
        let count = held.to_string();
        tools = tools.end(Item::new(
            tool(
                cx,
                "shell-held",
                &label,
                icons::shield_warning(),
                Some((count.clone(), true)),
                Some(t.colors.warning),
            )
            .fill(t.colors.warning.with_alpha(0.14))
            .tooltip(format!("Intercept is holding traffic ({held} held)"))
            .on_press_with(|s: &mut App, a| s.open_pane(a, Pane::Intercept)),
            tool_w(cx, Some(&count)),
        ));
    }
    let (proxy_label, proxy_tip, proxy_words, proxy_ink) = match &app.proxy_addr {
        Some(addr) => (
            format!("Proxy listening on {addr}. Stop it"),
            format!("Proxy listening on {addr}. Click to stop"),
            (addr.clone(), true),
            Some(t.colors.success),
        ),
        None => (
            "Proxy off. Start it".to_string(),
            "Start the proxy".to_string(),
            ("Proxy off".to_string(), false),
            None,
        ),
    };
    let proxy_w = tool_w(cx, Some(&proxy_words.0));
    tools = tools.end(Item::new(
        tool(
            cx,
            "shell-proxy",
            &proxy_label,
            icons::radio(),
            Some(proxy_words),
            proxy_ink,
        )
        .tooltip(proxy_tip)
        .on_press(|s: &mut App| s.toggle_proxy()),
        proxy_w,
    ));
    let mut browser = tool(
        cx,
        "shell-browser",
        "Open browser",
        icons::global(),
        Some(("Open browser".to_string(), false)),
        None,
    )
    .tooltip("Open a browser that goes through the proxy and trusts its certificate");
    if !app.shell.opening_browser {
        browser = browser.on_press(|s: &mut App| s.open_browser());
    }
    tools = tools.end(
        Item::new(browser, tool_w(cx, Some("Open browser"))).fold(
            4,
            MenuOption::new("Open browser")
                .icon(icons::global())
                .disabled(app.shell.opening_browser)
                .on_press(|s: &mut App, _| s.open_browser()),
        ),
    );
    let ca = Dropdown::custom(
        "shell-ca",
        "CA certificate",
        tool(
            cx,
            "shell-ca",
            "CA certificate",
            icons::diploma(),
            Some(("CA certificate".to_string(), false)),
            None,
        )
        .tooltip("The proxy's CA certificate, for browsers Penta did not open"),
    )
    .items(ca_items())
    .open(app.shell.ca_menu.is_open())
    .on_open(|s: &mut App, open| s.shell.ca_menu.set_open(open))
    .placement(Side::Bottom, Cross::End)
    .build(cx);
    tools = tools.end(
        Item::new(ca, tool_w(cx, Some("CA certificate"))).fold(
            3,
            MenuOption::new("CA certificate")
                .icon(icons::diploma())
                .submenu(ca_items()),
        ),
    );
    let mut bell = tool(
        cx,
        "shell-bell",
        "Notifications",
        icons::bell(),
        None,
        app.shell.bell.is_open().then_some(t.colors.text_strong),
    )
    .tooltip("Notifications");
    if app.shell.unread() > 0 {
        let dot = space::SM - space::XXS;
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
    tools = tools.end(Item::new(
        Dropdown::custom("shell-bell", "Notifications", bell)
            .rows(notifications(app, cx))
            .open(app.shell.bell.is_open())
            .on_open(|s: &mut App, open| s.shell.bell.set_open(open))
            .placement(Side::Bottom, Cross::End)
            .build(cx),
        tool_w(cx, None),
    ));
    let dark = cx.is_dark();
    let (theme_label, theme_icon) = if dark {
        ("Switch to light theme", icons::sun_2())
    } else {
        ("Switch to dark theme", icons::moon())
    };
    tools = tools.end(Item::new(
        tool(cx, "shell-theme", theme_label, theme_icon, None, None)
            .tooltip(theme_label)
            .on_press_with(move |s: &mut App, a: &mut Act| {
                s.toggle_theme(a, dark);
            }),
        tool_w(cx, None),
    ));

    row()
        .key("shell-topbar")
        .w_full()
        .h(tk.bar_h)
        .shrink(0.0)
        .pad_xy(space::MD, 0.0)
        .gap(space::SM)
        .align(Align::Center)
        .child(left)
        .child(tools.build(app, cx))
}

/// The workspace menu popover (`shell-workspace`): switcher + settings items with stable keys.
fn workspace_menu(cx: &Cx) -> El<App> {
    let t = cx.theme();
    let tk = Tokens::of(t);
    let item = |key: &str,
                label: &str,
                glyph: Icon,
                hint: Option<&str>,
                on_press: fn(&mut App, &mut Act)| {
        row()
            .key(key)
            .role(Role::MenuItem)
            .label(label)
            .focusable()
            .focus_ring(t.colors.focus_ring)
            .w_full()
            .h(tk.control_h)
            .pad_xy(space::SM, 0.0)
            .gap(space::SM)
            .radius(tk.radius.control)
            .align(Align::Center)
            .hover_fill(ui::color::hover(t))
            .on_press_with(move |s: &mut App, a| {
                s.shell.workspace_menu.close();
                on_press(s, a);
            })
            .child(icon(glyph).size(tk.icon).color(t.colors.text_muted).el())
            .child(
                text::body(t, label)
                    .color(t.colors.text_strong)
                    .max_lines(1)
                    .tooltip(label)
                    .min_w(0.0),
            )
            .child(el().grow(1.0))
            .children(hint.map(|h| ui::key_hint(cx, [h])))
    };
    col()
        .w(POPOVER_W)
        .pad_xy(space::XS, space::XS)
        .gap(space::XXS)
        .child(item(
            "shell-workspace-switcher",
            "Switch or Create Workspace…",
            icons::folder_2(),
            None,
            |s, _| s.open_workspace_gate(),
        ))
        .child(item(
            "shell-workspace-settings",
            "Workspace & Scope Settings",
            icons::settings(),
            Some("⌘,"),
            |s, a| {
                crate::panes::settings::open_page(s, a, crate::panes::settings::Page::Target);
            },
        ))
}

/// The Workspace Gate / Switcher modal overlay (`Dialog`), rendered only while
/// `app.shell.workspace_gate_open` is true.
pub fn workspace_gate(app: &App, cx: &Cx) -> Vec<El<App>> {
    if !app.shell.workspace_gate_open {
        return Vec::new();
    }
    let t = cx.theme();
    let tk = Tokens::of(t);
    let current_name = app.host.as_ref().map_or("No workspace open", |h| h.name());
    let current_folder = app.host.as_ref().map(|h| h.folder.as_path());
    let current_path_str = match (current_folder, &app.open_error) {
        (Some(folder), _) => folder.display().to_string(),
        (None, Some(err)) => err.clone(),
        (None, None) => "Choose a folder or create a new workspace below.".to_string(),
    };

    let current_card = row()
        .key("shell-workspace-current")
        .w_full()
        .gap(space::SM)
        .align(Align::Center)
        .child(
            icon(icons::home_2())
                .size(tk.icon)
                .color(t.colors.accent)
                .el(),
        )
        .child(
            col()
                .grow(1.0)
                .min_w(0.0)
                .gap(space::XXS)
                .child(
                    text::body_strong(t, current_name)
                        .max_lines(1)
                        .min_w(0.0)
                        .tooltip(current_name),
                )
                .child(
                    text::caption(t, current_path_str.as_str())
                        .color(if app.host.is_some() {
                            t.colors.text_muted
                        } else {
                            t.colors.danger
                        })
                        .max_lines(1)
                        .min_w(0.0)
                        .tooltip(current_path_str.as_str()),
                ),
        )
        .child(
            ui::button(
                cx,
                "shell-workspace-open-folder",
                "Open Folder…",
                Kind::Quiet,
            )
            .icon(icons::folder_2())
            .on_press(|_: &mut App, act| {
                act.open_panel(
                    "shell-workspace-pick",
                    OpenOptions::default()
                        .directories(true)
                        .title("Open Workspace Folder"),
                );
            })
            .build(cx),
        )
        .child(
            ui::button(cx, "shell-workspace-continue", "Continue", Kind::Primary)
                .disabled(app.host.is_none())
                .on_press(|s: &mut App, _| s.close_workspace_gate())
                .build(cx),
        );

    let mut recent_list = col()
        .key("shell-workspace-recent-list")
        .w_full()
        .max_h(180.0)
        .gap(space::XS)
        .scroll_y();
    if app.shell.workspace_recent.is_empty() {
        recent_list = recent_list.child(
            text::body(t, "No recent workspaces recorded yet.")
                .key("shell-workspace-recent-empty")
                .color(t.colors.text_muted),
        );
    } else {
        for (idx, entry) in app.shell.workspace_recent.iter().enumerate() {
            let is_current = current_folder.is_some_and(|c| c == entry.path.as_path());
            let path_display = entry.path.display().to_string();
            let open_path = entry.path.clone();
            let forget_path = entry.path.clone();
            let mut title_row = row().gap(space::XS).align(Align::Center).child(
                text::body_strong(t, entry.name.as_str())
                    .max_lines(1)
                    .min_w(0.0)
                    .tooltip(entry.name.as_str()),
            );
            if is_current {
                title_row = title_row.child(ui::tag(cx, "Current", Tone::Accent));
            }
            recent_list = recent_list.child(
                row()
                    .key(format!("shell-workspace-recent-{idx}"))
                    .w_full()
                    .gap(space::SM)
                    .align(Align::Center)
                    .child(
                        col()
                            .grow(1.0)
                            .min_w(0.0)
                            .gap(space::XXS)
                            .child(title_row)
                            .child(
                                text::caption(t, path_display.as_str())
                                    .max_lines(1)
                                    .min_w(0.0)
                                    .tooltip(path_display.as_str()),
                            ),
                    )
                    .child(
                        ui::button(
                            cx,
                            &format!("shell-workspace-recent-open-{idx}"),
                            "Open",
                            Kind::Quiet,
                        )
                        .disabled(is_current)
                        .on_press(move |s: &mut App, act| {
                            s.switch_workspace(act, open_path.clone())
                        })
                        .build(cx),
                    )
                    .child(
                        ui::icon_button(
                            cx,
                            &format!("shell-workspace-recent-forget-{idx}"),
                            &format!("Forget {}", entry.name),
                            icons::close(),
                        )
                        .on_press(move |s: &mut App, _| s.forget_recent_workspace(&forget_path))
                        .build(cx),
                    ),
            );
        }
    }

    let can_create = !app.shell.workspace_create_path.trim().is_empty()
        && !app.shell.workspace_create_name.trim().is_empty();
    let create_form = col()
        .key("shell-workspace-create")
        .w_full()
        .gap(space::SM)
        .child(text::caption(t, "Create new workspace"))
        .child(
            row()
                .w_full()
                .gap(space::SM)
                .align(Align::Center)
                .child(
                    ui::field(
                        cx,
                        "shell-workspace-create-path",
                        "Workspace directory path",
                        app.shell.workspace_create_path.clone(),
                    )
                    .placeholder("/path/to/new-workspace")
                    .on_change(|s: &mut App, _, v| {
                        s.shell.workspace_create_path = v;
                        s.shell.workspace_gate_error = None;
                    })
                    .build(cx)
                    .grow(1.0)
                    .min_w(0.0),
                )
                .child(
                    ui::button(cx, "shell-workspace-create-browse", "Browse…", Kind::Quiet)
                        .icon(icons::folder_2())
                        .on_press(|_: &mut App, act| {
                            act.open_panel(
                                "shell-workspace-create-dir",
                                OpenOptions::default()
                                    .directories(true)
                                    .title("Choose Empty Folder for New Workspace"),
                            );
                        })
                        .build(cx),
                ),
        )
        .child(
            row()
                .w_full()
                .gap(space::SM)
                .align(Align::Center)
                .child(
                    ui::field(
                        cx,
                        "shell-workspace-create-name",
                        "Workspace name",
                        app.shell.workspace_create_name.clone(),
                    )
                    .placeholder("Client Engagement")
                    .on_change(|s: &mut App, _, v| {
                        s.shell.workspace_create_name = v;
                        s.shell.workspace_gate_error = None;
                    })
                    .on_submit(|s: &mut App, act| s.create_and_open_workspace(act))
                    .build(cx)
                    .grow(1.0)
                    .min_w(0.0),
                )
                .child(
                    ui::button(
                        cx,
                        "shell-workspace-create-submit",
                        "Create & Open",
                        Kind::Quiet,
                    )
                    .icon(icons::add())
                    .disabled(!can_create)
                    .on_press(|s: &mut App, act| s.create_and_open_workspace(act))
                    .build(cx),
                ),
        );

    let mut dialog = Dialog::new("shell-workspace-gate", "Workspace")
        .description(
            "Switch to a recent workspace, open any folder, or create a new workspace directory.",
        )
        .close_label("Close workspace switcher")
        .size(560.0)
        .on_dismiss(|s: &mut App, _| s.close_workspace_gate());

    if let Some(err) = &app.shell.workspace_gate_error {
        dialog = dialog
            .child(Banner::new("shell-workspace-gate-error", Tone::Danger, err.as_str()).build(cx));
    }

    dialog = dialog
        .child(
            col()
                .w_full()
                .gap(space::XS)
                .child(text::caption(t, "Current workspace"))
                .child(current_card),
        )
        .child(
            col()
                .w_full()
                .gap(space::XS)
                .child(text::caption(t, "Recent workspaces"))
                .child(recent_list),
        )
        .child(ui::divider(t))
        .child(create_form);

    dialog.build(cx).into_iter().collect()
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
