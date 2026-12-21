//! The avatar menu and the workspace switcher panel of the top bar, and the About dialog the
//! avatar menu opens.

use std::collections::HashMap;
use std::path::PathBuf;
use std::sync::LazyLock;

use weft::kit::{Avatar, ContextMenuModel, Dialog, DropdownModel, OptionHeading, OptionRow, Tone};
use weft::{Act, Align, Builtin, Cx, El, Role, col, icon, row};

use super::{icons, palette, workspace::WorkspaceKind};
use crate::App;
use crate::panes::{Group, Pane};
use ui::{self, FadeScroll, Tokens, space, text};

/// The avatar menu's width.
const MENU_W: f32 = 320.0;
/// The avatar in the top bar, and in the menu's header.
const AVATAR_SM: f32 = 20.0;
const AVATAR_LG: f32 = 32.0;
/// The workspace button's name never gets wider than this.
const NAME_MAX_W: f32 = 160.0;
/// What the account menu leaves of the window's height: the top bar, status bar and margins.
const AVATAR_KEEP: f32 = 96.0;
/// The About dialog's width.
const ABOUT_W: f32 = 360.0;

/// What the top bar keeps between frames: its menus, the tab menu, the palette's scope and the
/// status bar's readings.
#[derive(Debug, Default)]
pub struct Chrome {
    pub(super) avatar: DropdownModel,
    pub(super) about: bool,
    /// The + menu's filter.
    pub(super) add_filter: String,
    /// The group member each group last showed: what its + menu entry opens.
    pub(super) last_member: HashMap<Group, Pane>,
    /// The kind of workspace the Workspace dialog is about.
    pub(super) gate_kind: WorkspaceKind,
    /// The workspace being renamed in the palette, and the draft.
    pub(super) workspace_rename: Option<(PathBuf, String)>,
    /// How many tabs each listed workspace has saved, read when the palette opened.
    pub(super) tab_counts: Vec<(PathBuf, usize)>,
    /// The tab context menu, and the tab it is open for.
    pub(super) tab_menu: ContextMenuModel,
    pub(super) menu_tab: Option<u32>,
    /// A group whose name is being edited, and the draft.
    pub(super) renaming: Option<(u32, String)>,
    /// The pane context menu, and the pane it is open for.
    pub(super) pane_menu: ContextMenuModel,
    pub(super) menu_pane: Option<crate::panes::Block>,
    /// Where a tab held over the strip would land (`tab_drag`).
    pub(super) tab_slot: Option<super::tab_drag::Slot>,
    /// The island the pointer is on, which shows its grip.
    pub(super) grip_pane: Option<crate::panes::Block>,
    pub(super) scope: palette::Scope,
    pub(super) status: super::footer::Status,
}

/// Who is at the computer: the login name, its initials and the machine's name.
struct Me {
    name: String,
    initials: String,
    machine: String,
}

impl Me {
    fn new(name: String, machine: String) -> Me {
        Me {
            initials: initials(&name),
            name,
            machine,
        }
    }
}

static ME: LazyLock<Me> = LazyLock::new(|| {
    let name = std::env::var("USER")
        .or_else(|_| std::env::var("LOGNAME"))
        .unwrap_or_else(|_| "Penta".to_string());
    let machine = sysinfo::System::host_name().unwrap_or_default();
    Me::new(name, machine.trim_end_matches(".local").to_string())
});

/// Who a headless run (a script, a snapshot) shows: the same on every computer.
static HEADLESS_ME: LazyLock<Me> =
    LazyLock::new(|| Me::new("Penta User".to_string(), "This Mac".to_string()));

fn me(app: &App) -> &'static Me {
    if app.headless() { &HEADLESS_ME } else { &ME }
}

/// The first letters of the name's first two words ("jane.doe" → "JD"), or its first letter.
fn initials(name: &str) -> String {
    let words: Vec<&str> = name
        .split(|c: char| !c.is_alphanumeric())
        .filter(|w| !w.is_empty())
        .collect();
    let first = |w: &str| w.chars().find(|c| c.is_alphabetic());
    let mut out: String = words.iter().take(2).filter_map(|w| first(w)).collect();
    if out.is_empty() {
        out = name.chars().take(1).collect();
    }
    out.to_uppercase()
}

fn menu_row(
    key: &str,
    label: &str,
    glyph: weft::Icon,
    on_press: impl Fn(&mut App, &mut Act) + 'static,
) -> OptionRow<App> {
    OptionRow::new(key, label)
        .role(Role::MenuItem)
        .in_menu(true)
        .focusable(true)
        .icon(glyph)
        .on_press(on_press)
}

/// A block of the account menu that states a fact and takes no press: a quiet heading over
/// a line of words and a line under it.
fn fact(cx: &Cx, key: &str, heading: &str, glyph: weft::Icon, line: &str, note: &str) -> El<App> {
    let t = cx.theme();
    let tk = Tokens::of(t);
    col()
        .key(key)
        .w_full()
        .child(OptionHeading::new(heading).lead_slot(false).build(cx))
        .child(
            row()
                .w_full()
                .gap(space::MD)
                .pad_xy(space::SM, space::XS)
                .align(Align::Center)
                .child(icon(glyph).size(tk.icon).color(t.colors.text_muted).el())
                .child(
                    col()
                        .grow(1.0)
                        .min_w(0.0)
                        .child(text::body(t, line).max_lines(1).min_w(0.0).tooltip(line))
                        .child(text::caption(t, note).max_lines(1).min_w(0.0).tooltip(note)),
                ),
        )
}

/// The avatar and its account panel: who this is and that no account is linked yet, then
/// Settings, Keyboard shortcuts and About, the device and the local user, the workspace
/// actions and Quit.
pub(super) fn avatar(app: &App, cx: &Cx) -> El<App> {
    let t = cx.theme();
    let tk = Tokens::of(t);
    let me = me(app);
    let trigger = row()
        .h(tk.chrome_h)
        .w(tk.chrome_h)
        .shrink(0.0)
        .radius(tk.radius.control)
        .align(Align::Center)
        .justify(weft::Justify::Center)
        .hover_fill(ui::color::hover(t))
        .tooltip(me.name.as_str())
        .child(
            Avatar::new(me.name.as_str(), me.initials.as_str())
                .size(AVATAR_SM)
                .tone(Tone::Accent)
                .build(cx),
        );
    let close = |s: &mut App| s.shell.chrome.avatar.close();
    let head = row()
        .key("shell-avatar-head")
        .w_full()
        .gap(space::MD)
        .pad_xy(space::SM, space::SM)
        .align(Align::Center)
        .child(
            Avatar::new(me.name.as_str(), me.initials.as_str())
                .size(AVATAR_LG)
                .tone(Tone::Accent)
                .build(cx),
        )
        .child(
            col()
                .grow(1.0)
                .min_w(0.0)
                .gap(space::XXS)
                .child(
                    text::body_strong(t, me.name.as_str())
                        .max_lines(1)
                        .min_w(0.0)
                        .tooltip(me.name.as_str()),
                )
                .child(text::caption(t, cx.text("shell.menus.local_profile"))),
        );
    let status = match &app.proxy_addr {
        Some(addr) => cx.format("shell.menus.proxy_on", &[("addr", &addr)]),
        None => cx.text("shell.menus.proxy_off").to_string(),
    };
    let machine = if me.machine.is_empty() {
        cx.text("shell.menus.this_mac")
    } else {
        me.machine.as_str()
    };
    let rows = col()
        .w(MENU_W)
        .child(head)
        .child(
            menu_row(
                "shell-avatar-signin",
                cx.text("shell.menus.sign_in"),
                Builtin::LogIn.icon(),
                |_, _| {},
            )
            .description(cx.text("shell.menus.not_available_yet"))
            .disabled(true)
            .build(cx),
        )
        .child(ui::divider(t).margin_xy(0.0, space::XS))
        .child(
            menu_row(
                "shell-avatar-settings",
                cx.text("shell.menus.settings"),
                icons::settings(),
                move |s, a| {
                    close(s);
                    crate::panes::settings::open(s, a);
                },
            )
            .shortcut(["⌘", ","])
            .build(cx),
        )
        .child(
            menu_row(
                "shell-avatar-keys",
                cx.text("shell.menus.keyboard_shortcuts"),
                weft::Builtin::CommandKey.icon(),
                move |s, a| {
                    close(s);
                    crate::panes::settings::open_section(
                        s,
                        a,
                        crate::panes::settings::Section::Keyboard,
                    );
                },
            )
            .build(cx),
        )
        .child(
            menu_row(
                "shell-avatar-about",
                cx.text("shell.menus.about_penta"),
                icons::info_circle(),
                move |s, _| {
                    close(s);
                    s.shell.chrome.about = true;
                },
            )
            .build(cx),
        )
        .child(ui::divider(t).margin_xy(0.0, space::XS))
        .child(fact(
            cx,
            "shell-avatar-device",
            cx.text("shell.menus.device"),
            WorkspaceKind::Local.icon(),
            machine,
            &status,
        ))
        .child(fact(
            cx,
            "shell-avatar-user",
            cx.text("shell.menus.signed_in_as"),
            weft::Builtin::User.icon(),
            &me.name,
            &cx.format("shell.menus.local_user_on", &[("machine", &machine)]),
        ))
        .child(ui::divider(t).margin_xy(0.0, space::XS))
        .child(
            menu_row(
                "shell-avatar-new-workspace",
                cx.text("shell.menus.new_workspace"),
                icons::add(),
                move |s, _| {
                    close(s);
                    s.open_workspace_gate();
                },
            )
            .build(cx),
        )
        .child(
            menu_row(
                "shell-avatar-switch-workspace",
                cx.text("shell.menus.switch_workspace"),
                weft::Builtin::Layers.icon(),
                move |s, _| {
                    close(s);
                    s.open_workspaces();
                },
            )
            .shortcut(["⇧", "⌘", "O"])
            .build(cx),
        )
        .child(ui::divider(t).margin_xy(0.0, space::XS))
        .child(
            menu_row(
                "shell-avatar-quit",
                cx.text("shell.menus.quit_penta"),
                weft::Builtin::LogOut.icon(),
                move |s, a| {
                    close(s);
                    a.quit();
                },
            )
            .shortcut(["⌘", "Q"])
            .build(cx),
        );
    let (_, h) = cx.size();
    let rows = col()
        .max_h((h - AVATAR_KEEP).max(200.0))
        .fade_scroll_y(cx, "shell-avatar-menu", ui::Surface::Raised)
        .child(rows);
    ui::dropdown(
        cx,
        "shell-avatar",
        cx.format("shell.menus.account", &[("name", &me.name)]),
        trigger,
        app.shell.chrome.avatar.is_open(),
    )
    .rows(rows)
    .bind(&app.shell.chrome.avatar, |s: &mut App| {
        &mut s.shell.chrome.avatar
    })
    .build(cx)
}

/// The workspace button: its icon and the workspace's name. It opens the palette on its
/// Workspaces category.
pub(super) fn workspace(app: &App, cx: &Cx) -> El<App> {
    let t = cx.theme();
    let tk = Tokens::of(t);
    let name = workspace_title(app);
    row()
        .key("shell-workspace")
        .role(Role::Button)
        .label(cx.format("shell.menus.workspace", &[("name", &name)]))
        .focusable()
        .focus_ring(t.colors.focus_ring)
        .h(tk.chrome_h)
        .shrink(0.0)
        .pad_xy(space::SM, 0.0)
        .gap(space::SM)
        .radius(tk.radius.control)
        .align(Align::Center)
        .hover_fill(ui::color::hover(t))
        .on_press_with(|s: &mut App, _| s.open_workspaces())
        .child(
            icon(weft::Builtin::Layers)
                .size(tk.icon)
                .color(t.colors.text_muted)
                .el(),
        )
        .child(
            text::label(t, name.as_str())
                .color(t.colors.text_body)
                .max_lines(1)
                .max_w(NAME_MAX_W)
                .min_w(0.0)
                .tooltip(name.as_str()),
        )
}

/// The open workspace's name as the person knows it: their own name for it, else its
/// manifest's.
pub(super) fn workspace_title(app: &App) -> String {
    let Some(host) = &app.host else {
        return app.text("shell.menus.no_workspace").to_string();
    };
    super::palette::recent_of(app, &host.folder)
        .map_or_else(|| host.name().to_string(), |e| e.title().to_string())
}

/// The About dialog: the app's name and version.
pub(super) fn about(app: &App, cx: &Cx) -> Vec<El<App>> {
    if !app.shell.chrome.about {
        return Vec::new();
    }
    let t = cx.theme();
    let body = col()
        .key("shell-about-body")
        .w(ABOUT_W - 2.0 * t.spacing.s5)
        .gap(space::XS)
        .child(text::body(
            t,
            cx.format(
                "shell.menus.version",
                &[("env", &(env!("CARGO_PKG_VERSION")))],
            ),
        ))
        .child(
            text::body(t, cx.text("shell.menus.open_web_security_workbench_proxy"))
                .color(t.colors.text_muted)
                .w(ABOUT_W - 2.0 * t.spacing.s5),
        );
    Dialog::new("shell-about", cx.text("shell.menus.about_penta"))
        .close_label(cx.text("shell.menus.close_about"))
        .size(ABOUT_W)
        .on_dismiss(|s: &mut App, _| s.shell.chrome.about = false)
        .child(body)
        .build(cx)
        .into_iter()
        .collect()
}

#[cfg(test)]
mod tests {
    use super::initials;

    #[test]
    fn initials_take_the_first_letters_of_two_words() {
        assert_eq!(initials("jane.doe"), "JD");
        assert_eq!(initials("Jane Q Doe"), "JQ");
        assert_eq!(initials("d41sy"), "D");
        assert_eq!(initials("42"), "4");
    }
}
