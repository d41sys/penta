//! The avatar menu and the workspace switcher panel of the top bar, and the About dialog the
//! avatar menu opens.

use std::sync::LazyLock;

use weft::kit::{
    Avatar, ContextMenuModel, Dialog, Dropdown, DropdownModel, OptionHeading, OptionRow, Tone,
};
use weft::{Act, Align, Cx, El, OpenOptions, Role, col, el, icon, row};

use super::footer::fit_middle;
use super::{icons, palette};
use crate::App;
use crate::ui::{self, Tokens, space, text};

/// The avatar menu's and the workspace panel's width.
const MENU_W: f32 = 320.0;
/// The avatar in the top bar, and in the menu's header.
const AVATAR_SM: f32 = 20.0;
const AVATAR_LG: f32 = 32.0;
/// The workspace button's name never gets wider than this.
const NAME_MAX_W: f32 = 160.0;
/// The About dialog's width.
const ABOUT_W: f32 = 360.0;

/// What the top bar keeps between frames: its menus, the tab menu, the palette's scope and the
/// status bar's readings.
#[derive(Debug, Default)]
pub struct Chrome {
    pub(super) avatar: DropdownModel,
    pub(super) workspace: DropdownModel,
    pub(super) about: bool,
    /// The tab context menu, and the tab it is open for.
    pub(super) tab_menu: ContextMenuModel,
    pub(super) menu_tab: Option<u32>,
    /// A group whose name is being edited, and the draft.
    pub(super) renaming: Option<(u32, String)>,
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

/// The avatar and its menu (Tern's account menu): who and where, then Settings, Keyboard
/// shortcuts, About and Quit.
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
                .children((!me.machine.is_empty()).then(|| {
                    text::caption(t, me.machine.as_str())
                        .max_lines(1)
                        .min_w(0.0)
                        .tooltip(me.machine.as_str())
                })),
        );
    let rows = col()
        .w(MENU_W)
        .child(head)
        .child(ui::divider(t).margin_xy(0.0, space::XS))
        .child(
            menu_row(
                "shell-avatar-settings",
                "Settings…",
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
                "Keyboard shortcuts",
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
                "About Penta",
                icons::info_circle(),
                move |s, _| {
                    close(s);
                    s.shell.chrome.about = true;
                },
            )
            .build(cx),
        )
        .child(ui::divider(t).margin_xy(0.0, space::XS))
        .child(
            menu_row(
                "shell-avatar-quit",
                "Quit Penta",
                weft::Builtin::LogOut.icon(),
                move |s, a| {
                    close(s);
                    a.quit();
                },
            )
            .shortcut(["⌘", "Q"])
            .build(cx),
        );
    Dropdown::custom("shell-avatar", format!("Account: {}", me.name), trigger)
        .rows(rows)
        .bind(&app.shell.chrome.avatar, |s: &mut App| {
            &mut s.shell.chrome.avatar
        })
        .build(cx)
}

/// The workspace button (Tern's session button): its icon and name, and the panel under it of
/// the current workspace, the recent ones, Open folder and New workspace.
pub(super) fn workspace(app: &App, cx: &Cx) -> El<App> {
    let t = cx.theme();
    let tk = Tokens::of(t);
    let name = app.host.as_ref().map_or("No workspace", |h| h.name());
    let trigger = row()
        .h(tk.chrome_h)
        .shrink(0.0)
        .pad_xy(space::SM, 0.0)
        .gap(space::SM)
        .radius(tk.radius.control)
        .align(Align::Center)
        .hover_fill(ui::color::hover(t))
        .child(
            icon(weft::Builtin::Layers)
                .size(tk.icon)
                .color(t.colors.text_muted)
                .el(),
        )
        .child(
            text::label(t, name)
                .color(t.colors.text_body)
                .max_lines(1)
                .max_w(NAME_MAX_W)
                .min_w(0.0)
                .tooltip(name),
        );
    Dropdown::custom("shell-workspace", format!("Workspace: {name}"), trigger)
        .rows(workspace_panel(app, cx))
        .bind(&app.shell.chrome.workspace, |s: &mut App| {
            &mut s.shell.chrome.workspace
        })
        .build(cx)
}

fn workspace_panel(app: &App, cx: &Cx) -> El<App> {
    let t = cx.theme();
    let tk = Tokens::of(t);
    let close = |s: &mut App| s.shell.chrome.workspace.close();
    let path_w = MENU_W - 2.0 * space::SM - tk.chrome_h - space::MD;
    let (name, path, state, tone) = match (&app.host, &app.open_error) {
        (Some(h), _) => (
            h.name().to_string(),
            super::footer::shown_path(app, &h.folder),
            "Open",
            Tone::Success,
        ),
        (None, Some(err)) => (
            "No workspace".to_string(),
            err.clone(),
            "Error",
            Tone::Danger,
        ),
        (None, None) => (
            "No workspace".to_string(),
            "Open a folder or create a workspace.".to_string(),
            "Closed",
            Tone::Neutral,
        ),
    };
    let current = row()
        .key("shell-workspace-current")
        .w_full()
        .gap(space::MD)
        .pad_xy(space::SM, space::SM)
        .align(Align::Center)
        .child(
            el().size(tk.chrome_h, tk.chrome_h)
                .shrink(0.0)
                .radius(tk.radius.control)
                .fill(ui::color::hover(t))
                .center()
                .child(
                    icon(weft::Builtin::Layers)
                        .size(tk.icon)
                        .color(t.colors.text_body)
                        .el(),
                ),
        )
        .child(
            col()
                .grow(1.0)
                .min_w(0.0)
                .gap(space::XXS)
                .child(
                    row()
                        .w_full()
                        .gap(space::SM)
                        .align(Align::Center)
                        .child(
                            text::body_strong(t, name.as_str())
                                .max_lines(1)
                                .min_w(0.0)
                                .tooltip(name.as_str()),
                        )
                        .child(el().grow(1.0))
                        .child(ui::tag(cx, state, tone)),
                )
                .child(
                    text::caption(t, fit_middle(&path, tk.text.caption.size, path_w))
                        .max_lines(1)
                        .min_w(0.0)
                        .tooltip(path.as_str()),
                ),
        );
    let mut rows = col().w(MENU_W).child(current);
    let current_folder = app.host.as_ref().map(|h| h.folder.as_path());
    let recents: Vec<_> = app
        .shell
        .workspace_recent
        .iter()
        .filter(|e| current_folder.is_none_or(|c| c != e.path.as_path()))
        .take(6)
        .collect();
    if !recents.is_empty() {
        rows = rows
            .child(ui::divider(t).margin_xy(0.0, space::XS))
            .child(OptionHeading::new("Recent").lead_slot(true).build(cx));
        for (i, entry) in recents.into_iter().enumerate() {
            let folder = entry.path.clone();
            let path = super::footer::shown_path(app, &entry.path);
            rows = rows.child(
                menu_row(
                    &format!("shell-workspace-recent-{i}"),
                    &entry.name,
                    icons::folder_2(),
                    move |s, a| {
                        close(s);
                        s.switch_workspace(a, folder.clone());
                    },
                )
                .description(fit_middle(&path, tk.text.caption.size, path_w))
                .build(cx)
                .tooltip(path.as_str()),
            );
        }
    }
    rows.child(ui::divider(t).margin_xy(0.0, space::XS))
        .child(
            menu_row(
                "shell-workspace-open-folder",
                "Open folder…",
                icons::folder_2(),
                move |s, a| {
                    close(s);
                    a.open_panel(
                        "shell-workspace-pick",
                        OpenOptions::default()
                            .directories(true)
                            .title("Open workspace folder"),
                    );
                },
            )
            .build(cx),
        )
        .child(
            menu_row(
                "shell-workspace-new",
                "New workspace…",
                icons::add(),
                move |s, _| {
                    close(s);
                    s.open_workspace_gate();
                },
            )
            .build(cx),
        )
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
            format!("Version {}", env!("CARGO_PKG_VERSION")),
        ))
        .child(
            text::body(
                t,
                "An open web security workbench: proxy, history, repeater and the tools around them.",
            )
            .color(t.colors.text_muted)
            .w(ABOUT_W - 2.0 * t.spacing.s5),
        );
    Dialog::new("shell-about", "About Penta")
        .close_label("Close About")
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
