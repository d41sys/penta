//! The system menu bar (macOS and Windows): Penta, File, Edit, View, Tools, Window and Help.
//!
//! An item with a shortcut runs that shortcut's action, the others run what their command
//! palette row runs; both are refused while a dialog covers the panes, and an item that could
//! do nothing is disabled. The menu takes its chords before the window sees them, so a chord
//! the window must have (one rebound away in Settings, or a terminal's Ctrl chords off macOS)
//! is left off the item.

use weft::{Command, Menu, MenuBar, MenuEntry, Standard};

use super::palette::{self, Run};
use crate::App;
use crate::panes::Pane;
use crate::panes::settings::Section;
use ::workspace::{Axis, Dir, Edge};

/// What a menu item runs.
#[derive(Clone)]
enum Does {
    /// The action of the shortcut with this id.
    Key(String),
    /// What the command palette's row runs.
    Row(Run),
}

/// The menu bar of `app` as it is now.
pub fn menu_bar(app: &App) -> MenuBar<App> {
    let b = Builder::new(app);
    MenuBar::new("Penta")
        .menu(b.app_menu())
        .menu(b.file())
        .menu(b.edit())
        .menu(b.view())
        .menu(b.tools())
        .menu(b.window())
        .menu(b.help())
}

struct Builder<'a> {
    app: &'a App,
    /// Whether a dialog covers the panes.
    covered: bool,
    /// The focused pane of the open tab.
    focus: Option<Pane>,
    /// Off macOS a focused terminal keeps every chord: Ctrl is its own.
    terminal_keys: bool,
}

impl<'a> Builder<'a> {
    fn new(app: &'a App) -> Builder<'a> {
        let focus = app.shell.active_tab().map(|t| t.focus.kind);
        Builder {
            app,
            covered: palette::covered(app),
            focus,
            terminal_keys: !cfg!(target_os = "macos") && focus == Some(Pane::Terminal),
        }
    }

    fn text(&self, key: &str) -> String {
        self.app.text(key)
    }

    /// An item titled `title`, enabled when `on` and nothing covers what it acts on.
    fn item(&self, title: String, does: Does, on: bool) -> Command<App> {
        let over = matches!(&does, Does::Key(id) if palette::OVER_DIALOGS.contains(&id.as_str()));
        let mut item = Command::new(title).enabled(on && (over || !self.covered));
        if let Does::Key(id) = &does
            && !self.terminal_keys
            && palette::chord_still_bound(self.app, id)
        {
            item = item.shortcut(id.clone());
        }
        let dark = self.app.shell.chrome.dark.get();
        item.action(move |s: &mut App, a| match &does {
            Does::Key(id) => {
                palette::run_command_by_id(s, a, id);
            }
            Does::Row(run) => {
                if !palette::covered(s) {
                    s.run_entry(a, run.clone(), dark);
                }
            }
        })
    }

    fn key(&self, title: impl Into<String>, id: &str, on: bool) -> Command<App> {
        self.item(title.into(), Does::Key(id.to_string()), on)
    }

    fn row(&self, title: impl Into<String>, run: Run, on: bool) -> Command<App> {
        self.item(title.into(), Does::Row(run), on)
    }

    fn app_menu(&self) -> Menu<App> {
        let about = self.row(self.text("shell.menus.about_penta"), Run::About, true);
        Menu::new("Penta")
            .command(about)
            .separator()
            .command(self.key(self.text("shell.menus.settings"), "shell-settings", true))
            .separator()
            .standard(Standard::Services)
            .separator()
            .standard(Standard::Hide)
            .standard(Standard::HideOthers)
            .standard(Standard::ShowAll)
            .separator()
            .command(self.key(self.text("shell.menus.quit_penta"), "shell-quit", true))
    }

    fn file(&self) -> Menu<App> {
        let open = self.focus.is_some();
        Menu::new(self.text("menu.file"))
            .command(self.row(
                self.text("shell.palette.new_workspace"),
                Run::NewWorkspace,
                true,
            ))
            .command(self.key(
                self.text("shell.menus.switch_workspace"),
                "shell-workspaces",
                true,
            ))
            .command(self.row(
                self.text("shell.palette.open_folder"),
                Run::OpenFolder,
                true,
            ))
            .separator()
            .command(self.row(self.text("shell.palette.new_note"), Run::NewNote, true))
            .separator()
            .command(self.key(
                self.text("shell.palette.close_pane"),
                "shell-close-pane",
                open,
            ))
            .command(self.key(
                self.text("shell.palette.reopen_closed_tab"),
                "shell-reopen-tab",
                !self.app.shell.closed_tabs.is_empty(),
            ))
    }

    /// The system's editing items. Where the focused pane binds a chord of them itself
    /// (History selects every row), the item is left off so the window gets the chord.
    fn edit(&self) -> Menu<App> {
        let mut menu = Menu::new(self.text("menu.edit"));
        if !self.terminal_keys {
            menu = menu
                .standard(Standard::Undo)
                .standard(Standard::Redo)
                .separator()
                .standard(Standard::Cut)
                .standard(Standard::Copy)
                .standard(Standard::Paste);
            if self.focus != Some(Pane::History) {
                menu = menu.standard(Standard::SelectAll);
            }
            menu = menu.separator();
        }
        menu.command(self.key(
            self.text("shell.palette.find_and_replace"),
            "shell-find",
            true,
        ))
    }

    fn view(&self) -> Menu<App> {
        let mut menu = Menu::new(self.text("menu.view"))
            .command(self.key(
                self.text("shell.palette.command_palette"),
                "shell-palette",
                true,
            ))
            .separator();
        for pane in [
            Pane::History,
            Pane::Intercept,
            Pane::Repeater,
            Pane::Findings,
            Pane::Graph,
            Pane::Agent,
            Pane::Tools,
            Pane::Notes,
            Pane::Terminal,
        ] {
            let id = format!("shell-pane-{}", pane.id());
            menu = menu.command(self.key(self.text(pane.title_key()), &id, true));
        }
        let zoom = if self.app.shell.zoomed.is_some() {
            "shell.palette.unzoom_pane"
        } else {
            "shell.palette.zoom_pane"
        };
        let theme = if self.app.shell.chrome.dark.get() {
            "shell.palette.switch_to_light_theme"
        } else {
            "shell.palette.switch_to_dark_theme"
        };
        menu.separator()
            .command(self.key(
                self.text("shell.palette.show_or_hide_files"),
                "shell-files-toggle",
                true,
            ))
            .command(self.key(
                self.text("shell.menubar.filter_files"),
                "shell-files-filter",
                true,
            ))
            .separator()
            .command(self.key(self.text(zoom), "shell-zoom-pane", self.focus.is_some()))
            .command(self.row(self.text(theme), Run::Theme, true))
            .separator()
            .standard(Standard::EnterFullScreen)
    }

    fn tools(&self) -> Menu<App> {
        let workspace = self.app.host.is_some();
        let proxy = if self.app.proxy_addr.is_some() {
            "shell.palette.stop_proxy"
        } else {
            "shell.palette.start_proxy"
        };
        let held = self.app.intercept.held > 0;
        let manager = os::current_os_capabilities().file_manager_label;
        Menu::new(self.text("shell.menubar.tools"))
            .command(self.row(self.text(proxy), Run::Proxy, workspace))
            .command(self.row(
                self.text("shell.palette.open_browser"),
                Run::Browser,
                workspace,
            ))
            .command(self.row(
                self.text("shell.palette.copy_ca_certificate"),
                Run::CopyCa,
                workspace,
            ))
            .command(
                self.row(
                    self.app
                        .format("shell.palette.ca_certificate", &[("manager", &manager)]),
                    Run::RevealCa,
                    workspace,
                ),
            )
            .separator()
            .command(self.key(
                self.text("shell.menubar.forward_held"),
                "intercept-forward",
                held,
            ))
            .command(self.key(
                self.text("shell.menubar.drop_held"),
                "intercept-drop",
                held,
            ))
            .separator()
            .command(self.row(
                self.text("shell.footer.stop_all_tooltip"),
                Run::StopAll,
                true,
            ))
    }

    fn window(&self) -> Menu<App> {
        let open = self.focus.is_some();
        let tabs = self.app.shell.tabs.len() > 1;
        let side = |id: &str| self.text(super::side_key(id));
        let mut menu = Menu::new(self.text("menu.window"))
            .standard(Standard::Minimise)
            .standard(Standard::Zoom)
            .separator()
            .command(self.row(
                self.text("shell.palette.move_tab_left"),
                Run::MoveTab(false),
                tabs,
            ))
            .command(self.row(
                self.text("shell.palette.move_tab_right"),
                Run::MoveTab(true),
                tabs,
            ))
            .separator();
        for axis in [Axis::Right, Axis::Down] {
            let title = self.app.format(
                "shell.palette.split",
                &[
                    ("title", &self.text(Pane::Terminal.title_key())),
                    ("label", &side(axis.label())),
                ],
            );
            menu = menu.command(self.row(title, Run::Split(axis, Pane::Terminal), open));
        }
        for dir in Dir::ALL {
            let title = self.app.format(
                "shell.palette.move_pane",
                &[("label", &side(dir.label()))],
            );
            let id = format!("shell-move-{}", dir.label());
            menu = menu.command(self.key(title, &id, open));
        }
        menu = menu
            .separator()
            .command(self.key(
                self.text("shell.palette.float_focused_pane_over_every"),
                "shell-float-pane",
                open,
            ))
            .command(self.key(
                self.text("shell.palette.park_focused_pane"),
                "shell-park-pane",
                open,
            ));
        let mut dock = Menu::new(self.text("shell.menubar.dock"));
        for edge in Edge::ALL {
            let title = self.app.format(
                "shell.palette.dock_focused_pane_on",
                &[("id", &side(edge.id()))],
            );
            dock = dock.command(self.row(title, Run::DockPane(edge), open));
            if let Some(docked) = self.app.shell.layout_runtime.docks.get(edge) {
                let title = self.app.format(
                    "shell.palette.move_from_dock_to_tab",
                    &[
                        ("pane", &self.text(docked.pane.title_key())),
                        ("edge", &side(edge.id())),
                    ],
                );
                dock = dock.command(self.row(title, Run::Undock(edge), true));
            }
        }
        menu = menu.entry(MenuEntry::Menu(dock));
        if let Some(floating) = self.app.shell.floating() {
            let name = self.text(floating.title_key());
            for (key, run) in [
                ("shell.palette.dock_back_in_tab", Run::DockFloating),
                ("shell.palette.move_to_next_corner", Run::MoveFloating),
            ] {
                let title = self.app.format(key, &[("crate", &name)]);
                menu = menu.command(self.row(title, run, true));
            }
        }
        for &parked in &self.app.shell.layout_runtime.parked {
            let title = self.app.format(
                "shell.palette.unpark",
                &[("crate", &self.text(parked.title_key()))],
            );
            menu = menu.command(self.row(title, Run::UnparkPane(parked), true));
        }
        menu.separator()
            .command(self.row(
                self.text("shell.palette.equalize_splits"),
                Run::EqualizeSplits,
                open,
            ))
            .separator()
            .windows()
            .standard(Standard::BringAllToFront)
    }

    fn help(&self) -> Menu<App> {
        Menu::new(self.text("shell.menubar.help")).command(self.row(
            self.text("shell.menus.keyboard_shortcuts"),
            Run::Section(Section::Keyboard),
            true,
        ))
    }
}

#[cfg(test)]
#[path = "menubar_tests.rs"]
mod tests;
