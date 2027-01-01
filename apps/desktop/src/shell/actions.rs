//! What the shell's controls do to the app: tabs and splits (each tells the panes that come
//! into view), the appearance, the testing browser and the CA certificate.

use std::path::Path;

use weft::kit::Tone;
use weft::{Act, FileChoice};

use super::Axis;
use super::appearance::Appearance;
use super::workspace::{GateError, GateField};
use crate::App;
use crate::backend::workspace_catalog::{
    CreateField, WorkspaceCatalog, create_workspace_dir, desktop_config_path, home_folder,
    proposed_folder,
};
use crate::panes::{self, Block, Pane, files};

impl App {
    /// Tell every pane of the active tab it is in view and keep its tab visible in the strip.
    pub(crate) fn opened_active(&mut self, act: &mut Act) {
        panes::repeater::flush(self);
        self.save_tabs();
        if let Some(tab) = self.shell.active_tab()
            && let Some(group) = tab.focus.group()
        {
            let focus = tab.focus;
            self.shell.chrome.last_member.insert(group, focus.kind);
        }
        // First, so a terminal pane that just closed has let go of its session.
        panes::terminal::sync(self);
        let active = self.shell.active_tab().map(|t| (t.id, t.panes()));
        if let Some((tab_id, panes)) = active {
            act.scroll_into_view(format!("shell-tab-{tab_id}"));
            for pane in panes {
                panes::opened(pane, self, act);
            }
        }
        let aside = self
            .shell
            .floating()
            .into_iter()
            .chain(self.shell.layout_runtime.docks.panes());
        for pane in aside.collect::<Vec<_>>() {
            panes::opened(pane, self, act);
        }
        panes::terminal::sync(self);
    }

    /// Show or hide the files panel, and keep the choice for the workspace.
    pub fn toggle_files_panel(&mut self, act: &mut Act) {
        files::toggle_panel(self, act);
        self.save_files_panel();
    }

    /// Show the files panel with the cursor in its filter.
    pub fn focus_files_filter(&mut self, act: &mut Act) {
        files::focus_filter(self, act);
        self.save_files_panel();
    }

    /// Keep whether the files panel is open, and how wide, with the workspace.
    pub(crate) fn save_files_panel(&mut self) {
        let (open, w) = (self.files.panel_open, self.files.panel_w);
        if let Some(host) = &self.host
            && let Err(e) = host.save_files_panel(open, w)
        {
            self.toast(
                weft::kit::Tone::Danger,
                self.format("shell.actions.files_panel_not_saved", &[("e", &e)]),
            );
        }
    }

    /// The tabs of the workspace just opened: the ones it saved, else one HTTP History tab.
    pub(crate) fn enter_workspace_tabs(&mut self, act: &mut Act) {
        // What was parked, floating or docked belongs to the workspace just left.
        self.shell.layout_runtime.parked.clear();
        self.shell.layout_runtime.floating = None;
        self.shell.layout_runtime.docks = ::workspace::Docks::default();
        self.shell.zoomed = None;
        self.shell.closed_tabs.clear();
        self.load_profile();
        if !self.shell.appearance.restore_tabs || !self.restore_tabs() {
            let shell = &mut self.shell;
            shell.tabs.clear();
            shell.groups.clear();
            shell.active = 0;
            shell.next_id = 0;
            shell.forget_saved();
            shell.reveal(Pane::History);
        }
        self.opened_active(act);
    }

    /// Show the workspace at `path` under `name` from now on; an empty name takes it back to
    /// the workspace's own.
    pub fn rename_workspace(&mut self, path: &Path, name: &str) {
        if !self.headless()
            && let Some(cfg_path) = desktop_config_path()
        {
            let mut catalog = WorkspaceCatalog::load(&cfg_path);
            catalog.rename(path, name);
            if let Err(err) = catalog.save(&cfg_path) {
                self.toast(
                    Tone::Danger,
                    self.format("shell.actions.could_not_rename_workspace", &[("err", &err)]),
                );
            }
            self.shell.workspace_recent = catalog.list_recent().to_vec();
        } else {
            let mut catalog = WorkspaceCatalog {
                recent: std::mem::take(&mut self.shell.workspace_recent),
                ..WorkspaceCatalog::default()
            };
            catalog.rename(path, name);
            self.shell.workspace_recent = catalog.list_recent().to_vec();
        }
    }

    /// The pane is in the active tab, so it is drawn.
    pub fn pane_visible(&self, pane: impl Into<Block>) -> bool {
        let pane = pane.into();
        self.shell.visible(pane)
    }

    pub fn select_tab(&mut self, act: &mut Act, at: usize) {
        if at < self.shell.tabs.len() {
            self.shell.active = at;
            self.opened_active(act);
        }
    }

    pub fn close_tab(&mut self, act: &mut Act, at: usize) {
        crate::panes::organizer::flush_pending(self);
        if self
            .shell
            .tabs
            .get(at)
            .is_some_and(|t| t.root.contains(Pane::Note.into()))
        {
            crate::panes::note::flush_pending(self);
        }
        self.shell.close_tab(at);
        self.opened_active(act);
    }

    pub fn close_pane(&mut self, act: &mut Act, pane: impl Into<Block>) {
        let pane = pane.into();
        crate::panes::organizer::flush_pending(self);
        if pane.kind == Pane::Note {
            crate::panes::note::flush_pending(self);
        }
        let before = self.shell.active_tab().map(|t| t.id);
        self.shell.close_pane(pane);
        if self.shell.active_tab().map(|t| t.id) != before {
            self.opened_active(act);
        } else {
            panes::terminal::sync(self);
            self.save_tabs();
        }
    }

    pub fn open_in_new_tab(&mut self, act: &mut Act, pane: impl Into<Block>) {
        let pane = pane.into();
        self.shell.open_in_new_tab(pane);
        self.opened_active(act);
    }

    /// Open `pane` using the configured `LayoutPrefs.new_pane_placement`.
    pub fn open_with_placement(&mut self, act: &mut Act, pane: impl Into<Block>) {
        let pane = pane.into();
        self.shell.open_with_placement(pane);
        self.opened_active(act);
    }

    /// Toggle zooming the focused pane to fill its tab (`⇧⌘↩`).
    pub fn toggle_zoom_pane(&mut self) {
        if self.shell.toggle_zoom() {
            let msg = match self.shell.zoomed {
                Some(p) => self.format(
                    "shell.actions.zoomed",
                    &[("title", &self.text(p.title_key()))],
                ),
                None => self.text("shell.actions.restored_split_layout").to_string(),
            };
            self.toast(Tone::Neutral, msg);
        }
    }

    /// Reopen the most recently closed tab (`⌥⇧⌘T`).
    pub fn reopen_closed_tab(&mut self, act: &mut Act) {
        if self.shell.reopen_closed_tab() {
            self.opened_active(act);
        } else {
            self.toast(
                Tone::Neutral,
                self.text("shell.actions.no_recently_closed_tab_to"),
            );
        }
    }

    /// Move the active tab one place toward the end (`forward`) or the start, and save the order.
    pub fn move_active_tab(&mut self, act: &mut Act, forward: bool) {
        let Some(id) = self.shell.active_tab().map(|t| t.id) else {
            return;
        };
        if self.shell.shift_tab(id, forward) {
            self.save_tabs();
            act.scroll_into_view(format!("shell-tab-{id}"));
        }
    }

    /// Park the currently focused pane off-screen without losing its state.
    pub fn park_focused_pane(&mut self, act: &mut Act) {
        let Some(pane) = self.shell.active_tab().map(|t| t.focus) else {
            return;
        };
        if self.shell.park_pane(pane) {
            self.opened_active(act);
            self.toast(
                Tone::Neutral,
                self.format(
                    "shell.actions.parked_it_waits_in_strip_2",
                    &[("title", &self.text(pane.title_key()))],
                ),
            );
        }
    }

    /// Float the focused pane over every tab (picture in picture).
    pub fn float_focused_pane(&mut self, act: &mut Act) {
        let Some(pane) = self.shell.active_tab().map(|t| t.focus) else {
            return;
        };
        if self.shell.float_pane(pane) {
            self.opened_active(act);
        }
    }

    /// Dock the focused pane on `edge` of the window, beside every tab.
    pub fn dock_focused_pane(&mut self, act: &mut Act, edge: ::workspace::Edge) {
        let Some(pane) = self.shell.active_tab().map(|t| t.focus) else {
            return;
        };
        if self.shell.dock_pane(pane, edge) {
            self.opened_active(act);
        }
    }

    /// Put the pane docked on `edge` back in a tab.
    pub fn undock_pane(&mut self, act: &mut Act, edge: ::workspace::Edge) {
        if self.shell.undock(edge) {
            self.opened_active(act);
        }
    }

    /// Put the floating pane back in a tab.
    pub fn dock_floating_pane(&mut self, act: &mut Act) {
        if self.shell.dock_floating() {
            self.opened_active(act);
        }
    }

    /// Close the floating pane.
    pub fn close_floating_pane(&mut self, act: &mut Act) {
        if let Some(pane) = self.shell.floating() {
            self.close_pane(act, pane);
        }
    }

    /// Unpark `pane` back into the active workspace.
    pub fn unpark_pane(&mut self, act: &mut Act, pane: impl Into<Block>) {
        let pane = pane.into();
        if self.shell.unpark_pane(pane) {
            self.opened_active(act);
        }
    }

    /// Resize the split containing the focused pane to `ratio` (e.g. 1/3, 1/2, 2/3).
    pub fn size_focused_split(&mut self, ratio: f32) {
        let _ = self.shell.size_focused_split(ratio);
    }

    /// Equalize all splits in the active tab.
    pub fn equalize_splits(&mut self) {
        if self.shell.equalize_active_splits() {
            self.toast(
                Tone::Neutral,
                self.text("shell.actions.equalized_splits_in_active_tab"),
            );
        }
    }

    /// Put a pane of `kind` beside the focused one: another of it when the kind allows several
    /// and one is open already (a second terminal), else the one there is.
    pub fn split_another(&mut self, act: &mut Act, axis: Axis, kind: Pane) {
        let block = Block::free(kind, self.shell.blocks()).unwrap_or(kind.into());
        self.split(act, axis, block);
    }

    /// The focus went to `pane`'s island.
    pub(crate) fn focus_pane(&mut self, pane: Block) {
        self.shell.focus(pane);
        panes::terminal::sync(self);
        // A docked or floating terminal has the keys without being its tab's focus.
        if pane.kind == Pane::Terminal && self.shell.visible(pane) {
            self.terminal.make_current(pane.instance);
        }
    }

    /// Put `pane` beside the focused pane of the active tab; with no tab it opens in one.
    pub fn split(&mut self, act: &mut Act, axis: Axis, pane: impl Into<Block>) {
        let pane = pane.into();
        if self.shell.active_tab().is_none() {
            self.open_pane(act, pane);
            return;
        }
        if self.shell.split(axis, pane) {
            self.opened_active(act);
        }
    }

    /// Apply `next` to the window and save it.
    pub fn set_appearance(&mut self, act: &mut Act, next: Appearance) {
        self.shell.appearance = next;
        next.apply(act);
        self.save_setting(::settings::APPEARANCE, &next);
    }

    /// Flip between dark and light themes from the currently rendered scheme.
    pub fn toggle_theme(&mut self, act: &mut Act, currently_dark: bool) {
        let mut next = self.shell.appearance;
        next.theme = Appearance::flipped(if currently_dark {
            weft::Scheme::Dark
        } else {
            weft::Scheme::Light
        });
        self.set_appearance(act, next);
    }

    /// Run `launch`, which opens the testing browser, then show whether the proxy runs: a launch
    /// starts it when it is off, and can fail after that.
    pub(crate) fn launch_browser<T: Send + 'static>(
        &self,
        launch: impl Future<Output = T> + Send + 'static,
        done: impl FnOnce(&mut App, T) + Send + 'static,
    ) {
        let Some(host) = &self.host else { return };
        let proxy = host.proxy_addr();
        self.spawn(
            async move { (launch.await, proxy.await) },
            |app, _, (out, addr)| {
                if app.proxy_addr != addr {
                    app.proxy_addr = addr;
                    panes::intercept::refresh(app);
                    panes::websockets::refresh_proxy(app);
                }
                done(app, out);
            },
        );
    }

    /// The top bar's Open browser (React's `handleOpenBrowser`).
    pub fn open_browser(&mut self) {
        let Some(host) = self.tool_host() else {
            return;
        };
        if self.shell.opening_browser {
            return;
        }
        self.shell.opening_browser = true;
        self.launch_browser(host.open_testing_browser(), |app, result| {
            app.shell.opening_browser = false;
            match result {
                Ok(launch) => app.toast(
                    Tone::Success,
                    app.format(
                        "shell.actions.opened_through_proxy_on_2",
                        &[
                            ("browser", &launch.browser),
                            ("proxy_addr", &launch.proxy_addr),
                        ],
                    ),
                ),
                Err(e) => app.toast(
                    Tone::Danger,
                    app.format("shell.actions.browser_did_not_open", &[("e", &e)]),
                ),
            }
        });
    }

    /// Open browser as the account `name`, whose window is coloured `rgb`.
    pub fn open_account_browser(&mut self, name: String, rgb: [u8; 3]) {
        let Some(host) = self.tool_host() else {
            return;
        };
        if self.shell.opening_browser {
            return;
        }
        self.shell.opening_browser = true;
        let launch = host.open_account_browser(name.clone(), rgb);
        self.launch_browser(launch, move |app, result| {
            app.shell.opening_browser = false;
            match result {
                Ok(launch) => app.toast(
                    Tone::Success,
                    app.format(
                        "shell.actions.opened_as_account",
                        &[
                            ("browser", &launch.browser),
                            ("account", &name),
                            ("proxy_addr", &launch.proxy_addr),
                        ],
                    ),
                ),
                Err(e) => app.toast(
                    Tone::Danger,
                    app.format("shell.actions.browser_did_not_open", &[("e", &e)]),
                ),
            }
        });
    }

    /// CA certificate › Copy CA certificate (PEM).
    pub fn copy_ca(&mut self) {
        let Some(host) = self.tool_host() else {
            return;
        };
        self.spawn(host.proxy_settings(), |app, act, result| match result {
            Ok(settings) => {
                act.copy(settings.ca_pem);
                app.toast(
                    Tone::Success,
                    app.text("shell.actions.copied_proxy_ca_certificate_import"),
                );
            }
            Err(e) => app.toast(
                Tone::Danger,
                app.format("shell.actions.ca_certificate", &[("e", &e)]),
            ),
        });
    }

    /// CA certificate › Show CA certificate in Finder.
    pub fn reveal_ca(&mut self) {
        let Some(host) = self.tool_host() else {
            return;
        };
        self.spawn(host.proxy_settings(), |app, act, result| match result {
            Ok(settings) => act.reveal_in_file_manager(settings.ca_file),
            Err(e) => app.toast(
                Tone::Danger,
                app.format("shell.actions.ca_certificate", &[("e", &e)]),
            ),
        });
    }

    /// Open the Workspace Gate / Switcher modal, refreshing recent entries from `~/.penta/desktop.json`.
    pub fn open_workspace_gate(&mut self) {
        if !self.inline
            && let Some(path) = desktop_config_path()
        {
            let catalog = WorkspaceCatalog::load(&path);
            self.shell.workspace_recent = catalog.list_recent().to_vec();
        }
        self.shell.workspace_gate_error = None;
        self.shell.chrome.gate_kind = Default::default();
        self.shell.workspace_gate_open = true;
    }

    /// Dismiss the Workspace Gate / Switcher modal.
    pub fn close_workspace_gate(&mut self) {
        self.shell.workspace_gate_open = false;
        self.shell.workspace_gate_error = None;
    }

    /// Remove `path` from the recent workspace list in `~/.penta/desktop.json`.
    pub fn forget_recent_workspace(&mut self, path: &Path) {
        if !self.inline
            && let Some(cfg_path) = desktop_config_path()
        {
            let mut catalog = WorkspaceCatalog::load(&cfg_path);
            catalog.forget(path);
            if let Err(err) = catalog.save(&cfg_path) {
                self.toast(
                    Tone::Danger,
                    self.format(
                        "shell.actions.could_not_update_recent_workspaces",
                        &[("err", &err)],
                    ),
                );
            }
            self.shell.workspace_recent = catalog.list_recent().to_vec();
        } else {
            self.shell.workspace_recent.retain(|e| e.path != path);
        }
    }

    /// The new workspace's name as typed, with a folder proposed for it until one is chosen.
    pub fn set_new_workspace_name(&mut self, name: String) {
        self.shell.workspace_gate_error = None;
        if !self.shell.workspace_create_path_chosen {
            let folder =
                home_folder().map_or(Ok(None), |home| proposed_folder(&home.join("Penta"), &name));
            self.shell.workspace_create_path = match folder {
                Ok(folder) => folder.map_or_else(String::new, |f| f.display().to_string()),
                // Without a folder Create is off: say why.
                Err(message) => {
                    self.shell.workspace_gate_error = Some(GateError {
                        field: GateField::Path,
                        message,
                    });
                    String::new()
                }
            };
        }
        self.shell.workspace_create_name = name;
    }

    /// The new workspace's folder as typed or picked; an emptied one is proposed again.
    pub fn set_new_workspace_path(&mut self, path: String) {
        self.shell.workspace_create_path_chosen = !path.is_empty();
        self.shell.workspace_create_path = path;
        self.shell.workspace_gate_error = None;
    }

    /// Create the workspace typed in the dialog's create row and go to it, asking first about
    /// unsaved files: nothing is created when the person stays.
    pub fn create_and_open_workspace(&mut self, act: &mut Act) {
        if files::may_leave(self, act, files::Leave::NewWorkspace) {
            self.create_workspace(act);
        }
    }

    /// Validate and initialize a new workspace directory from the dialog's create row, then
    /// switch to it. A failure stands under the field it is about.
    pub(crate) fn create_workspace(&mut self, act: &mut Act) {
        let raw_path = self.shell.workspace_create_path.trim().to_owned();
        let raw_name = self.shell.workspace_create_name.trim().to_owned();
        match create_workspace_dir(Path::new(&raw_path), &raw_name) {
            Ok(created) => {
                self.shell.workspace_gate_error = None;
                self.shell.workspace_create_name.clear();
                self.shell.workspace_create_path.clear();
                self.shell.workspace_create_path_chosen = false;
                self.leave(act, files::Leave::Workspace(created));
            }
            Err(err) => {
                self.shell.workspace_gate_error = Some(GateError {
                    field: match err.field {
                        CreateField::Path => GateField::Path,
                        CreateField::Name => GateField::Name,
                    },
                    message: err.message,
                });
            }
        }
    }

    /// Handle native file/folder panel answers tagged for the shell (`shell-...`).
    pub fn on_shell_file_choice(&mut self, act: &mut Act, choice: &FileChoice) {
        if choice.cancelled() {
            return;
        }
        match choice.tag.as_str() {
            "shell-workspace-pick" => {
                if let Some(folder) = choice.paths.first().cloned() {
                    self.switch_workspace(act, folder);
                }
            }
            "shell-workspace-create-dir" => {
                if let Some(folder) = choice.paths.first() {
                    self.set_new_workspace_path(folder.display().to_string());
                    if self.shell.workspace_create_name.trim().is_empty()
                        && let Some(name) = folder.file_name()
                    {
                        self.shell.workspace_create_name = name.to_string_lossy().into_owned();
                    }
                }
            }
            _ => {}
        }
    }
}
