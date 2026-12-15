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
    CreateField, WorkspaceCatalog, create_workspace_dir, desktop_config_path,
};
use crate::panes::{self, Pane};

impl App {
    /// Tell every pane of the active tab it is in view and keep its tab visible in the strip.
    pub(crate) fn opened_active(&mut self, act: &mut Act) {
        panes::repeater::flush(self);
        self.save_tabs();
        if let Some(tab) = self.shell.active_tab()
            && let Some(group) = tab.focus.group()
        {
            let focus = tab.focus;
            self.shell.chrome.last_member.insert(group, focus);
        }
        let active = self.shell.active_tab().map(|t| (t.id, t.panes()));
        if let Some((tab_id, panes)) = active {
            act.scroll_into_view(format!("shell-tab-{tab_id}"));
            for pane in panes {
                panes::opened(pane, self, act);
            }
        }
    }

    /// Show or hide the files panel, and keep the choice for the workspace.
    pub fn toggle_files_panel(&mut self, act: &mut Act) {
        crate::panes::files::toggle_panel(self, act);
        self.save_files_panel();
    }

    /// Show the files panel with the cursor in its filter.
    pub fn focus_files_filter(&mut self, act: &mut Act) {
        crate::panes::files::focus_filter(self, act);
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
                format!("Files panel not saved: {e}"),
            );
        }
    }

    /// The tabs of the workspace just opened: the ones it saved, else one HTTP History tab.
    pub(crate) fn enter_workspace_tabs(&mut self, act: &mut Act) {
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
                    format!("Could not rename the workspace: {err}"),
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
    pub fn pane_visible(&self, pane: Pane) -> bool {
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
            .is_some_and(|t| t.panes().contains(&Pane::Note))
        {
            crate::panes::note::flush_pending(self);
        }
        self.shell.close_tab(at);
        self.opened_active(act);
    }

    pub fn close_pane(&mut self, act: &mut Act, pane: Pane) {
        crate::panes::organizer::flush_pending(self);
        if pane == Pane::Note {
            crate::panes::note::flush_pending(self);
        }
        let before = self.shell.active_tab().map(|t| t.id);
        self.shell.close_pane(pane);
        if self.shell.active_tab().map(|t| t.id) != before {
            self.opened_active(act);
        }
    }

    pub fn open_in_new_tab(&mut self, act: &mut Act, pane: Pane) {
        self.shell.open_in_new_tab(pane);
        self.opened_active(act);
    }

    /// Put `pane` beside the focused pane of the active tab; with no tab it opens in one.
    pub fn split(&mut self, act: &mut Act, axis: Axis, pane: Pane) {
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
        let Some(host) = self.host.clone() else {
            return;
        };
        self.spawn(host.save_appearance(next.to_json()), |app, _, result| {
            if let Err(e) = result {
                app.toast(Tone::Danger, format!("Appearance not saved: {e}"));
            }
        });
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

    /// The top bar's Open browser (React's `handleOpenBrowser`).
    pub fn open_browser(&mut self) {
        let Some(host) = self.tool_host() else {
            return;
        };
        if self.shell.opening_browser {
            return;
        }
        self.shell.opening_browser = true;
        self.spawn(host.open_testing_browser(), |app, _, result| {
            app.shell.opening_browser = false;
            match result {
                Ok(launch) => {
                    app.proxy_addr = Some(launch.proxy_addr.clone());
                    app.toast(
                        Tone::Success,
                        format!(
                            "Opened {} through the proxy on {}.",
                            launch.browser, launch.proxy_addr
                        ),
                    );
                    panes::intercept::refresh(app);
                }
                Err(e) => app.toast(Tone::Danger, format!("Browser did not open: {e}")),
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
                    "Copied the proxy CA certificate. Import it as a trusted root.",
                );
            }
            Err(e) => app.toast(Tone::Danger, format!("CA certificate: {e}")),
        });
    }

    /// CA certificate › Show CA certificate in Finder.
    pub fn reveal_ca(&mut self) {
        let Some(host) = self.tool_host() else {
            return;
        };
        self.spawn(host.proxy_settings(), |app, act, result| match result {
            Ok(settings) => act.reveal_in_file_manager(settings.ca_file),
            Err(e) => app.toast(Tone::Danger, format!("CA certificate: {e}")),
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
                    format!("Could not update recent workspaces: {err}"),
                );
            }
            self.shell.workspace_recent = catalog.list_recent().to_vec();
        } else {
            self.shell.workspace_recent.retain(|e| e.path != path);
        }
    }

    /// Validate and initialize a new workspace directory from the dialog's create row, then
    /// switch to it. A failure stands under the field it is about.
    pub fn create_and_open_workspace(&mut self, act: &mut Act) {
        let raw_path = self.shell.workspace_create_path.trim().to_owned();
        let raw_name = self.shell.workspace_create_name.trim().to_owned();
        match create_workspace_dir(Path::new(&raw_path), &raw_name) {
            Ok(created) => {
                self.shell.workspace_gate_error = None;
                self.switch_workspace(act, created);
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
                    self.shell.workspace_create_path = folder.display().to_string();
                    self.shell.workspace_gate_error = None;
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
