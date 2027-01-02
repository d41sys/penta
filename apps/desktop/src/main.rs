//! Penta's desktop front end on Weft: the app state the panes share, the window's setup, and
//! the root view (the shell in `shell`, the panes in `panes`).

#[cfg(test)]
#[path = "../../../crates/policy/tests/it/alone.rs"]
mod alone;
#[cfg(test)]
mod pics;
mod backend;
mod crash_notice;
mod host;
mod http_text;
mod i18n;
mod panes;
#[cfg(test)]
mod perf;
#[cfg(test)]
mod popups;
mod shell;
#[cfg(test)]
mod testing;
#[cfg(all(test, unix))]
mod walkthrough;

use std::cell::Cell;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::Ordering;

use domain::WorkspaceEvent;
use tokio::sync::broadcast::error::RecvError;
use weft::kit::{CommandModel, Tone};
use weft::{
    Act, Align, Args, Cx, El, Live, Pacing, Proxy, Role, Runtime, Vsync, WindowOptions, col, el,
    icon, row,
};

use crate::backend::user_settings::{UserSettings, WatchGuard, settings_path};
use crate::backend::workspace_catalog::{WorkspaceCatalog, desktop_config_path};
use crate::host::Host;
use crate::panes::{
    Pane, agent, authz, bench, blue_crypto, code_review, collaborator, comparer, dashboard,
    decoder, dynamic_re, extensions, files, findings, graph, history, intercept, intruder, issues,
    match_replace, note, notes, organizer, poc, policy_grc, privacy, protect, repeater, reverse,
    scans, scope, sequencer, sessions, settings, sitemap, terminal, tools, websockets, workflows,
};

pub struct App {
    /// `None` only when the workspace failed to open (`open_error` says why).
    pub host: Option<Arc<Host>>,
    pub open_error: Option<String>,
    /// Set once [`App::shutdown_for_exit`] ran, so closing then quitting waits only once.
    exited: bool,
    /// Lets `penta-cli stop` reach this window; `None` headless, or if it could not be opened.
    pub(crate) stop_server: Option<shell::stop::StopServer>,
    /// Set in setup; background tasks change state through it.
    pub ui: Option<Proxy<App>>,
    /// A mark of the view hooks as they are: it moves when one changes, and a message's view
    /// hooks run again.
    pub(crate) view_hooks_rev: u64,
    /// Tabs, splits, the top bar's popovers, the notifications and the appearance.
    pub shell: shell::State,
    pub palette: CommandModel,
    pub toasts: ToastQueue,
    /// The Refresh that was pressed last (see [`App::refreshing`]).
    refresh: Cell<Refresh>,
    /// The report of an earlier crash, while its notice is up.
    pub crash_report: Option<PathBuf>,
    /// `Some("127.0.0.1:8788")` while the proxy runs.
    pub proxy_addr: Option<String>,
    /// A start or stop of the proxy, or of its use for this Mac, is in flight.
    pub proxy_busy: bool,
    /// Whether the Mac's apps are sent to the proxy.
    pub(crate) mac_proxy: Arc<shell::system_proxy::SystemProxy>,
    /// The person was told that quitting leaves the Mac on a proxy that is going away.
    mac_proxy_warned: bool,
    pub history: history::State,
    pub intercept: intercept::State,
    pub repeater: repeater::State,
    pub sitemap: sitemap::State,
    pub websockets: websockets::State,
    pub match_replace: match_replace::State,
    pub target_scope: scope::State,
    pub issues: issues::State,
    pub reverse: reverse::State,
    pub intruder: intruder::State,
    pub decoder: decoder::State,
    pub comparer: comparer::State,
    pub sequencer: sequencer::State,
    pub logger: history::State,
    pub organizer: organizer::State,
    /// The message menu's results dialog (Find comments, scripts, references).
    pub message: panes::message::State,
    /// The dialog editing a selection decoded, while it is open.
    pub decoded: Option<panes::editor::decoded::Open>,
    /// The dialog showing a tagged request as it is sent, while it is open.
    pub tag_preview: Option<panes::editor::tags::Preview>,
    pub sessions: sessions::State,
    pub authz: authz::State,
    pub collaborator: collaborator::State,
    pub poc: poc::State,
    pub scans: scans::State,
    pub dashboard: dashboard::State,
    pub findings: findings::State,
    pub graph: graph::State,
    pub workflows: workflows::State,
    pub protect: protect::State,
    pub agent: agent::State,
    pub tools: tools::State,
    pub extensions: extensions::State,
    pub notes: notes::State,
    pub files: files::State,
    pub note: note::State,
    pub terminal: terminal::State,
    /// The Settings pane.
    pub scope: settings::State,
    pub phone: shell::phone::State,
    pub code_review: code_review::State,
    pub bench: bench::State,
    pub dynamic_re: dynamic_re::State,
    pub blue_crypto: blue_crypto::State,
    pub privacy: privacy::State,
    pub policy_grc: policy_grc::State,
    /// Headless runs (scripts, `--snap`) finish each host call before the handler returns, so a
    /// script sees its result after one frame instead of at a wall-clock moment.
    inline: bool,
    /// Incremented on every workspace switch so stale async callbacks from an old host are ignored.
    workspace_epoch: u64,
    /// The person's settings file.
    pub settings: UserSettings,
    /// Keeps the settings file watched while the window is up.
    settings_watch: Option<WatchGuard>,
}

impl App {
    /// The app over the workspace of `folder`; `inline` for headless runs (see [`App::spawn`]).
    pub fn new(folder: &Path, inline: bool) -> App {
        if !inline {
            backend::trust::adopt_used_workspaces();
        }
        let (host, open_error) = match Host::open(folder) {
            Ok(host) => (Some(Arc::new(host)), None),
            Err(e) => (None, Some(e)),
        };
        let mut shell = shell::State::default();
        let settings = UserSettings::open(
            settings_path(inline, host.as_deref().map(|h| h.workspace_dir.as_path())),
            |key| {
                host.as_ref()
                    .and_then(|h| h.store.get_kv(key).ok().flatten())
            },
            !inline,
        );
        if !inline && std::env::var_os("PENTA_WEFT_WORKSPACE").is_none() {
            if let Some(cfg_path) = desktop_config_path() {
                let mut catalog = WorkspaceCatalog::load(&cfg_path);
                let skip = catalog.take_skip_chooser();
                if skip && let Err(err) = catalog.save(&cfg_path) {
                    eprintln!("could not save Penta desktop config: {err}");
                }
                shell.workspace_recent = catalog.list_recent().to_vec();
                shell.workspace_gate_open = !skip;
            } else {
                shell.workspace_gate_open = true;
            }
        }
        let mut app = App {
            host,
            open_error,
            settings,
            settings_watch: None,
            exited: false,
            stop_server: None,
            ui: None,
            view_hooks_rev: 0,
            shell,
            palette: CommandModel::new(),
            toasts: ToastQueue::default(),
            refresh: Cell::default(),
            crash_report: None,
            proxy_addr: None,
            proxy_busy: false,
            mac_proxy: shell::system_proxy::SystemProxy::detached(),
            mac_proxy_warned: false,
            history: history::State::default(),
            intercept: intercept::State::default(),
            repeater: repeater::State::default(),
            sitemap: sitemap::State::default(),
            websockets: websockets::State::default(),
            match_replace: match_replace::State::default(),
            target_scope: scope::State::default(),
            issues: issues::State::default(),
            reverse: reverse::State::default(),
            intruder: intruder::State::default(),
            decoder: decoder::State::default(),
            comparer: comparer::State::default(),
            sequencer: sequencer::State::default(),
            logger: history::State::new(history::Log::Logger),
            organizer: organizer::State::default(),
            message: panes::message::State::default(),
            decoded: None,
            tag_preview: None,
            sessions: sessions::State::default(),
            authz: authz::State::default(),
            collaborator: collaborator::State::default(),
            poc: poc::State::default(),
            scans: scans::State::default(),
            dashboard: dashboard::State::default(),
            findings: findings::State::default(),
            graph: graph::State::default(),
            workflows: workflows::State::default(),
            protect: protect::State::default(),
            agent: agent::State::default(),
            tools: tools::State::default(),
            extensions: extensions::State::default(),
            notes: notes::State::default(),
            files: files::State::default(),
            note: note::State::default(),
            terminal: terminal::State::default(),
            scope: settings::State::default(),
            phone: shell::phone::State::default(),
            code_review: code_review::State::default(),
            bench: bench::State::default(),
            dynamic_re: dynamic_re::State::default(),
            blue_crypto: blue_crypto::State::default(),
            privacy: privacy::State::default(),
            policy_grc: policy_grc::State::default(),
            inline,
            workspace_epoch: 0,
        };
        for problem in app.read_settings() {
            app.toast(Tone::Danger, problem);
        }
        if app.settings.take_imported() {
            app.write_settings();
        }
        app.load_profile();
        app.tell_secrets_left();
        app
    }

    /// Take every group of the settings file into the running app. Returns why each group that
    /// does not read keeps its defaults.
    fn read_settings(&mut self) -> Vec<String> {
        use ::settings::{editor, keymap, layout, rendering, terminal};
        fn read<T: serde::de::DeserializeOwned + Default>(
            settings: &UserSettings,
            id: &str,
            problems: &mut Vec<String>,
        ) -> T {
            let (value, problem) = settings.group(id);
            problems.extend(problem);
            value
        }
        let mut problems: Vec<String> = self
            .settings
            .broken()
            .map(str::to_string)
            .into_iter()
            .collect();
        let (file, shell, p) = (&self.settings, &mut self.shell, &mut problems);
        shell.appearance = read(file, ::settings::APPEARANCE, p);
        shell.rendering_prefs =
            read::<rendering::RenderingPrefs>(file, rendering::GROUP, p).normalized();
        shell.layout_prefs = read::<layout::LayoutPrefs>(file, layout::GROUP, p).normalized();
        shell.layout_runtime.presets = read(file, layout::PRESETS_GROUP, p);
        shell.keyboard_prefs = read(file, keymap::GROUP, p);
        shell.terminal_prefs =
            read::<terminal::TerminalPrefs>(file, terminal::GROUP, p).normalized();
        shell.terminal_security_prefs =
            read::<terminal::TerminalSecurityPrefs>(file, terminal::SECURITY_GROUP, p).normalized();
        shell.editor_prefs = read::<editor::EditorPrefs>(file, editor::GROUP, p).normalized();
        problems
    }

    /// Write every group as the app has it now: a file made from an earlier build's settings
    /// keeps only what differs from the defaults.
    fn write_settings(&mut self) {
        use ::settings::{editor, keymap, layout, rendering, terminal};
        let shell = &self.shell;
        let file = &mut self.settings;
        let done = [
            file.set(::settings::APPEARANCE, &shell.appearance),
            file.set(rendering::GROUP, &shell.rendering_prefs),
            file.set(layout::GROUP, &shell.layout_prefs),
            file.set(layout::PRESETS_GROUP, &shell.layout_runtime.presets),
            file.set(keymap::GROUP, &shell.keyboard_prefs),
            file.set(terminal::GROUP, &shell.terminal_prefs),
            file.set(terminal::SECURITY_GROUP, &shell.terminal_security_prefs),
            file.set(editor::GROUP, &shell.editor_prefs),
        ];
        for problem in done.into_iter().filter_map(Result::err) {
            self.toast(Tone::Danger, problem);
        }
    }

    /// Write `value` as group `id` of the settings file. `false`, with a toast saying why,
    /// when the file cannot take it.
    pub fn save_setting<T: serde::Serialize + Default>(&mut self, id: &str, value: &T) -> bool {
        match self.settings.set(id, value) {
            Ok(()) => true,
            Err(e) => {
                self.toast(Tone::Danger, e);
                false
            }
        }
    }

    /// The settings file changed on disk: read it and apply what it says to the window.
    pub fn reload_settings(&mut self, act: &mut Act) {
        match self.settings.reload() {
            Ok(false) => act.view_unchanged(),
            Ok(true) => self.take_settings(act, false),
            Err(e) => self.toast(Tone::Danger, e),
        }
    }

    /// Apply what the settings file now says to the window and to the Settings pane's drafts;
    /// `drop_edits` takes the drafts' unsaved edits too.
    pub fn take_settings(&mut self, act: &mut Act, drop_edits: bool) {
        let problems = self.read_settings();
        self.shell.appearance.apply(act);
        self.apply_rendering(act);
        settings::settings_changed(self, drop_edits);
        for problem in problems {
            self.toast(Tone::Danger, problem);
        }
    }

    /// Apply live rendering preferences (`vsync`, `frame_rate_cap`, `scroll_speed_pct`,
    /// `smooth_scrolling`, `emulate_media`) to the running Weft window immediately.
    pub fn apply_rendering(&self, act: &mut Act) {
        let r = &self.shell.rendering_prefs;
        act.set_pacing(pacing(r));
        act.set_wheel(ui::wheel_for(r.scroll_speed_pct, r.smooth_scrolling));
        let (light, dark) = self.shell.appearance.themes();
        match r.emulate_media {
            ::settings::rendering::MediaEmulation::None => {
                act.set_themes(light, dark);
                act.set_scheme(self.shell.appearance.theme.choice());
                act.set_reduced_motion(false);
            }
            ::settings::rendering::MediaEmulation::ForceLight => {
                act.set_themes(light, dark);
                act.set_scheme(weft::SchemeChoice::Light);
            }
            ::settings::rendering::MediaEmulation::ForceDark => {
                act.set_themes(light, dark);
                act.set_scheme(weft::SchemeChoice::Dark);
            }
            ::settings::rendering::MediaEmulation::ReducedMotion => {
                act.set_reduced_motion(true);
            }
            ::settings::rendering::MediaEmulation::MoreContrast => {
                act.set_themes(light.more_contrast(), dark.more_contrast());
            }
        }
    }

    /// Show `msg` as a toast, keep it in notification history, and record a redacted structured
    /// log entry (also in Penta's log file when `Settings -> Logs -> Write to file` is on).
    pub fn toast(&mut self, tone: Tone, msg: impl Into<String>) {
        let msg = ui::text::sanitize_display(msg);
        let level = match tone {
            Tone::Danger => domain::AppLogLevel::Error,
            Tone::Warning => domain::AppLogLevel::Warn,
            Tone::Success | Tone::Accent | Tone::Neutral => domain::AppLogLevel::Info,
        };
        if let Some(entry) = self.shell.app_logs.push(
            host::now_ms(),
            level,
            "penta::desktop",
            &msg,
            std::collections::BTreeMap::new(),
        ) && settings::logs_write_to_file(self)
        {
            ::host::diag::log(level, &entry.target, &entry.message);
        }
        self.shell.push_note(tone, msg.clone());
        self.toasts.push(tone, msg);
    }

    /// Tells of an agent's turn or question by a notification of the system, with the words of the
    /// keys `title` and `body`, as Settings › Agents › Notifications allows.
    pub fn notify_agent(&self, title: &str, body: &str, needs_attention: bool) {
        let prefs = settings::agent_notification_prefs(self);
        let in_front = self.shell.job_ended.in_front();
        if !shell::job_ended::tells_of_agent(&prefs, needs_attention, in_front) {
            return;
        }
        let (title, body) = (self.text(title), self.text(body));
        self.later(std::time::Duration::ZERO, move |app, act| {
            act.notify("penta-agent", title, body);
            // Only a return to the window takes the mark away.
            if needs_attention && !app.shell.job_ended.in_front() {
                act.set_badge("!");
                app.shell.job_ended.marked();
            }
        });
    }

    /// A headless run (a script, `--snap`): what it shows must not change from run to run.
    pub fn headless(&self) -> bool {
        self.inline
    }

    /// Runs `done` on the UI thread once `wait` has passed. A headless run does not wait: it
    /// runs every task where it is asked for, and a sleep there would hold its one thread.
    pub fn later(
        &self,
        wait: std::time::Duration,
        done: impl FnOnce(&mut App, &mut Act) + Send + 'static,
    ) {
        let wait = if self.inline {
            std::time::Duration::ZERO
        } else {
            wait
        };
        self.spawn(
            async move { tokio::time::sleep(wait).await },
            move |app, act, ()| done(app, act),
        );
    }

    /// Run `fut` on the host's tokio runtime, then `done(state, act, output)` on the UI thread.
    /// Does nothing without a workspace or before setup.
    pub fn spawn<T: Send + 'static>(
        &self,
        fut: impl Future<Output = T> + Send + 'static,
        done: impl FnOnce(&mut App, &mut Act, T) + Send + 'static,
    ) {
        let (Some(host), Some(ui)) = (&self.host, &self.ui) else {
            return;
        };
        let epoch = self.workspace_epoch;
        // A read a pressed Refresh started counts as one of its reads, and so do those it
        // starts when it lands.
        let mut refresh = self.refresh.get();
        let of = refresh.here.then_some(refresh.id);
        if of.is_some() {
            refresh.open += 1;
            self.refresh.set(refresh);
        }
        let done = move |app: &mut App, act: &mut Act, out: T| {
            app.read_ended(of, |app| done(app, act, out));
        };
        if self.inline {
            let out = host.runtime().block_on(fut);
            ui.send(move |app: &mut App, act| {
                if app.workspace_epoch == epoch {
                    done(app, act, out);
                }
            });
            return;
        }
        let ui = ui.clone();
        host.runtime().spawn(async move {
            let out = fut.await;
            ui.send(move |app: &mut App, act| {
                if app.workspace_epoch == epoch {
                    done(app, act, out);
                }
            });
        });
    }

    /// Refresh was pressed: `read` starts the pane's reads. When the last of them has ended
    /// a toast says so, unless one of them failed ([`App::read_failed`]): the data is often the
    /// same as before, and a button after which nothing changes looks broken. The panes also
    /// read on their own, which says nothing.
    pub fn refreshing(&mut self, read: impl FnOnce(&mut App)) {
        // Without a workspace there is nothing to read.
        if self.host.is_none() {
            return read(self);
        }
        let id = self.refresh.get().id.wrapping_add(1);
        self.refresh.set(Refresh {
            id,
            here: true,
            ..Refresh::default()
        });
        read(self);
        self.answer_refresh();
    }

    /// A read failed: a Refresh that waits on it is not answered. The pane says what failed.
    pub fn read_failed(&mut self) {
        let mut refresh = self.refresh.get();
        if refresh.here {
            refresh.failed = true;
            self.refresh.set(refresh);
        }
    }

    /// Runs what a read does on landing, as part of the Refresh `of` when it is still the last.
    fn read_ended(&mut self, of: Option<u64>, done: impl FnOnce(&mut App)) {
        let mut refresh = self.refresh.get();
        if of != Some(refresh.id) {
            return done(self);
        }
        refresh.here = true;
        self.refresh.set(refresh);
        done(self);
        let mut refresh = self.refresh.get();
        refresh.open -= 1;
        self.refresh.set(refresh);
        self.answer_refresh();
    }

    fn answer_refresh(&mut self) {
        let mut refresh = self.refresh.get();
        refresh.here = false;
        self.refresh.set(refresh);
        if refresh.open == 0 && !refresh.failed {
            self.toast(Tone::Neutral, self.text("shell.main.refreshed"));
        }
    }

    /// Go to `pane` where it is open; else put it in its group's island, or in a new tab.
    pub fn open_pane(&mut self, act: &mut Act, pane: impl Into<panes::Block>) {
        self.shell.reveal(pane);
        self.opened_active(act);
    }

    /// The open workspace's host for a top-bar tool; without one, says so instead of doing
    /// nothing.
    pub(crate) fn tool_host(&mut self) -> Option<Arc<Host>> {
        if self.host.is_none() {
            self.toast(Tone::Warning, self.text("shell.main.no_workspace"));
        }
        self.host.clone()
    }

    pub fn toggle_proxy(&mut self) {
        let Some(host) = self.tool_host() else {
            return;
        };
        if self.proxy_busy {
            return;
        }
        self.proxy_busy = true;
        if self.proxy_addr.is_some() {
            let back = shell::system_proxy::turn_off(Arc::clone(&self.mac_proxy));
            let stop = host.stop_proxy();
            // While the Mac still uses the proxy, stopping it would cut every app off.
            let stop = async move {
                let back = back.await?;
                stop.await;
                Ok::<_, shell::system_proxy::Fault>(back)
            };
            self.spawn(stop, |app, _, result| {
                app.proxy_busy = false;
                let back = match result {
                    Ok(back) => back,
                    Err(e) => return app.mac_proxy_failed(&e),
                };
                app.proxy_addr = None;
                app.toast(Tone::Neutral, app.text("shell.main.proxy_stopped"));
                app.mac_proxy_left(&back);
                intercept::refresh(app);
                websockets::refresh_proxy(app);
            });
        } else {
            self.spawn(host.start_proxy(), |app, _, result| {
                app.proxy_busy = false;
                match result {
                    Ok(addr) => {
                        app.toast(
                            Tone::Success,
                            app.format("shell.main.proxy_listening", &[("addr", &addr)]),
                        );
                        app.proxy_addr = Some(addr);
                        intercept::refresh(app);
                        websockets::refresh_proxy(app);
                    }
                    Err(e) => app.toast(
                        Tone::Danger,
                        app.format("shell.main.proxy_failed", &[("e", &e)]),
                    ),
                }
            });
        }
    }

    /// A workspace event from the bus bridge.
    pub fn on_event(&mut self, act: &mut Act, ev: WorkspaceEvent) {
        panes::on_event(self, act, &ev);
    }

    /// Before the window closes or the app quits: `true`, with everything shut down, when no
    /// unsaved file is lost and, when it is `by_person`, no plugin job runs and the Mac is off
    /// the proxy. Else the person is asked or told, and [`App::leave`] goes on when they agree.
    fn may_exit(&mut self, act: &mut Act, to: &files::Leave, by_person: bool) -> bool {
        if self.exited {
            return true;
        }
        files::forget_answers(self);
        if !self.nothing_lost(act, to, !by_person) || (by_person && !self.mac_proxy_lets_go()) {
            return false;
        }
        self.shutdown_for_exit();
        true
    }

    /// Whether `to` throws away no unsaved file and, unless it may `stop_jobs`, stops no
    /// running plugin job. Else the person is asked.
    fn nothing_lost(&mut self, act: &mut Act, to: &files::Leave, stop_jobs: bool) -> bool {
        files::may_leave(self, act, to, stop_jobs)
            && (stop_jobs
                || match to {
                    files::Leave::Window => panes::extensions::confirm_exit(self, act, false),
                    files::Leave::Quit => panes::extensions::confirm_exit(self, act, true),
                    files::Leave::Workspace(folder) => {
                        panes::extensions::confirm_switch(self, act, folder)
                    }
                    files::Leave::File(_) | files::Leave::NewWorkspace => true,
                })
    }

    /// Do `to`, asking first about what it throws away.
    pub(crate) fn ask_to_leave(&mut self, act: &mut Act, to: files::Leave) {
        files::forget_answers(self);
        self.leave(act, to, false);
    }

    /// Do `to`, or go on with it after an answer. Each time, what the person has not answered
    /// for yet is asked about: a file may have been edited while another question was open.
    pub(crate) fn leave(&mut self, act: &mut Act, to: files::Leave, stop_jobs: bool) {
        if !self.nothing_lost(act, &to, stop_jobs) {
            return;
        }
        match to {
            files::Leave::File(path) => files::close(self, &path),
            files::Leave::Window => {
                if self.shut_down_by_person() {
                    act.close();
                }
            }
            files::Leave::Quit => {
                if self.shut_down_by_person() {
                    act.quit();
                }
            }
            files::Leave::Workspace(folder) => self.enter_workspace(act, folder),
            files::Leave::NewWorkspace => self.create_workspace(act),
        }
    }

    /// Shut down, unless the Mac still needs the proxy.
    fn shut_down_by_person(&mut self) -> bool {
        let free = self.mac_proxy_lets_go();
        if free {
            self.shutdown_for_exit();
        }
        free
    }

    /// Flush pending Repeater edits, stop the plugin jobs (waiting for their teardown) and
    /// shut the workspace's services down, before the app exits.
    pub fn shutdown_for_exit(&mut self) {
        if std::mem::replace(&mut self.exited, true) {
            return;
        }
        panes::repeater::flush_and_wait(self);
        panes::organizer::flush_pending(self);
        panes::note::flush_pending(self);
        panes::findings::flush_pending(self);
        panes::extensions::stop_running_jobs(&self.extensions);
        self.stop_server = None;
        let mac_is_back = self.mac_proxy.leave().is_ok();
        if let Some(old_host) = self.host.take() {
            agent::shutdown(&mut self.agent, &old_host);
            shutdown_host_services(old_host);
        }
        // With its connections closed, the proxy no longer uses up what starting a program takes.
        if !mac_is_back && let Err(e) = self.mac_proxy.leave() {
            eprintln!("this Mac's proxy settings were not put back: {e:?}");
        }
    }

    /// Tells, once, of old secret files that stayed in the workspace folder.
    fn tell_secrets_left(&mut self) {
        let left = self
            .host
            .as_ref()
            .map(|host| host.secrets_left.clone())
            .unwrap_or_default();
        for proxy::LeftBehind { path, why } in left {
            let path = path.display().to_string();
            let (key, why) = match why {
                proxy::Left::Differs => ("shell.main.secrets_left", String::new()),
                proxy::Left::UnnamedCertificate => ("shell.main.secrets_unnamed", String::new()),
                proxy::Left::Unreadable(why) => ("shell.main.secrets_unread", why),
                proxy::Left::OtherOwner => ("shell.main.secrets_other_owner", String::new()),
                proxy::Left::OtherHome => ("shell.main.secrets_other_home", String::new()),
            };
            let words = self.format(key, &[("path", &path), ("why", &why)]);
            self.toast(Tone::Warning, words);
        }
    }

    /// Go to the workspace of `folder`, asking first about unsaved files and running jobs.
    pub fn switch_workspace(&mut self, act: &mut Act, folder: PathBuf) {
        self.ask_to_leave(act, files::Leave::Workspace(folder));
    }

    /// Switch the active workspace in-process: cleanly shut down services on the old host,
    /// open `folder`, record it in `~/.penta/desktop.json`, reset pane states, re-subscribe
    /// the event bus bridge, resume the REST API if enabled, and refresh visible panes.
    fn enter_workspace(&mut self, act: &mut Act, folder: PathBuf) {
        panes::repeater::flush_and_wait(self);
        panes::organizer::flush_pending(self);
        panes::note::flush_pending(self);
        panes::findings::flush_pending(self);
        if !self.inline {
            backend::trust::adopt_used_workspaces();
        }
        let new_host = match Host::open(&folder) {
            Ok(host) => Arc::new(host),
            Err(err) => {
                self.shell.workspace_gate_error = Some(shell::GateError {
                    field: shell::GateField::Open,
                    message: self.format("shell.main.open_failed", &[("err", &err)]),
                });
                if !self.shell.workspace_gate_open {
                    self.toast(
                        Tone::Danger,
                        self.format("shell.main.open_failed", &[("err", &err)]),
                    );
                }
                return;
            }
        };

        // Before anything of the old workspace ends: its proxy may have to stay.
        match self.mac_proxy.turn_off() {
            Ok(back) => self.mac_proxy_left(&back),
            Err(e) => return self.mac_proxy_failed(&e),
        }
        let left = self.host.as_ref().map(|h| {
            (
                h.folder.canonicalize().unwrap_or_else(|_| h.folder.clone()),
                h.name().to_owned(),
            )
        });
        let abandoned = panes::extensions::stop_running_jobs(&self.extensions);
        if let Some(old_host) = self.host.take() {
            agent::shutdown(&mut self.agent, &old_host);
            shutdown_host_services(old_host);
        }
        if !abandoned.is_empty() {
            self.toast(
                Tone::Warning,
                self.format(
                    "shell.main.left_behind",
                    &[("names", &abandoned.join(", "))],
                ),
            );
        }

        let canonical_folder = new_host
            .folder
            .canonicalize()
            .unwrap_or_else(|_| new_host.folder.clone());
        if !self.inline
            && let Some(cfg_path) = desktop_config_path()
        {
            let mut catalog = WorkspaceCatalog::load(&cfg_path);
            catalog.select(&canonical_folder, new_host.name(), host::now_ms());
            if let Some((folder, name)) = &left {
                catalog.keep(folder, name, host::now_ms());
            }
            if let Err(err) = catalog.save(&cfg_path) {
                eprintln!("could not save Penta desktop config: {err}");
            }
            self.shell.workspace_recent = catalog.list_recent().to_vec();
        } else {
            let mut catalog = WorkspaceCatalog {
                recent: std::mem::take(&mut self.shell.workspace_recent),
                ..WorkspaceCatalog::default()
            };
            catalog.select(&canonical_folder, new_host.name(), host::now_ms());
            if let Some((folder, name)) = &left {
                catalog.keep(folder, name, host::now_ms());
            }
            self.shell.workspace_recent = catalog.list_recent().to_vec();
        }

        let new_name = new_host.name().to_owned();
        self.workspace_epoch = self.workspace_epoch.wrapping_add(1);
        self.host = Some(Arc::clone(&new_host));
        self.tell_secrets_left();
        self.open_error = None;
        self.proxy_addr = None;
        self.proxy_busy = false;
        self.reset_pane_states();
        // The log names the targets worked on, and an export of it goes into the open
        // workspace: nothing of the one left behind stays.
        self.shell.app_logs.clear();
        // What was opening is ended with the workspace left, and its answer is not waited for.
        self.shell.opening_browser = false;
        self.shell.workspace_gate_open = false;
        self.shell.workspace_gate_error = None;
        self.shell.workspace_create_path.clear();
        self.shell.workspace_create_path_chosen = false;
        self.shell.workspace_create_name.clear();

        shell::footer::refresh(self);
        shell::refresh_accounts(self);
        if let Some(ui) = self.ui.as_ref() {
            start_bus_bridge(&new_host, ui, self.workspace_epoch);
            if !self.inline {
                shell::footer::watch(&new_host, ui, self.workspace_epoch);
            }
        }
        if !self.inline {
            let rest_host = Arc::clone(&new_host);
            self.spawn(rest_host.resume_rest_api(), |app, _, res| {
                if let Err(err) = res {
                    app.toast(
                        Tone::Warning,
                        app.format("shell.main.rest_not_resumed", &[("err", &err)]),
                    );
                }
            });
        }

        self.enter_workspace_tabs(act);
        self.toast(
            Tone::Success,
            self.format("shell.main.switched", &[("name", &new_name)]),
        );
        authz::announce_live(self);
        panes::settings::trust::announce(self);
    }

    fn reset_pane_states(&mut self) {
        self.history = history::State::default();
        self.intercept = intercept::State::default();
        self.phone = shell::phone::State::default();
        self.repeater = repeater::State::default();
        self.sitemap = sitemap::State::default();
        self.websockets = websockets::State::default();
        self.match_replace = match_replace::State::default();
        self.target_scope = scope::State::default();
        self.issues = issues::State::default();
        self.reverse = reverse::State::default();
        self.intruder = intruder::State::default();
        self.decoder = decoder::State::default();
        self.comparer = comparer::State::default();
        self.sequencer = sequencer::State::default();
        self.logger = history::State::new(history::Log::Logger);
        self.organizer = organizer::State::default();
        self.message = panes::message::State::default();
        self.decoded = None;
        self.sessions = sessions::State::default();
        self.authz = authz::State::default();
        self.collaborator = collaborator::State::default();
        self.poc = poc::State::default();
        self.scans = scans::State::default();
        self.dashboard = dashboard::State::default();
        self.findings = findings::State::default();
        self.graph = graph::State::default();
        self.workflows = workflows::State::default();
        self.protect = protect::State::default();
        self.agent = agent::State::default();
        self.tools = tools::State::default();
        self.extensions = extensions::State::default();
        self.notes = notes::State::default();
        // The panel's width and visibility belong to the window, not the workspace.
        let panel = (self.files.panel_open, self.files.panel_w);
        self.files = files::State::default();
        files::restore_panel(self, panel.0, panel.1);
        self.note = note::State::default();
        self.terminal = terminal::State::default();
        self.scope = settings::State::default();
        self.code_review = code_review::State::default();
        self.bench = bench::State::default();
        self.dynamic_re = dynamic_re::State::default();
        self.blue_crypto = blue_crypto::State::default();
        self.privacy = privacy::State::default();
        self.policy_grc = policy_grc::State::default();
    }
}

/// Forward every workspace `EventBus` notification to `App::on_event` on the UI thread, while
/// the workspace of `epoch` is the open one: an event of a workspace switched away from (its
/// services stopping) never reaches the next one's panes. When the bridge falls behind and the
/// bus drops events, the panes kept live by them read their data again.
impl ui::UiState for App {
    fn open_overflow(&self) -> Option<&str> {
        self.shell.overflow.as_deref()
    }

    fn set_open_overflow(&mut self, key: Option<String>) {
        self.shell.overflow = key;
    }

    fn toast(&mut self, tone: Tone, words: String) {
        App::toast(self, tone, words);
    }
}

fn start_bus_bridge(host: &Host, ui: &Proxy<App>, epoch: u64) {
    authz::follow_live(host, ui, epoch);
    shell::stop::watch_signed_scope(host, ui, epoch);
    let mut rx = host.bus().subscribe();
    let bridge = ui.clone();
    host.runtime().spawn(async move {
        loop {
            match rx.recv().await {
                Ok(ev) => bridge.send(move |app: &mut App, act| {
                    if app.workspace_epoch == epoch {
                        app.on_event(act, ev);
                    }
                }),
                Err(RecvError::Lagged(_)) => bridge.send(move |app: &mut App, _| {
                    if app.workspace_epoch == epoch {
                        panes::on_lag(app);
                    }
                }),
                Err(RecvError::Closed) => break,
            }
        }
    });
    host.listen_for_callbacks();
}

/// Stop every active network listener, background task, and PTY session owned by `old_host`
/// before dropping it on the calling (non-Tokio) thread.
fn shutdown_host_services(old_host: Arc<Host>) {
    old_host.runtime().block_on(async {
        old_host.close_phone();
        // Before the proxy goes, so that what they send last is still recorded.
        old_host.account_browsers.end().await;
        if let Some(proxy) = old_host.proxy.lock().await.take() {
            proxy.shutdown().await;
        }
        if let Some(lab) = old_host.active_lab.lock().await.take() {
            lab.shutdown();
        }
        if let Some(mut socks5) = old_host.active_socks5.lock().await.take() {
            socks5.shutdown().await;
        }
        if let Some(mut oast) = old_host.active_oast.lock().await.take() {
            oast.shutdown().await;
        }
        if let Some(mut oast_dns) = old_host.active_oast_dns.lock().await.take() {
            oast_dns.shutdown().await;
        }
        if let Some(mut oast_smtp) = old_host.active_oast_smtp.lock().await.take() {
            oast_smtp.shutdown().await;
        }
        old_host.callback_server.shutdown().await;
        old_host.pty_sessions.lock().await.clear();
        if old_host.get_rest_api_status().running {
            let saved_rest_kv = old_host.store.get_kv("rest_api_config").ok().flatten();
            let _ = old_host.set_rest_api_enabled(false, None).await;
            if let Some(raw) = saved_rest_kv {
                let _ = old_host
                    .store
                    .set_kv("rest_api_config", &raw, host::now_ms());
            }
        }
    });
    if let Ok(mut stops) = old_host.sequencer_stops.lock() {
        for flag in stops.values() {
            flag.store(true, Ordering::Relaxed);
        }
        stops.clear();
    }
    if let Ok(mut controls) = old_host.intruder_controls.lock() {
        for control in controls.values() {
            control.stop();
        }
        controls.clear();
    }
    if let Ok(mut ws) = old_host.ws_sessions.lock() {
        ws.clear();
    }
    old_host.authz.set(false);
    old_host.stop_scan_tasks();
    drop(old_host);
}

fn view(app: &App, cx: &Cx) -> El<App> {
    i18n::sync(cx);
    app.look_at_front(cx);
    let t = cx.theme();
    let top = shell::top_bar(app, cx);
    let stage = shell::stage(app, cx);
    let footer = shell::footer::footer(app, cx);
    // The palette last: it opens over any other popup, which stays open under it.
    let popups: Vec<El<App>> = shell::workspace_gate(app, cx)
        .into_iter()
        .chain(panes::settings::dialog(app, cx))
        .chain(panes::message::overlay(app, cx))
        .chain(panes::editor::decoded::dialog(app, cx))
        .chain(panes::editor::tags::dialog(app, cx))
        .chain(shell::palette(app, cx))
        .chain(files::dialog(app, cx))
        .chain(crash_notice::dialog(app, cx))
        .collect();
    let toasts = toast_stack(app, cx);
    let hud = frame_stats_hud(app, cx);
    col()
        .key("shell")
        .w_full()
        .h_full()
        .fill(t.colors.page)
        .children(toasts)
        .children(hud)
        .children(panes::protect::vault_clock(app))
        .child(top)
        .child(stage)
        .children(footer)
        .children(popups)
}

/// Compact non-focusable top-right frame-stats HUD overlay shown when
/// `Settings -> Rendering -> Frame rendering stats overlay` is enabled.
fn frame_stats_hud(app: &App, cx: &Cx) -> Option<El<App>> {
    if !app.shell.rendering_prefs.show_frame_stats_hud {
        return None;
    }
    let t = cx.theme();
    let tk = ui::Tokens::of(t);
    let (w, _) = cx.size();
    let snap = app.shell.perf_monitor.summary();
    let label = cx.format(
        "shell.main.frame_stats",
        &[
            ("fps", &format!("{:.0}", snap.current_fps)),
            ("avg", &format!("{:.1}", snap.avg_frame_ms)),
            ("p95", &format!("{:.1}", snap.p95_frame_ms)),
            ("frames", &snap.frame_count),
        ],
    );
    Some(
        weft::overlay()
            .key("shell-frame-hud")
            .role(Role::Status)
            .label(cx.text("shell.main.frame_stats_name"))
            .no_focus()
            .press_through(true)
            .anchor_rect(weft::Rect::new(
                w - tk.inset,
                tk.bar_h + ui::space::SM,
                0.0,
                0.0,
            ))
            .placement(
                weft::Placement::default()
                    .side(weft::Side::Bottom)
                    .cross(weft::Cross::End)
                    .gap(0.0),
            )
            .child(
                row()
                    .pad_xy(ui::space::SM, ui::space::XS)
                    .radius(tk.radius.control)
                    .fill(t.colors.raised)
                    .border(1.0, t.colors.line)
                    .child(ui::text::caption(t, label)),
            ),
    )
}

/// How long a toast stays, in seconds: a warning or a failure longer, to be read.
const TOAST_STAY: f32 = 5.0;
const TOAST_STAY_LONG: f32 = 9.0;
/// How many show at once; the rest wait.
const TOASTS_SHOWN: usize = 4;
/// A toast's width: its words wrap inside it.
const TOAST_W: f32 = 360.0;
/// How often a running toast's time is counted, in seconds. A count that takes none off the
/// screen runs no view, so this is the lateness of a toast that goes, not a redraw rate.
const TOAST_TICK: f32 = 0.5;

/// The pressed Refresh and what is left of it.
#[derive(Clone, Copy, Debug, Default)]
struct Refresh {
    id: u64,
    /// Its reads that have not ended.
    open: u32,
    failed: bool,
    /// What runs now is part of it, so a read started now is one of its reads.
    here: bool,
}

/// One notice in the corner.
#[derive(Clone, Debug, PartialEq)]
struct ToastItem {
    id: u64,
    tone: Tone,
    text: String,
    left: f32,
}

/// The notices that show, oldest first (the newest at the bottom), and the ones that wait. Time stands still while the
/// pointer is on them.
#[derive(Debug, Default)]
pub struct ToastQueue {
    items: Vec<ToastItem>,
    next: u64,
    hovered: bool,
}

impl ToastQueue {
    fn push(&mut self, tone: Tone, text: String) {
        let left = match tone {
            Tone::Warning | Tone::Danger => TOAST_STAY_LONG,
            _ => TOAST_STAY,
        };
        // The same words again are the same news: the toast that says them stays longer, and
        // no copy of it covers more of the pane.
        if let Some(same) = self
            .items
            .iter_mut()
            .find(|i| i.tone == tone && i.text == text)
        {
            same.left = left;
            return;
        }
        self.next += 1;
        self.items.push(ToastItem {
            id: self.next,
            tone,
            text,
            left,
        });
    }

    fn shown(&self) -> &[ToastItem] {
        &self.items[..self.items.len().min(TOASTS_SHOWN)]
    }

    /// Closes toast `id`. It is closed with the pointer on its button, and the stack under the
    /// pointer changes (or goes) without a hover-leave, so the pause ends here.
    fn dismiss(&mut self, id: u64) {
        self.items.retain(|i| i.id != id);
        self.hovered = false;
    }

    /// Lets `seconds` go by for the toasts that show; those that ran out go. Whether the
    /// toasts on the screen changed: the time left is not drawn.
    fn tick(&mut self, seconds: f32) -> bool {
        if self.hovered {
            return false;
        }
        let before = self.items.len();
        for item in self.items.iter_mut().take(TOASTS_SHOWN) {
            item.left -= seconds;
        }
        let mut at = 0;
        self.items.retain(|i| {
            at += 1;
            at > TOASTS_SHOWN || i.left > 0.0
        });
        self.items.len() != before
    }
}

/// The toasts, bottom right above the status bar and the room of a pane's action bar, newest at
/// the bottom: each wraps its words to as many lines as they need and has a close button.
fn toast_stack(app: &App, cx: &Cx) -> Option<El<App>> {
    let shown = app.toasts.shown();
    if shown.is_empty() {
        return None;
    }
    let t = cx.theme();
    let tk = ui::Tokens::of(t);
    let (w, h) = cx.size();
    let mut stack = col().w(TOAST_W).gap(ui::space::SM);
    for item in shown {
        let (glyph, ink) = match item.tone {
            Tone::Success => (shell::icons::verified_check(), t.colors.success),
            Tone::Warning => (shell::icons::shield_warning(), t.colors.warning),
            Tone::Danger => (shell::icons::shield_warning(), t.colors.danger),
            Tone::Neutral | Tone::Accent => (shell::icons::info_circle(), t.colors.text_muted),
        };
        let id = item.id;
        let key = format!("shell-toasts:{id}");
        let close = (tk.chrome_h - 2.0 * ui::space::XS).min(tk.text.body.line + ui::space::XS);
        stack = stack.child(
            row()
                .key(key.as_str())
                .role(match item.tone {
                    Tone::Warning | Tone::Danger => Role::Alert,
                    _ => Role::Status,
                })
                .label(item.text.as_str())
                .w_full()
                .pad_edges(weft::Edges {
                    top: ui::space::MD,
                    right: ui::space::SM,
                    bottom: ui::space::MD,
                    left: ui::space::MD,
                })
                .gap(ui::space::SM)
                .align(Align::Start)
                .radius(tk.radius.control)
                .fill(t.colors.raised)
                .border(1.0, ink.with_alpha(0.4))
                .child(
                    el().h(tk.text.body.line)
                        .shrink(0.0)
                        .center()
                        .child(icon(glyph).size(tk.icon).color(ink).el()),
                )
                .child(
                    ui::text::body(t, item.text.as_str())
                        .color(t.colors.text_strong)
                        .grow(1.0)
                        .min_w(0.0),
                )
                .child(
                    ui::pill_close_button(
                        cx,
                        &format!("{key}:close"),
                        cx.text("shell.main.close_notification"),
                        close,
                        shell::icons::close(),
                    )
                    .on_press(move |s: &mut App| s.toasts.dismiss(id)),
                ),
        );
    }
    stack = stack.on_hover_with(|s: &mut App, _, on| s.toasts.hovered = on);
    if !app.toasts.hovered {
        stack = stack.on_interval_with(TOAST_TICK, |s: &mut App, a| {
            if !s.toasts.tick(a.elapsed()) {
                a.view_unchanged();
            }
        });
    }
    // An overlay that takes no focus and lets presses outside it through: it covers what is
    // under it without being part of the layout, and keys stay where they were.
    Some(
        weft::overlay()
            .key("shell-toasts")
            .role(Role::Group)
            .label(cx.text("shell.main.notifications"))
            .live(Live::Polite)
            .no_focus()
            .press_through(true)
            .anchor_rect(weft::Rect::new(
                w - tk.inset,
                h - shell::footer::height(app, cx) - ui::action_bar_h(t) - tk.inset,
                0.0,
                0.0,
            ))
            .placement(
                weft::Placement::default()
                    .side(weft::Side::Top)
                    .cross(weft::Cross::End)
                    .gap(0.0),
            )
            .child(stack),
    )
}

/// Setup: themes, pacing, window, shortcuts, the UI proxy, the bus bridge and the first tab.
fn setup(rt: &mut Runtime<App>, headless: bool) {
    rt.set_fonts(ui::fonts());
    if let Ok(catalogs) = i18n::catalogs() {
        rt.set_catalogs(catalogs.clone());
    }
    let appearance = rt.state().shell.appearance;
    rt.set_locale_override(appearance.language.locales());
    let (light, dark) = appearance.themes();
    rt.set_themes(light, dark);
    rt.set_scheme(appearance.theme.choice());
    let rendering = rt.state().shell.rendering_prefs.clone();
    rt.set_pacing(pacing(&rendering));
    rt.set_wheel(ui::wheel_for(
        rendering.scroll_speed_pct,
        rendering.smooth_scrolling,
    ));
    rt.set_window_options(
        WindowOptions::default()
            .full_size_content()
            .traffic_lights(shell::traffic_lights().0, shell::traffic_lights().1)
            .min_size(ui::MIN_WINDOW.0, ui::MIN_WINDOW.1)
            .remember("main"),
    );
    let kb = rt.state().shell.keyboard_prefs.clone();
    rt.set_shortcuts(shell::shortcuts_for(&kb));
    rt.on_key_window(|app: &mut App, act, ev| shell::dispatch_key_window(app, act, ev));
    rt.state().shell.keys_bound(&kb);
    rt.set_menu_bar(shell::menu_bar);
    if !headless {
        if !kb.global_toggle_hotkey.trim().is_empty()
            && let Ok(chord) = ::settings::keymap::KeyChord::parse(&kb.global_toggle_hotkey, false)
            && let Some(spec) = chord.to_weft_chord(kb.swap_ctrl_cmd)
        {
            let _ = rt.register_hotkey(&spec, |_: &mut App, act| act.show_main_window());
        }
        if !kb.quick_terminal_hotkey.trim().is_empty()
            && let Ok(chord) = ::settings::keymap::KeyChord::parse(&kb.quick_terminal_hotkey, false)
            && let Some(spec) = chord.to_weft_chord(kb.swap_ctrl_cmd)
        {
            let _ = rt.register_hotkey(&spec, |app: &mut App, act| {
                act.show_main_window();
                app.open_pane(act, Pane::Terminal);
            });
        }
    }
    rt.on_file_choice(|app: &mut App, act, choice| {
        if choice.tag.starts_with("shell-") {
            app.on_shell_file_choice(act, choice);
        } else {
            panes::on_file_choice(app, act, choice);
        }
    });
    // Flush pending Repeater edits and cleanly shut down background services (proxy, lab, PTY,
    // ACP agents, REST API) before the window exits.
    // With unsaved files or plugin jobs running, the operator is asked first (the jobs are
    // stopped, waiting for their teardown, only after they agree). A system logout or shutdown
    // is held back for unsaved files only.
    rt.on_close_request(|app: &mut App, act| app.may_exit(act, &files::Leave::Window, true));
    rt.on_focus_lost(|app: &mut App, _| app.shell.job_ended.left());
    rt.on_notification_permission(|app: &mut App, _, answer| app.shell.job_ended.answered(answer));
    rt.on_quit(|app: &mut App, act, reason| {
        let by_person = matches!(reason, weft::QuitReason::User);
        app.may_exit(act, &files::Leave::Quit, by_person)
    });
    let ui = rt.proxy();
    if !headless && let Some(dir) = ::host::stop::runtime_dir() {
        let server_ui = ui.clone();
        ui.send(
            move |app: &mut App, _| match shell::stop::StopServer::start(dir, server_ui) {
                Ok(server) => app.stop_server = Some(server),
                Err(e) => app.toast(
                    Tone::Warning,
                    app.format("shell.main.stop_unreachable", &[("e", &e)]),
                ),
            },
        );
    }
    shell::system_proxy::watch(&rt.state().mac_proxy, ui.clone());
    if let Some(host) = rt.state().host.clone() {
        start_bus_bridge(&host, &ui, rt.state().workspace_epoch);
        ui.send(|app: &mut App, _| {
            authz::announce_live(app);
            panes::settings::trust::announce(app);
        });
        if !headless {
            shell::footer::watch(&host, &ui, rt.state().workspace_epoch);
            let ui_hb = ui.clone();
            let hb_epoch = rt.state().workspace_epoch;
            let hb_store = host.store.clone();
            host.runtime().spawn(async move {
                let mins = tokio::task::spawn_blocking(move || {
                    ::agent::AssistantPrefs::load(&hb_store)
                        .ok()
                        .filter(|p| p.enabled && p.heartbeat_interval_mins > 0)
                        .map(|p| p.heartbeat_interval_mins)
                })
                .await
                .ok()
                .flatten();
                let Some(mins) = mins else { return };
                let period = std::time::Duration::from_secs(u64::from(mins) * 60);
                let mut tick =
                    tokio::time::interval_at(tokio::time::Instant::now() + period, period);
                tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
                loop {
                    tick.tick().await;
                    ui_hb.send(move |app: &mut App, act| {
                        if app.workspace_epoch != hb_epoch {
                            act.view_unchanged();
                            return;
                        }
                        let (errs, warns, _) = app.shell.app_logs.counts();
                        if errs > 0 {
                            app.toast(
                                Tone::Warning,
                                app.format(
                                    "shell.main.heartbeat",
                                    &[("errs", &errs), ("warns", &warns)],
                                ),
                            );
                        } else {
                            act.view_unchanged();
                        }
                    });
                }
            });
            let ui_rest = ui.clone();
            let resume = host.resume_rest_api();
            let epoch = rt.state().workspace_epoch;
            host.runtime().spawn(async move {
                if let Err(err) = resume.await {
                    ui_rest.send(move |app: &mut App, _| {
                        if app.workspace_epoch == epoch {
                            app.toast(
                                Tone::Warning,
                                app.format("shell.main.rest_not_resumed", &[("err", &err)]),
                            );
                        }
                    });
                }
            });
        }
    }
    let handle = ui.clone();
    ui.send(move |app: &mut App, act| {
        if !app.inline {
            let reload = handle.clone();
            app.settings_watch = app.settings.watch(move || {
                reload.send(|app: &mut App, act| app.reload_settings(act));
            });
        }
        app.ui = Some(handle);
        if !headless {
            crash_notice::check(app);
        }
        shell::footer::refresh(app);
        shell::refresh_accounts(app);
        if let Some((open, w)) = app.host.as_ref().and_then(|h| h.saved_files_panel()) {
            panes::files::restore_panel(app, open, w);
        }
        if app.shell.appearance.restore_tabs && app.restore_tabs() {
            app.opened_active(act);
        } else {
            app.open_pane(act, Pane::History);
        }
    });
    if headless {
        // Run the first tab's load and build its rows now, so a `--snap` shows them.
        for _ in 0..16 {
            if rt.run_proxied() == 0 {
                break;
            }
        }
        rt.finish_rows();
    }
}

/// The window's pacing as Settings › Rendering says: vsync, and the frame-rate cap for all
/// motion.
fn pacing(r: &shell::rendering::RenderingPrefs) -> Pacing {
    use ::settings::rendering::FrameRateCap;
    Pacing {
        vsync: if r.vsync { Vsync::On } else { Vsync::Off },
        unsteered_fps: None,
        max_fps: match r.frame_rate_cap {
            FrameRateCap::Display => None,
            FrameRateCap::Fps120 => Some(120),
            FrameRateCap::Fps60 => Some(60),
            FrameRateCap::Fps30 => Some(30),
        },
        ..Pacing::default()
    }
}

/// Children run in groups of their own, which the desktop's signals do not reach: a signal
/// that ends the window ends them first. The Mac is not left on a proxy that is gone.
fn end_on_signals(mac: Arc<shell::system_proxy::SystemProxy>) -> std::io::Result<()> {
    policy::stop::on_termination(move |signal| {
        if let Err(e) = mac.leave() {
            eprintln!("this Mac's proxy settings were not put back: {e:?}");
        }
        policy::stop::end_children();
        std::process::exit(128 + signal);
    })
}

fn main() -> Result<(), String> {
    ::host::diag::init("desktop");
    let args = Args::from_env()?;
    let headless = args.headless();
    let mac = if headless {
        shell::system_proxy::SystemProxy::detached()
    } else {
        shell::system_proxy::SystemProxy::of_this_mac()
    };
    end_on_signals(Arc::clone(&mac)).map_err(|e| format!("cannot watch for signals: {e}"))?;
    // A phone's port and a whole Mac's apps hold many connections, and the Finder allows 256
    // open descriptors.
    proxy::raise_open_file_limit();
    let mut app = App::new(&host::workspace_folder(), headless);
    app.mac_proxy = mac;
    args.launch_with("Penta", (1280.0, 800.0), app, view, move |rt| {
        setup(rt, headless)
    })
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use std::time::{Duration, Instant};

    use super::{App, ToastQueue};
    use crate::panes::Pane;
    use weft::Runtime;
    use weft::kit::Tone;

    fn until(rt: &mut Runtime<App>, what: &str, done: impl Fn(&App) -> bool) {
        let deadline = Instant::now() + Duration::from_secs(10);
        while !done(rt.state()) {
            assert!(Instant::now() < deadline, "timed out waiting for {what}");
            rt.run_proxied();
            std::thread::sleep(Duration::from_millis(5));
        }
    }

    /// A pressed Refresh is answered when its reads have ended, and never after one failed;
    /// the next read, which nobody pressed for, says nothing.
    #[test]
    fn a_refresh_answers_only_when_every_read_of_it_worked() {
        let temp = tempfile::tempdir().unwrap();
        let folder =
            crate::backend::workspace_catalog::create_workspace_dir(&temp.path().join("w"), "W")
                .unwrap();
        let mut rt = Runtime::new(
            App::new(&folder, true),
            crate::view,
            (1280.0, 800.0),
            1.0,
            false,
        );
        crate::setup(&mut rt, true);
        let dir = rt.state().host.as_ref().unwrap().workspace_dir.clone();
        let db = rusqlite::Connection::open(dir.join("workspace.sqlite")).unwrap();
        db.busy_timeout(Duration::from_secs(5)).unwrap();
        let panes = [
            (Pane::Organizer, "organizer-refresh", "organizer_items"),
            (
                Pane::Organizer,
                "organizer-refresh",
                "organizer_collections",
            ),
            (Pane::Sessions, "sessions-reload", "session_rules"),
            (Pane::SiteMap, "sitemap-refresh", "traffic_exchanges"),
        ];
        for (pane, refresh, table) in panes {
            let said = |a: &App| a.toasts.shown().iter().any(|t| t.text == "Refreshed.");
            let ended = |a: &App| a.refresh.get().open == 0;
            rt.update(|app, act| app.open_pane(act, pane));
            rt.run_proxied();
            let rename = |from: &str, to: &str| {
                db.execute_batch(&format!(
                    "PRAGMA legacy_alter_table=ON; ALTER TABLE {from} RENAME TO {to};"
                ))
                .unwrap();
            };
            rename(table, "gone");
            assert!(rt.press_key(refresh), "{refresh}");
            until(&mut rt, "the failure", ended);
            assert!(rt.state().refresh.get().failed, "{table}");
            rename("gone", table);
            assert!(!said(rt.state()), "{table}");
            if pane == Pane::Organizer {
                // Opening the pane reads it again with nobody pressing.
                rt.update(crate::panes::organizer::opened);
                let quiet = Instant::now() + Duration::from_millis(300);
                until(&mut rt, "the next read", |_| Instant::now() > quiet);
                assert!(!said(rt.state()), "nobody pressed Refresh");
            }
            // A press that works is answered.
            assert!(rt.press_key(refresh), "{refresh}");
            until(&mut rt, "the answer", said);
            rt.update(|app, _| app.toasts = ToastQueue::default());
        }
    }

    /// A browser opened from a message or a PoC starts the proxy, also when the browser itself
    /// then fails to open: the switch says so, and pressing it stops the proxy.
    #[test]
    fn a_browser_launch_that_started_the_proxy_shows_it_running() {
        let temp = tempfile::tempdir().unwrap();
        let folder =
            crate::backend::workspace_catalog::create_workspace_dir(&temp.path().join("w"), "W")
                .unwrap();
        let app = App::new(&folder, true);
        let mut rt = Runtime::new(app, crate::view, (1280.0, 800.0), 1.0, false);
        crate::setup(&mut rt, true);
        let host = rt.state().host.clone().unwrap();
        let port = std::net::TcpListener::bind("127.0.0.1:0")
            .unwrap()
            .local_addr()
            .unwrap()
            .port();
        host.runtime()
            .block_on(host.save_listener("127.0.0.1".to_string(), port))
            .unwrap();

        rt.update(|app, _| {
            let start = host.start_proxy();
            let launch = async move { start.await.and(Err::<(), _>("no browser".to_string())) };
            app.launch_browser(launch, |app, result| {
                app.toast(Tone::Danger, result.unwrap_err());
            });
        });
        until(&mut rt, "the launch", |a| !a.toasts.shown().is_empty());
        assert_eq!(rt.state().toasts.shown()[0].text, "no browser");
        assert_eq!(rt.state().proxy_addr, Some(format!("127.0.0.1:{port}")));

        rt.update(|app, _| app.toggle_proxy());
        until(&mut rt, "the stop", |a| a.proxy_addr.is_none());
        assert_eq!(host.runtime().block_on(host.proxy_addr()), None);
    }
}
