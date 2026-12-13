//! Penta's desktop front end on Weft: the app state the panes share, the window's setup, and
//! the root view (the shell in `shell`, the panes in `panes`).

mod backend;
mod host;
mod http_text;
mod panes;
mod shell;
mod theme;
mod ui;

use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::Ordering;

use penta_core::WorkspaceEvent;
use tokio::sync::broadcast::error::RecvError;
use weft::kit::{CommandModel, Toast, ToastPlace, ToastStack, Toasts, Tone};
use weft::{Act, Args, Cx, El, Pacing, Proxy, Runtime, Vsync, WindowOptions, col, el};

use crate::backend::workspace_catalog::{WorkspaceCatalog, desktop_config_path};
use crate::host::Host;
use crate::panes::{
    Pane, agent, authz, bench, blue_crypto, code_review, collaborator, comparer, dashboard,
    decoder, dynamic_re, extensions, findings, graph, history, intercept, intruder, logger, notes,
    organizer, poc, policy_grc, privacy, protect, repeater, scans, sequencer, sessions, settings,
    sitemap, terminal, tools, websockets, workflows,
};
use crate::shell::appearance::Appearance;

pub struct App {
    /// `None` only when the workspace failed to open (`open_error` says why).
    pub host: Option<Arc<Host>>,
    pub open_error: Option<String>,
    /// Set in setup; background tasks change state through it.
    pub ui: Option<Proxy<App>>,
    /// Tabs, splits, the top bar's popovers, the notifications and the appearance.
    pub shell: shell::State,
    pub palette: CommandModel,
    pub toasts: Toasts,
    /// `Some("127.0.0.1:8788")` while the proxy runs.
    pub proxy_addr: Option<String>,
    /// A start or stop of the proxy is in flight.
    pub proxy_busy: bool,
    pub history: history::State,
    pub intercept: intercept::State,
    pub repeater: repeater::State,
    pub sitemap: sitemap::State,
    pub websockets: websockets::State,
    pub intruder: intruder::State,
    pub decoder: decoder::State,
    pub comparer: comparer::State,
    pub sequencer: sequencer::State,
    pub logger: logger::State,
    pub organizer: organizer::State,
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
    pub terminal: terminal::State,
    /// The Settings pane.
    pub scope: settings::State,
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
}

impl App {
    /// The app over the workspace of `folder`; `inline` for headless runs (see [`App::spawn`]).
    pub fn new(folder: &Path, inline: bool) -> App {
        let (host, open_error) = match Host::open(folder) {
            Ok(host) => (Some(Arc::new(host)), None),
            Err(e) => (None, Some(e)),
        };
        let mut shell = shell::State::default();
        if let Some(raw) = host.as_ref().and_then(|h| h.saved_appearance()) {
            shell.appearance = Appearance::parse(&raw);
        }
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
        App {
            host,
            open_error,
            ui: None,
            shell,
            palette: CommandModel::new(),
            toasts: Toasts::new(4),
            proxy_addr: None,
            proxy_busy: false,
            history: history::State::default(),
            intercept: intercept::State::default(),
            repeater: repeater::State::default(),
            sitemap: sitemap::State::default(),
            websockets: websockets::State::default(),
            intruder: intruder::State::default(),
            decoder: decoder::State::default(),
            comparer: comparer::State::default(),
            sequencer: sequencer::State::default(),
            logger: logger::State::default(),
            organizer: organizer::State::default(),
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
            terminal: terminal::State::default(),
            scope: settings::State::default(),
            code_review: code_review::State::default(),
            bench: bench::State::default(),
            dynamic_re: dynamic_re::State::default(),
            blue_crypto: blue_crypto::State::default(),
            privacy: privacy::State::default(),
            policy_grc: policy_grc::State::default(),
            inline,
            workspace_epoch: 0,
        }
    }

    /// Show `msg` as a toast and keep it in the notification history.
    pub fn toast(&mut self, tone: Tone, msg: impl Into<String>) {
        let msg = ui::text::sanitize_display(msg);
        self.shell.push_note(tone, msg.clone());
        let mut toast = Toast::new(tone, msg);
        if !matches!(tone, Tone::Warning | Tone::Danger) {
            toast = toast.stay(3.6);
        }
        self.toasts.push(toast);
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

    /// Go to `pane` (its tab, focused) or open it in a new tab.
    pub fn open_pane(&mut self, act: &mut Act, pane: Pane) {
        self.shell.reveal(pane);
        self.opened_active(act);
    }

    /// The open workspace's host for a top-bar tool; without one, says so instead of doing
    /// nothing.
    pub(crate) fn tool_host(&mut self) -> Option<Arc<Host>> {
        if self.host.is_none() {
            self.toast(
                Tone::Warning,
                "No workspace is open. Open one from the workspace menu.",
            );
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
            self.spawn(host.stop_proxy(), |app, _, ()| {
                app.proxy_busy = false;
                app.proxy_addr = None;
                app.toast(Tone::Neutral, "Proxy stopped.");
                intercept::refresh(app);
                websockets::refresh_proxy(app);
            });
        } else {
            self.spawn(host.start_proxy(), |app, _, result| {
                app.proxy_busy = false;
                match result {
                    Ok(addr) => {
                        app.toast(Tone::Success, format!("Proxy listening on {addr}."));
                        app.proxy_addr = Some(addr);
                        intercept::refresh(app);
                        websockets::refresh_proxy(app);
                    }
                    Err(e) => app.toast(Tone::Danger, format!("Proxy did not start: {e}")),
                }
            });
        }
    }

    /// A workspace event from the bus bridge.
    pub fn on_event(&mut self, act: &mut Act, ev: WorkspaceEvent) {
        panes::on_event(self, act, &ev);
    }

    /// Switch the active workspace in-process: cleanly shut down services on the old host,
    /// open `folder`, record it in `~/.penta/desktop.json`, reset pane states, re-subscribe
    /// the event bus bridge, resume the REST API if enabled, and refresh visible panes.
    pub fn switch_workspace(&mut self, act: &mut Act, folder: PathBuf) {
        panes::repeater::flush_and_wait(self);
        let new_host = match Host::open(&folder) {
            Ok(host) => Arc::new(host),
            Err(err) => {
                self.shell.workspace_gate_error = Some(err.clone());
                self.toast(Tone::Danger, format!("Could not open workspace: {err}"));
                return;
            }
        };

        if let Some(old_host) = self.host.take() {
            agent::shutdown(&mut self.agent, &old_host);
            shutdown_host_services(old_host);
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
            self.shell.workspace_recent = catalog.list_recent().to_vec();
        }

        let next_appearance = new_host
            .saved_appearance()
            .map(|raw| Appearance::parse(&raw))
            .unwrap_or_default();
        if next_appearance != self.shell.appearance {
            self.shell.appearance = next_appearance;
            next_appearance.apply(act);
        }

        let new_name = new_host.name().to_owned();
        self.workspace_epoch = self.workspace_epoch.wrapping_add(1);
        self.host = Some(Arc::clone(&new_host));
        self.open_error = None;
        self.proxy_addr = None;
        self.proxy_busy = false;
        self.reset_pane_states();
        self.shell.workspace_gate_open = false;
        self.shell.workspace_gate_error = None;
        self.shell.workspace_create_path.clear();
        self.shell.workspace_create_name.clear();

        if let Some(ui) = self.ui.as_ref() {
            start_bus_bridge(&new_host, ui, self.workspace_epoch);
        }
        if !self.inline {
            let rest_host = Arc::clone(&new_host);
            self.spawn(rest_host.resume_rest_api(), |app, _, res| {
                if let Err(err) = res {
                    app.toast(Tone::Warning, format!("REST API did not resume: {err}"));
                }
            });
        }

        let active_panes = self
            .shell
            .active_tab()
            .map(|t| t.panes())
            .unwrap_or_default();
        if active_panes.is_empty() {
            self.open_pane(act, Pane::History);
        } else {
            for pane in active_panes {
                panes::opened(pane, self, act);
            }
        }
        self.toast(Tone::Success, format!("Switched workspace to {new_name}."));
    }

    fn reset_pane_states(&mut self) {
        self.history = history::State::default();
        self.intercept = intercept::State::default();
        self.repeater = repeater::State::default();
        self.sitemap = sitemap::State::default();
        self.websockets = websockets::State::default();
        self.intruder = intruder::State::default();
        self.decoder = decoder::State::default();
        self.comparer = comparer::State::default();
        self.sequencer = sequencer::State::default();
        self.logger = logger::State::default();
        self.organizer = organizer::State::default();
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
fn start_bus_bridge(host: &Host, ui: &Proxy<App>, epoch: u64) {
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
}

/// Stop every active network listener, background task, and PTY session owned by `old_host`
/// before dropping it on the calling (non-Tokio) thread.
fn shutdown_host_services(old_host: Arc<Host>) {
    old_host.runtime().block_on(async {
        if let Some(proxy) = old_host.proxy.lock().await.take() {
            proxy.shutdown();
        }
        if let Some(lab) = old_host.active_lab.lock().await.take() {
            lab.shutdown();
        }
        if let Some(mut socks5) = old_host.active_socks5.lock().await.take() {
            socks5.shutdown();
        }
        if let Some(mut oast) = old_host.active_oast.lock().await.take() {
            oast.shutdown();
        }
        if let Some(mut oast_dns) = old_host.active_oast_dns.lock().await.take() {
            oast_dns.shutdown();
        }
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
    old_host.authz_live.store(false, Ordering::Relaxed);
    old_host.stop_scan_tasks();
    drop(old_host);
}

fn view(app: &App, cx: &Cx) -> El<App> {
    let t = cx.theme();
    let mut root = col()
        .key("shell")
        .w_full()
        .h_full()
        .fill(t.colors.page)
        .child(shell::top_bar(app, cx))
        .child(shell::stage(app, cx))
        .child(
            el().absolute()
                .left(0.0)
                .right(0.0)
                .top(ui::Tokens::of(t).bar_h)
                .h(0.0)
                .child(
                    ToastStack::new(
                        "shell-toasts",
                        "Notifications",
                        "Close",
                        &app.toasts,
                        |s: &mut App| &mut s.toasts,
                    )
                    .place(ToastPlace::TopRight)
                    .stacked(true)
                    .build(cx),
                ),
        );
    for overlay in shell::palette(app, cx) {
        root = root.child(overlay);
    }
    for overlay in shell::workspace_gate(app, cx) {
        root = root.child(overlay);
    }
    root
}

/// Setup: themes, pacing, window, shortcuts, the UI proxy, the bus bridge and the first tab.
fn setup(rt: &mut Runtime<App>, headless: bool) {
    rt.set_fonts(ui::fonts());
    let appearance = rt.state().shell.appearance;
    let (light, dark) = appearance.themes();
    rt.set_themes(light, dark);
    rt.set_scheme(appearance.theme.choice());
    rt.set_pacing(Pacing {
        vsync: Vsync::On,
        unsteered_fps: None,
        ..Pacing::default()
    });
    rt.set_window_options(
        WindowOptions::default()
            .full_size_content()
            .min_size(ui::MIN_WINDOW.0, ui::MIN_WINDOW.1)
            .remember("main"),
    );
    rt.set_shortcuts(shell::shortcuts());
    rt.on_file_choice(|app: &mut App, act, choice| {
        if choice.tag.starts_with("shell-") {
            app.on_shell_file_choice(act, choice);
        } else {
            panes::on_file_choice(app, act, choice);
        }
    });
    // Flush pending Repeater edits and cleanly shut down background services (proxy, lab, PTY,
    // ACP agents, REST API) before the window exits.
    rt.on_close_request(|app: &mut App, _| {
        panes::repeater::flush_and_wait(app);
        if let Some(old_host) = app.host.take() {
            agent::shutdown(&mut app.agent, &old_host);
            shutdown_host_services(old_host);
        }
        true
    });
    rt.on_quit(|app: &mut App, _, _| {
        panes::repeater::flush_and_wait(app);
        if let Some(old_host) = app.host.take() {
            agent::shutdown(&mut app.agent, &old_host);
            shutdown_host_services(old_host);
        }
        true
    });
    let ui = rt.proxy();
    if let Some(host) = rt.state().host.clone() {
        start_bus_bridge(&host, &ui, rt.state().workspace_epoch);
        if !headless {
            let ui_rest = ui.clone();
            let resume = host.resume_rest_api();
            host.runtime().spawn(async move {
                if let Err(err) = resume.await {
                    ui_rest.send(move |app: &mut App, _| {
                        app.toast(Tone::Warning, format!("REST API did not resume: {err}"));
                    });
                }
            });
        }
    }
    let handle = ui.clone();
    ui.send(move |app: &mut App, act| {
        app.ui = Some(handle);
        app.open_pane(act, Pane::History);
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

fn main() -> Result<(), String> {
    let args = Args::from_env()?;
    let headless = args.headless();
    let app = App::new(&host::workspace_folder(), headless);
    args.launch_with("Penta", (1280.0, 800.0), app, view, move |rt| {
        setup(rt, headless)
    })
}
