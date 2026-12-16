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
use weft::kit::{CommandModel, Tone};
use weft::{
    Act, Align, Args, Cx, El, Live, Pacing, Proxy, Role, Runtime, Vsync, WindowOptions, col, el,
    icon, row,
};

use crate::backend::workspace_catalog::{WorkspaceCatalog, desktop_config_path};
use crate::host::Host;
use crate::panes::{
    Pane, agent, authz, bench, blue_crypto, code_review, collaborator, comparer, dashboard,
    decoder, dynamic_re, extensions, files, findings, graph, history, intercept, intruder, issues,
    match_replace, note, notes, organizer, poc, policy_grc, privacy, protect, repeater, reverse,
    scans, scope, sequencer, sessions, settings, sitemap, terminal, tools, websockets, workflows,
};
use crate::shell::appearance::Appearance;

pub struct App {
    /// `None` only when the workspace failed to open (`open_error` says why).
    pub host: Option<Arc<Host>>,
    pub open_error: Option<String>,
    /// Set once [`App::shutdown_for_exit`] ran, so closing then quitting waits only once.
    exited: bool,
    /// Set in setup; background tasks change state through it.
    pub ui: Option<Proxy<App>>,
    /// Tabs, splits, the top bar's popovers, the notifications and the appearance.
    pub shell: shell::State,
    pub palette: CommandModel,
    pub toasts: ToastQueue,
    /// `Some("127.0.0.1:8788")` while the proxy runs.
    pub proxy_addr: Option<String>,
    /// A start or stop of the proxy is in flight.
    pub proxy_busy: bool,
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
            exited: false,
            ui: None,
            shell,
            palette: CommandModel::new(),
            toasts: ToastQueue::default(),
            proxy_addr: None,
            proxy_busy: false,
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
        self.toasts.push(tone, msg);
    }

    /// A headless run (a script, `--snap`): what it shows must not change from run to run.
    pub fn headless(&self) -> bool {
        self.inline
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

    /// Go to `pane` where it is open; else put it in its group's island, or in a new tab.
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
    /// Flush pending Repeater edits, stop the plugin jobs (waiting for their teardown) and
    /// shut the workspace's services down, before the app exits.
    pub fn shutdown_for_exit(&mut self) {
        if std::mem::replace(&mut self.exited, true) {
            return;
        }
        panes::repeater::flush_and_wait(self);
        panes::organizer::flush_pending(self);
        panes::note::flush_pending(self);
        panes::extensions::stop_running_jobs(&self.extensions);
        if let Some(old_host) = self.host.take() {
            agent::shutdown(&mut self.agent, &old_host);
            shutdown_host_services(old_host);
        }
    }

    pub fn switch_workspace(&mut self, act: &mut Act, folder: PathBuf) {
        if !panes::extensions::confirm_switch(self, act, &folder) {
            return;
        }
        panes::repeater::flush_and_wait(self);
        panes::organizer::flush_pending(self);
        panes::note::flush_pending(self);
        let new_host = match Host::open(&folder) {
            Ok(host) => Arc::new(host),
            Err(err) => {
                self.shell.workspace_gate_error = Some(shell::GateError {
                    field: shell::GateField::Open,
                    message: format!("Could not open workspace: {err}"),
                });
                if !self.shell.workspace_gate_open {
                    self.toast(Tone::Danger, format!("Could not open workspace: {err}"));
                }
                return;
            }
        };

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
                format!(
                    "Still stopping, left behind: {}. Leftover containers are removed when Penta next starts.",
                    abandoned.join(", ")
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

        shell::footer::refresh(self);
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
                    app.toast(Tone::Warning, format!("REST API did not resume: {err}"));
                }
            });
        }

        self.enter_workspace_tabs(act);
        self.toast(Tone::Success, format!("Switched workspace to {new_name}."));
    }

    fn reset_pane_states(&mut self) {
        self.history = history::State::default();
        self.intercept = intercept::State::default();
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
        if let Some(mut oast_smtp) = old_host.active_oast_smtp.lock().await.take() {
            oast_smtp.shutdown();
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
    let top = shell::top_bar(app, cx);
    let stage = shell::stage(app, cx);
    let footer = shell::footer::footer(app, cx);
    // The palette last: it opens over any other popup, which stays open under it.
    let popups: Vec<El<App>> = shell::workspace_gate(app, cx)
        .into_iter()
        .chain(settings::overlay(app, cx))
        .chain(panes::message::overlay(app, cx))
        .chain(shell::palette(app, cx))
        .collect();
    let toasts = toast_stack(app, cx);
    col()
        .key("shell")
        .w_full()
        .h_full()
        .fill(t.colors.page)
        .children(toasts)
        .children(panes::protect::vault_clock(app))
        .child(top)
        .child(stage)
        .children(footer)
        .children(popups)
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
        self.next += 1;
        let left = match tone {
            Tone::Warning | Tone::Danger => TOAST_STAY_LONG,
            _ => TOAST_STAY,
        };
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

/// The toasts, bottom right above the status bar, newest at the bottom: each wraps its words to
/// as many lines as they need and has a close button.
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
                        "Close notification",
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
            .label("Notifications")
            .live(Live::Polite)
            .no_focus()
            .press_through(true)
            .anchor_rect(weft::Rect::new(
                w - tk.inset,
                h - shell::footer::height(app, cx) - tk.inset,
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
    let appearance = rt.state().shell.appearance;
    let (light, dark) = appearance.themes();
    rt.set_themes(light, dark);
    rt.set_scheme(appearance.theme.choice());
    rt.set_pacing(Pacing {
        vsync: Vsync::On,
        unsteered_fps: None,
        ..Pacing::default()
    });
    rt.set_wheel(ui::wheel());
    rt.set_window_options(
        WindowOptions::default()
            .full_size_content()
            .traffic_lights(shell::traffic_lights().0, shell::traffic_lights().1)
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
    // With plugin jobs running, the operator is asked first (the jobs are stopped, waiting
    // for their teardown, only after they agree); a system logout or shutdown is not asked.
    rt.on_close_request(|app: &mut App, act| {
        if !panes::extensions::confirm_exit(app, act, false) {
            return false;
        }
        app.shutdown_for_exit();
        true
    });
    rt.on_quit(|app: &mut App, act, reason| {
        if matches!(reason, weft::QuitReason::User)
            && !panes::extensions::confirm_exit(app, act, true)
        {
            return false;
        }
        app.shutdown_for_exit();
        true
    });
    let ui = rt.proxy();
    if let Some(host) = rt.state().host.clone() {
        start_bus_bridge(&host, &ui, rt.state().workspace_epoch);
        if !headless {
            shell::footer::watch(&host, &ui, rt.state().workspace_epoch);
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
        shell::footer::refresh(app);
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

fn main() -> Result<(), String> {
    let args = Args::from_env()?;
    let headless = args.headless();
    let app = App::new(&host::workspace_folder(), headless);
    args.launch_with("Penta", (1280.0, 800.0), app, view, move |rt| {
        setup(rt, headless)
    })
}

#[cfg(test)]
mod tests {
    use super::{TOAST_STAY, ToastQueue};
    use weft::kit::Tone;

    #[test]
    fn a_toast_closed_under_the_pointer_lets_later_toasts_expire() {
        let mut q = ToastQueue::default();
        q.push(Tone::Success, "first".into());
        q.hovered = true;
        q.dismiss(q.shown()[0].id);
        q.push(Tone::Success, "second".into());
        assert!(q.tick(TOAST_STAY + 0.1));
        assert!(q.shown().is_empty());
    }

    #[test]
    fn a_tick_says_whether_a_toast_went() {
        let mut q = ToastQueue::default();
        q.push(Tone::Success, "first".into());
        assert!(!q.tick(1.0), "time passing is not drawn");
        assert!(q.tick(TOAST_STAY), "the toast ran out");
        assert!(!q.tick(1.0), "nothing is left to go");
    }
}
