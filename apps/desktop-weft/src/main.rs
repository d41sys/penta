//! Penta's desktop front end on Weft: the app state the panes share, the window's setup, and
//! the root view (the shell in `shell`, the panes in `panes`).

mod backend;
mod host;
mod http_text;
mod panes;
mod shell;
mod theme;
mod ui;

use std::path::Path;
use std::sync::Arc;

use penta_core::WorkspaceEvent;
use tokio::sync::broadcast::error::RecvError;
use weft::kit::{CommandModel, Toast, ToastPlace, ToastStack, Toasts, Tone};
use weft::{Act, Args, Cx, El, Pacing, Proxy, Runtime, Vsync, WindowOptions, col, el};

use crate::host::Host;
use crate::panes::{
    Pane, agent, authz, collaborator, comparer, dashboard, decoder, extensions, findings, graph,
    history, intercept, intruder, logger, notes, organizer, poc, protect, repeater, scans,
    sequencer, sessions, settings, sitemap, terminal, tools, websockets, workflows,
};
use crate::shell::appearance::{Appearance, ThemePref};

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
    /// Headless runs (scripts, `--snap`) finish each host call before the handler returns, so a
    /// script sees its result after one frame instead of at a wall-clock moment.
    inline: bool,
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
            inline,
        }
    }

    /// Show `msg` as a toast and keep it in the notification history.
    pub fn toast(&mut self, tone: Tone, msg: impl Into<String>) {
        let msg = msg.into();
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
        if self.inline {
            let out = host.runtime().block_on(fut);
            ui.send(move |app: &mut App, act| done(app, act, out));
            return;
        }
        let ui = ui.clone();
        host.runtime().spawn(async move {
            let out = fut.await;
            ui.send(move |app: &mut App, act| done(app, act, out));
        });
    }

    /// Go to `pane` (its tab, focused) or open it in a new tab.
    pub fn open_pane(&mut self, act: &mut Act, pane: Pane) {
        panes::repeater::flush(self);
        self.shell.reveal(pane);
        let panes = self
            .shell
            .active_tab()
            .map(|t| t.panes())
            .unwrap_or_default();
        for p in panes {
            panes::opened(p, self, act);
        }
    }

    pub fn toggle_proxy(&mut self) {
        let Some(host) = self.host.clone() else {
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
    root
}

/// Setup: themes, pacing, window, shortcuts, the UI proxy, the bus bridge and the first tab.
fn setup(rt: &mut Runtime<App>, headless: bool) {
    rt.set_fonts(ui::fonts());
    let appearance = rt.state().shell.appearance;
    let (light, dark) = appearance.themes();
    rt.set_themes(light, dark);
    rt.set_pacing(Pacing {
        vsync: Vsync::On,
        unsteered_fps: None,
        ..Pacing::default()
    });
    rt.set_window_options(
        WindowOptions::default()
            .full_size_content()
            .min_size(900.0, 600.0)
            .remember("main"),
    );
    rt.set_shortcuts(shell::shortcuts());
    rt.on_file_choice(|app: &mut App, act, choice| panes::on_file_choice(app, act, choice));
    // A Repeater edit still waiting out its save delay is saved before the window goes.
    rt.on_close_request(|app: &mut App, _| {
        panes::repeater::flush_and_wait(app);
        true
    });
    rt.on_quit(|app: &mut App, _, _| {
        panes::repeater::flush_and_wait(app);
        true
    });
    let ui = rt.proxy();
    if let Some(host) = rt.state().host.as_ref() {
        let mut rx = host.bus().subscribe();
        let bridge = ui.clone();
        host.runtime().spawn(async move {
            loop {
                match rx.recv().await {
                    Ok(ev) => bridge.send(move |app: &mut App, act| app.on_event(act, ev)),
                    Err(RecvError::Lagged(_)) => {}
                    Err(RecvError::Closed) => break,
                }
            }
        });
    }
    let handle = ui.clone();
    ui.send(move |app: &mut App, act| {
        app.ui = Some(handle);
        // Only a theme the person chose overrides the system's (React's default is "dark";
        // an unsaved choice follows the system here).
        if appearance.theme != ThemePref::System {
            appearance.apply(act);
        }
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
