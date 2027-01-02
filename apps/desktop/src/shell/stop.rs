//! Stop all: the desktop's Global Stop, pressed here or asked for by `penta-cli stop`.

use std::path::PathBuf;
use std::sync::{Arc, PoisonError};

use policy::stop::WorkKind;
use protocol::StoppedProcess;
use weft::Proxy;
use weft::kit::Tone;

use super::system_proxy;
use crate::App;
use crate::host::Host;

const PROGRAM: &str = "Penta desktop";

/// The window's stop endpoint, on a runtime of its own so it outlives workspace switches.
pub(crate) struct StopServer {
    endpoint: Option<host::stop::StopEndpoint>,
    runtime: tokio::runtime::Runtime,
}

impl StopServer {
    /// Let `penta-cli stop` reach this window; `ui` hears what each such stop did.
    pub(crate) fn start(runtime_dir: PathBuf, ui: Proxy<App>) -> Result<Self, String> {
        let runtime = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(1)
            .thread_name("penta-stop")
            .enable_all()
            .build()
            .map_err(|e| e.to_string())?;
        let endpoint = runtime
            .block_on(host::stop::serve(&runtime_dir, PROGRAM, move |did| {
                let did = did.clone();
                ui.send(move |app: &mut App, _| stopped(app, &[did]));
            }))
            .map_err(|e| e.to_string())?;
        Ok(Self {
            endpoint: Some(endpoint),
            runtime,
        })
    }
}

impl Drop for StopServer {
    fn drop(&mut self) {
        // Taken off the list before its runtime goes.
        self.endpoint.take();
    }
}

/// Stop what this window and every other Penta process of this user is doing.
pub(crate) fn stop_everything(app: &mut App) {
    let dir = host::stop::runtime_dir();
    let job = async move {
        let mut processes = vec![host::stop::stop_here(PROGRAM).await];
        if let Some(dir) = dir {
            processes.extend(host::stop::stop_processes(&dir).await);
        }
        processes
    };
    match (&app.stop_server, &app.ui) {
        (Some(server), Some(ui)) => {
            let ui = ui.clone();
            server.runtime.spawn(async move {
                let processes = job.await;
                ui.send(move |app: &mut App, _| stopped(app, &processes));
            });
        }
        // No endpoint (it could not start, or the window is headless): only this process is
        // stopped, on the workspace's runtime.
        _ => app.spawn(
            async move { vec![host::stop::stop_here(PROGRAM).await] },
            |app, _, mut processes| {
                let note = app.text("toast.stop.others_not_asked");
                if let Some(own) = processes.first_mut() {
                    own.notes.push(note);
                }
                stopped(app, &processes);
            },
        ),
    }
}

/// Keep what is already running in `host`'s workspace to the scope in force, once a second:
/// WebSocket connections it no longer allows are closed, and when its signed scope begins to
/// let nothing be sent, or another one takes its place, what this window is sending is stopped
/// (that work holds the scope it was started with). The Scope page hears when the signed scope
/// begins or ends to refuse. Ends with the host's runtime.
pub(crate) fn watch_signed_scope(host: &Host, ui: &Proxy<App>, epoch: u64) {
    let scope = Arc::clone(&host.scope);
    let sessions = Arc::clone(&host.ws_sessions);
    let ui = ui.clone();
    host.runtime().spawn(async move {
        let mut watch = {
            let policy = scope.lock().await;
            policy::SignedWatch::new(&policy)
        };
        let mut shown = None;
        loop {
            tokio::time::sleep(policy::SENDING_CHECK).await;
            let (refusal, stop, over) = {
                let policy = scope.lock().await;
                let mut open = sessions.lock().unwrap_or_else(PoisonError::into_inner);
                let over: Vec<_> = if open.is_empty() {
                    Vec::new()
                } else {
                    let asked = policy.for_operator();
                    let refused: Vec<(i64, String)> = open
                        .iter()
                        .filter_map(|(id, session)| Some((*id, session.refusal(&asked)?)))
                        .collect();
                    refused
                        .into_iter()
                        .filter_map(|(id, why)| Some((id, open.remove(&id)?, why)))
                        .collect()
                };
                (policy.signed_refusal_why(), watch.look(&policy), over)
            };
            for (id, session, why) in over {
                session.close_refused(why.clone()).await;
                ui.send(move |app: &mut App, _| {
                    if app.workspace_epoch == epoch {
                        crate::panes::websockets::repeater::closed_by_scope(app, id, &why);
                    }
                });
            }
            // Its kind only: a clock that is behind says another time at each look.
            let kind = refusal.as_ref().map(std::mem::discriminant);
            if shown != Some(kind) {
                shown = Some(kind);
                ui.send(move |app: &mut App, _| {
                    if app.workspace_epoch == epoch {
                        crate::panes::scope::set_refusal(app, refusal);
                    }
                });
            }
            let Some(stop) = stop else { continue };
            let did = host::stop::stop_sending_here(PROGRAM).await;
            ui.send(move |app: &mut App, _| {
                if app.workspace_epoch != epoch {
                    return;
                }
                let (_, did) = settle(app, &[did]);
                let reason = match stop {
                    policy::SignedStop::Refused(why) => {
                        crate::panes::scope::refusal_words(&crate::i18n::words(), &why).2
                    }
                    policy::SignedStop::Replaced => app.text("scope.signed.replaced"),
                };
                let words = app.format(
                    "scope.signed.stopped",
                    &[("reason", &reason), ("did", &did)],
                );
                app.toast(Tone::Warning, words);
            });
        }
    });
}

/// Say what a stop did.
fn stopped(app: &mut App, processes: &[StoppedProcess]) {
    let (tone, words) = settle(app, processes);
    app.toast(tone, words);
}

/// Bring the window in line after a stop; returns what happened, in words.
fn settle(app: &mut App, processes: &[StoppedProcess]) -> (Tone, String) {
    // What waited for a session to start is not sent after a stop.
    app.agent.acp.queued = None;
    crate::panes::authz::after_stop(app);
    let ok = processes.iter().all(|p| p.answered && p.running.is_empty());
    let tone = if ok { Tone::Success } else { Tone::Warning };
    (tone, summary(app, processes))
}

/// `what` as a process reports it, such as `2 scan`, in the app's language. What this version
/// does not know stays as it was said.
fn work(app: &App, what: &str) -> String {
    WorkKind::ALL
        .into_iter()
        .find_map(|kind| {
            let n = what.strip_suffix(kind.words())?.strip_suffix(' ')?;
            let n: usize = n.parse().ok()?;
            Some(app.format(kind_key(kind), &[("n", &n)]))
        })
        .unwrap_or_else(|| what.to_string())
}

fn kind_key(kind: WorkKind) -> &'static str {
    match kind {
        WorkKind::Intruder => "toast.stop.kind.intruder",
        WorkKind::Scan => "toast.stop.kind.scan",
        WorkKind::Crawl => "toast.stop.kind.crawl",
        WorkKind::Authz => "toast.stop.kind.authz",
        WorkKind::Replay => "toast.stop.kind.replay",
        WorkKind::Retest => "toast.stop.kind.retest",
        WorkKind::Request => "toast.stop.kind.request",
        WorkKind::Agent => "toast.stop.kind.agent",
        WorkKind::ModelRequest => "toast.stop.kind.model_request",
        WorkKind::AgentProcess => "toast.stop.kind.agent_process",
        WorkKind::McpServer => "toast.stop.kind.mcp_server",
        WorkKind::Command => "toast.stop.kind.command",
        WorkKind::OfflineCommand => "toast.stop.kind.offline_command",
        WorkKind::Browser => "toast.stop.kind.browser",
        WorkKind::Remote => "toast.stop.kind.remote",
        WorkKind::Terminal => "toast.stop.kind.terminal",
        WorkKind::Workflow => "toast.stop.kind.workflow",
        WorkKind::Bench => "toast.stop.kind.bench",
        WorkKind::Analysis => "toast.stop.kind.analysis",
        WorkKind::Script => "toast.stop.kind.script",
        WorkKind::CliCommand => "toast.stop.kind.cli_command",
    }
}

fn program(app: &App, name: &str) -> String {
    match name {
        PROGRAM => app.text("toast.stop.program.desktop"),
        "penta command line" => app.text("toast.stop.program.cli"),
        other => other.to_string(),
    }
}

fn note(app: &App, note: &str) -> String {
    match note {
        policy::stop::NOTE_UNSEEN => app.text("toast.stop.note.unseen"),
        policy::stop::NOTE_AUTHZ_OFF => app.text("toast.stop.note.authz_off"),
        policy::stop::NOTE_ENRICH_OFF => app.text("toast.stop.note.enrich_off"),
        proxy::oast_server::NOTE_CALLBACKS_PAUSED => app.text("toast.stop.note.callbacks_paused"),
        policy::stop::NOTE_WINDOWS_TERMINALS => app.text("toast.stop.note.windows_terminals"),
        system_proxy::NOTE_BACK => app.text("shell.mac_proxy.off"),
        other => {
            if let Some(error) = other.strip_prefix(policy::stop::NOTE_AUTHZ_UNSAVED) {
                app.format("toast.stop.note.authz_unsaved", &[("error", &error)])
            } else if let Some(e) = other.strip_prefix(system_proxy::NOTE_NOT_BACK) {
                app.format("shell.mac_proxy.not_back", &[("e", &e)])
            } else if let Some(names) = other.strip_prefix(system_proxy::NOTE_ELSEWHERE) {
                app.format("shell.mac_proxy.elsewhere", &[("names", &names)])
            } else {
                other.to_string()
            }
        }
    }
}

/// One plain sentence per thing to know, in the app's language.
fn summary(app: &App, processes: &[StoppedProcess]) -> String {
    let list = |pick: fn(&StoppedProcess) -> &Vec<String>| {
        processes
            .iter()
            .flat_map(pick)
            .map(|what| work(app, what))
            .collect::<Vec<_>>()
            .join(", ")
    };
    let stopped = list(|p| &p.stopped);
    let running = list(|p| &p.running);
    let mut words = if stopped.is_empty() && running.is_empty() {
        app.text("toast.stop.nothing")
    } else if stopped.is_empty() {
        app.text("toast.stop.none_yet")
    } else {
        app.format("toast.stop.stopped", &[("what", &stopped)])
    };
    let mut also = |sentence: &str| {
        words.push(' ');
        words.push_str(sentence);
    };
    if !running.is_empty() {
        also(&app.format("toast.stop.running", &[("what", &running)]));
    }
    for process in processes.iter().filter(|p| !p.answered) {
        let name = program(app, &process.program);
        also(&app.format("toast.stop.silent", &[("program", &name)]));
    }
    for said in processes
        .iter()
        .filter(|p| p.answered)
        .flat_map(|p| &p.notes)
    {
        also(&note(app, said));
    }
    words
}

#[cfg(test)]
mod tests {
    use super::summary;
    use crate::App;
    use protocol::StoppedProcess;

    fn process(stopped: &[&str], running: &[&str], answered: bool) -> StoppedProcess {
        StoppedProcess {
            program: "penta command line".to_string(),
            pid: 1,
            stopped: stopped.iter().map(ToString::to_string).collect(),
            running: running.iter().map(ToString::to_string).collect(),
            notes: Vec::new(),
            answered,
        }
    }

    #[test]
    fn the_toast_claims_only_what_was_seen_to_end() -> Result<(), std::io::Error> {
        let dir = tempfile::tempdir()?;
        let app = App::new(dir.path(), true);
        assert_eq!(
            summary(&app, &[process(&[], &[], true)]),
            "Nothing was running."
        );
        assert_eq!(
            summary(
                &app,
                &[
                    process(&["1 scan"], &["1 replay"], true),
                    process(&[], &[], false)
                ]
            ),
            "Stopped: 1 scan. Still running: 1 replay. penta command line did not answer."
        );
        Ok(())
    }
}
