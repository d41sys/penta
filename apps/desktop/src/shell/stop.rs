//! Stop all: the desktop's Global Stop, pressed here or asked for by `penta-cli stop`.

use std::path::PathBuf;

use policy::stop::WorkKind;
use protocol::StoppedProcess;
use weft::Proxy;
use weft::kit::Tone;

use crate::App;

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

/// Bring the window in line after a stop and say what happened.
fn stopped(app: &mut App, processes: &[StoppedProcess]) {
    // What waited for a session to start is not sent after a stop.
    app.agent.acp.queued = None;
    crate::panes::authz::after_stop(app);
    let ok = processes.iter().all(|p| p.answered && p.running.is_empty());
    let tone = if ok { Tone::Success } else { Tone::Warning };
    let words = summary(app, processes);
    app.toast(tone, words);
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
        other => match other.strip_prefix(policy::stop::NOTE_AUTHZ_UNSAVED) {
            Some(error) => app.format("toast.stop.note.authz_unsaved", &[("error", &error)]),
            None => other.to_string(),
        },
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

    #[test]
    fn the_toast_is_wholly_in_the_language_of_the_app() -> Result<(), std::io::Error> {
        let dir = tempfile::tempdir()?;
        let app = App::new(dir.path(), true);
        crate::i18n::speak("vi");
        let mut heard = process(&["2 sandboxed command"], &[], true);
        heard.notes = vec![policy::stop::NOTE_AUTHZ_OFF.to_string()];
        let said = summary(&app, &[heard, process(&[], &[], false)]);
        crate::i18n::speak("en");
        assert_eq!(
            said,
            "Đã dừng: 2 lệnh trong hộp cát. dòng lệnh penta không trả lời. \
             Kiểm tra phân quyền trực tiếp đã tắt cho đến khi bạn bật lại."
        );
        Ok(())
    }
}
