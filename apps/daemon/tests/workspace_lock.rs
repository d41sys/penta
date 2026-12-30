//! The daemon only reads the workspace: it takes no part in who writes it.

use std::io::{BufRead, BufReader, Write};
use std::net::TcpStream;
use std::path::Path;
use std::process::{Child, Command, Stdio};
use std::time::Duration;

type TestResult = Result<(), Box<dyn std::error::Error>>;

const TOKEN: &str = "0123456789abcdef";

struct Daemon {
    process: Child,
    addr: String,
}

impl Daemon {
    fn start(folder: &Path) -> Result<Self, Box<dyn std::error::Error>> {
        let mut process = Command::new(env!("CARGO_BIN_EXE_daemon"))
            .arg(folder)
            .env("PENTA_DAEMON_TOKEN", TOKEN)
            .env("PENTA_HOME", folder.join("home"))
            .stdout(Stdio::piped())
            .spawn()?;
        let mut ready = String::new();
        BufReader::new(process.stdout.take().ok_or("no stdout")?).read_line(&mut ready)?;
        let addr = serde_json::from_str::<serde_json::Value>(&ready)
            .ok()
            .and_then(|event| event["addr"].as_str().map(str::to_string));
        let Some(addr) = addr else {
            process.kill()?;
            return Err(format!("the daemon did not start: {ready}").into());
        };
        Ok(Self { process, addr })
    }

    fn answers_a_ping(&self) -> TestResult {
        let answer = self.ask(protocol::HostCommand::Ping)?;
        assert!(answer.ok, "{answer:?}");
        Ok(())
    }

    fn ask(
        &self,
        command: protocol::HostCommand,
    ) -> Result<host::DaemonResponse, Box<dyn std::error::Error>> {
        let mut stream = TcpStream::connect(&self.addr)?;
        stream.set_read_timeout(Some(Duration::from_secs(5)))?;
        let mut request = serde_json::to_string(&host::DaemonRequest {
            api_version: protocol::PROTOCOL_API_VERSION,
            id: 1,
            token: TOKEN.to_string(),
            command,
        })?;
        request.push('\n');
        stream.write_all(request.as_bytes())?;
        let mut answer = String::new();
        BufReader::new(stream).read_line(&mut answer)?;
        Ok(serde_json::from_str(&answer)?)
    }
}

impl Drop for Daemon {
    fn drop(&mut self) {
        let _ = self.process.kill();
        let _ = self.process.wait();
    }
}

#[test]
fn the_daemon_runs_beside_the_workspace_writer() -> TestResult {
    let folder = std::env::temp_dir().join(format!("penta-daemon-lock-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&folder);
    // Where the desktop app keeps the data of a folder that is not a workspace itself.
    let data = folder.join(".penta").join("workspace");
    std::fs::create_dir_all(&data)?;

    // A writer can lock the workspace while the daemon runs ...
    let daemon = Daemon::start(&folder)?;
    let writer = policy::lock_workspace(&data, "the desktop app", policy::Entry::Main)?;
    daemon.answers_a_ping()?;
    drop(daemon);

    // ... and the daemon serves a workspace that already has one.
    Daemon::start(&folder)?.answers_a_ping()?;

    drop(writer);
    std::fs::remove_dir_all(folder)?;
    Ok(())
}

/// A stop sent to the daemon reaches the processes that registered, with no workspace write.
#[test]
fn the_daemon_passes_a_global_stop_on() -> TestResult {
    let folder = std::env::temp_dir().join(format!("penta-daemon-stop-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&folder);
    std::fs::create_dir_all(&folder)?;
    let daemon = Daemon::start(&folder)?;
    let runtime = tokio::runtime::Runtime::new()?;
    // This test process stands for a working Penta process.
    let run = folder.join("home").join("run");
    let endpoint = runtime.block_on(host::stop::serve(&run, "worker", |_| {}))?;
    let work = runtime.spawn(policy::stop::run(
        policy::stop::WorkKind::Replay,
        std::future::pending::<()>(),
    ));
    // The daemon lists every process but itself, and here the asked one is another process.
    let answer = daemon.ask(protocol::HostCommand::GlobalStop)?;
    let Some(protocol::HostEvent::Stopped { processes }) = answer.event else {
        return Err(format!("{answer:?}").into());
    };
    let [worker] = processes.as_slice() else {
        return Err(format!("{processes:?}").into());
    };
    assert_eq!(worker.stopped, ["1 replay"], "{worker:?}");
    assert!(runtime.block_on(work)?.is_err());
    assert!(!folder.join("workspace.sqlite").exists());
    drop(endpoint);
    std::fs::remove_dir_all(folder)?;
    Ok(())
}
