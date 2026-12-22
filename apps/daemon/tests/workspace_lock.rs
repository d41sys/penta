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
        let mut stream = TcpStream::connect(&self.addr)?;
        stream.set_read_timeout(Some(Duration::from_secs(5)))?;
        let mut request = serde_json::to_string(&host::DaemonRequest {
            api_version: protocol::PROTOCOL_API_VERSION,
            id: 1,
            token: TOKEN.to_string(),
            command: protocol::HostCommand::Ping,
        })?;
        request.push('\n');
        stream.write_all(request.as_bytes())?;
        let mut answer = String::new();
        BufReader::new(stream).read_line(&mut answer)?;
        let answer: host::DaemonResponse = serde_json::from_str(&answer)?;
        assert!(answer.ok, "{answer:?}");
        Ok(())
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
    let writer = policy::lock_workspace_writer(&data, "the desktop app", None)?;
    daemon.answers_a_ping()?;
    drop(daemon);

    // ... and the daemon serves a workspace that already has one.
    Daemon::start(&folder)?.answers_a_ping()?;

    drop(writer);
    std::fs::remove_dir_all(folder)?;
    Ok(())
}
