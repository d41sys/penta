//! `penta stop` ends what another `penta` process is doing and leaves live checks off.

use std::io::{BufRead, BufReader, Read, Write};
use std::path::Path;
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

type TestResult = Result<(), Box<dyn std::error::Error>>;

const BIN: &str = env!("CARGO_BIN_EXE_cli");

fn penta(home: &Path) -> Command {
    let mut command = Command::new(BIN);
    command.env("PENTA_HOME", home);
    command
}

#[test]
fn stop_ends_a_running_proxy_and_turns_off_saved_live_checks() -> TestResult {
    let dir = std::env::temp_dir().join(format!("penta-cli-stop-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    let (home, workspace) = (dir.join("home"), dir.join("workspace"));
    let init = penta(&home).arg("init").arg(&workspace).output()?;
    assert!(init.status.success(), "{init:?}");
    let db = workspace.join("workspace.sqlite");
    domain::WorkspaceStore::open(&db)?.set_kv("authz_settings", r#"{"live":true}"#, 1)?;
    // The commands below have a Penta folder of their own: allow live checks there.
    let listed = penta(&home)
        .args(["trust", "--workspace"])
        .arg(&workspace)
        .output()?;
    let listed = String::from_utf8(listed.stdout)?;
    let token = listed.split('\t').next().ok_or("nothing listed")?;
    let trusted = penta(&home)
        .args(["trust", "--accept", token, "--workspace"])
        .arg(&workspace)
        .output()?;
    assert!(trusted.status.success(), "{trusted:?}");

    let mut proxy = penta(&home)
        .args(["proxy", "--listen", "127.0.0.1:0", "--workspace"])
        .arg(&workspace)
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()?;
    let mut line = String::new();
    BufReader::new(proxy.stdout.take().ok_or("no stdout")?).read_line(&mut line)?;
    assert!(line.contains("listening"), "{line}");

    let stop = penta(&home)
        .args(["stop", "--workspace"])
        .arg(&workspace)
        .output()?;

    let said = String::from_utf8_lossy(&stop.stdout);
    assert!(stop.status.success(), "{stop:?}");
    assert!(said.contains("stopped: 1 penta command"), "{said}");
    assert!(said.contains("Turned off the saved live"), "{said}");
    let deadline = Instant::now() + Duration::from_secs(10);
    let status = loop {
        if let Some(status) = proxy.try_wait()? {
            break status;
        }
        if Instant::now() > deadline {
            proxy.kill()?;
            return Err("the proxy was still running".into());
        }
        std::thread::sleep(Duration::from_millis(20));
    };
    let mut why = String::new();
    proxy
        .stderr
        .take()
        .ok_or("no stderr")?
        .read_to_string(&mut why)?;
    assert!(status.success(), "{why}");
    assert!(why.is_empty(), "{why}");
    let saved = domain::WorkspaceStore::open(&db)?.get_kv("authz_settings")?;
    assert_eq!(saved.as_deref(), Some(r#"{"live":false}"#));

    let again = penta(&home).arg("stop").output()?;
    let said = String::from_utf8_lossy(&again.stdout);
    assert!(said.contains("No running Penta process"), "{said}");
    std::fs::remove_dir_all(dir)?;
    Ok(())
}

#[cfg(unix)]
fn signal(child: &std::process::Child, name: &str) -> TestResult {
    let sent = Command::new("kill")
        .args([format!("-{name}"), child.id().to_string()])
        .status()?;
    assert!(sent.success());
    Ok(())
}

/// Wait up to ten seconds for `child` to exit.
fn exited(child: &mut std::process::Child) -> Result<std::process::ExitStatus, std::io::Error> {
    let deadline = Instant::now() + Duration::from_secs(10);
    loop {
        if let Some(status) = child.try_wait()? {
            return Ok(status);
        }
        if Instant::now() > deadline {
            child.kill()?;
            return Err(std::io::Error::other("the process was still running"));
        }
        std::thread::sleep(Duration::from_millis(20));
    }
}

#[cfg(unix)]
#[test]
fn an_interrupted_server_always_shuts_down_cleanly() -> TestResult {
    let dir = std::env::temp_dir().join(format!("penta-cli-int-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    let (home, workspace) = (dir.join("home"), dir.join("workspace"));
    assert!(
        penta(&home)
            .arg("init")
            .arg(&workspace)
            .output()?
            .status
            .success()
    );
    for round in 0..12 {
        let mut command = penta(&home);
        if round % 2 == 0 {
            command
                .args(["proxy", "--listen", "127.0.0.1:0", "--workspace"])
                .arg(&workspace);
        } else {
            command.args(["lab", "start", "--port", "0"]);
        }
        let mut server = command
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()?;
        let mut out = BufReader::new(server.stdout.take().ok_or("no stdout")?);
        let mut line = String::new();
        while !line.contains("Press Ctrl+C") {
            assert!(out.read_line(&mut line)? > 0, "{line}");
        }
        signal(&server, ["INT", "TERM", "HUP"][round % 3])?;
        let status = exited(&mut server)?;
        let mut why = String::new();
        server
            .stderr
            .take()
            .ok_or("no stderr")?
            .read_to_string(&mut why)?;
        assert!(status.success(), "round {round}: {status} {why}");
    }
    std::fs::remove_dir_all(dir)?;
    Ok(())
}

/// An MCP server waiting for its client's next request.
fn idle_mcp_server(
    home: &Path,
    workspace: &Path,
) -> Result<std::process::Child, Box<dyn std::error::Error>> {
    let mut server = penta(home)
        .args(["mcp", "serve", "--workspace"])
        .arg(workspace)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()?;
    let request = br#"{"jsonrpc":"2.0","id":1,"method":"tools/list","params":{}}"#;
    let stdin = server.stdin.as_mut().ok_or("no stdin")?;
    stdin.write_all(request)?;
    stdin.write_all(b"\n")?;
    let mut line = String::new();
    BufReader::new(server.stdout.as_mut().ok_or("no stdout")?).read_line(&mut line)?;
    assert!(line.contains("\"tools\""), "{line}");
    Ok(server)
}

#[cfg(unix)]
#[test]
fn an_idle_mcp_server_ends_at_a_stop_and_at_one_interrupt() -> TestResult {
    let dir = std::env::temp_dir().join(format!("penta-cli-mcp-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    let (home, workspace) = (dir.join("home"), dir.join("workspace"));
    assert!(
        penta(&home)
            .arg("init")
            .arg(&workspace)
            .output()?
            .status
            .success()
    );

    let mut server = idle_mcp_server(&home, &workspace)?;
    let stop = penta(&home).arg("stop").output()?;
    assert!(stop.status.success(), "{stop:?}");
    assert!(
        String::from_utf8_lossy(&stop.stdout).contains("stopped: 1 penta command"),
        "{stop:?}"
    );
    exited(&mut server)?;

    // One signal ends it, and the exit says which.
    for (name, code) in [("INT", 130), ("TERM", 143)] {
        let mut server = idle_mcp_server(&home, &workspace)?;
        signal(&server, name)?;
        assert_eq!(exited(&mut server)?.code(), Some(code), "{name}");
    }
    std::fs::remove_dir_all(dir)?;
    Ok(())
}

#[cfg(unix)]
#[test]
fn an_interrupted_agent_run_exits_by_the_signal_and_is_not_said_to_have_finished() -> TestResult {
    let dir = std::env::temp_dir().join(format!("penta-cli-agent-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    let (home, workspace) = (dir.join("home"), dir.join("workspace"));
    assert!(
        penta(&home)
            .arg("init")
            .arg(&workspace)
            .output()?
            .status
            .success()
    );
    // A model that takes the request and never answers.
    let model = std::net::TcpListener::bind("127.0.0.1:0")?;
    let url = format!("http://{}/v1/chat/completions", model.local_addr()?);
    for (name, code) in [("INT", 130), ("TERM", 143)] {
        let agent = penta(&home)
            .args([
                "agent",
                "--objective",
                "look",
                "--base-url",
                &url,
                "--workspace",
            ])
            .arg(&workspace)
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()?;
        let _asked = model.accept()?;
        signal(&agent, name)?;
        let mut agent = agent;
        let status = exited(&mut agent)?;
        let mut said = String::new();
        agent
            .stdout
            .take()
            .ok_or("no stdout")?
            .read_to_string(&mut said)?;
        assert_eq!(status.code(), Some(code), "{name}: {said}");
        assert!(!said.contains("Agent finished"), "{said}");
    }
    std::fs::remove_dir_all(dir)?;
    Ok(())
}
