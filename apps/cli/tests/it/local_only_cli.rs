//! `penta-cli local-only` and `penta-cli model-log`, as a person and an agent without a terminal meet
//! them.

use std::io::{Read, Write};
use std::net::TcpListener;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

use crate::cli;

type TestResult = Result<(), Box<dyn std::error::Error>>;

/// Run `penta-cli` with `args` in the home of this test: whether it succeeded, and all it said.
fn run(args: &[&str]) -> Result<(bool, String), Box<dyn std::error::Error>> {
    let out = cli()
        .args(args)
        .stdin(std::process::Stdio::null())
        .output()?;
    let said = format!(
        "{}{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    Ok((out.status.success(), said))
}

#[test]
fn nothing_without_a_terminal_loosens_it_and_an_outside_agent_is_turned_away() -> TestResult {
    let dir = tempfile::tempdir()?;
    let ws = dir.path().join("client");
    let ws = ws.to_str().ok_or("path")?;
    assert!(run(&["local-only", "--workspace", ws, "new-workspaces", "on"])?.0);
    let (ok, said) = run(&["init", ws])?;
    assert!(ok && said.contains("kept local"), "{said}");

    for loosen in [
        &["local-only", "--workspace", ws, "off"][..],
        &["local-only", "--workspace", ws, "allow", "--outside-agents"],
        &["local-only", "--workspace", ws, "new-workspaces", "off"],
    ] {
        let (ok, said) = run(loosen)?;
        assert!(!ok && said.contains("terminal"), "{loosen:?}: {said}");
    }

    let (ok, said) = run(&["mcp", "serve", "--workspace", ws])?;
    assert!(!ok && said.contains("data stays local"), "{said}");
    let (ok, log) = run(&["model-log", "--workspace", ws, "--refused"])?;
    assert!(ok && log.contains("mcp serve"), "{log}");
    Ok(())
}

#[test]
fn a_record_that_cannot_be_read_counts_as_on() -> TestResult {
    let dir = tempfile::tempdir()?;
    let ws = dir.path().join("w");
    let ws = ws.to_str().ok_or("path")?;
    assert!(run(&["init", ws])?.0);
    let (_, said) = run(&["local-only", "--workspace", ws])?;
    assert!(said.contains("data local: off"), "{said}");

    let home = cli()
        .get_envs()
        .find_map(|(name, value)| (name == "PENTA_HOME").then_some(value?.to_owned()))
        .ok_or("no home")?;
    std::fs::write(std::path::Path::new(&home).join("trust.json"), "{ not json")?;
    let (_, said) = run(&["local-only", "--workspace", ws])?;
    assert!(
        said.contains("data local: on") && said.contains("counted as on"),
        "{said}"
    );
    std::fs::remove_file(std::path::Path::new(&home).join("trust.json"))?;
    Ok(())
}

/// A server on this machine that answers everything with one model reply, counting.
fn server() -> Result<(std::net::SocketAddr, Arc<AtomicUsize>), Box<dyn std::error::Error>> {
    let listener = TcpListener::bind("127.0.0.1:0")?;
    let addr = listener.local_addr()?;
    let hits = Arc::new(AtomicUsize::new(0));
    let counter = Arc::clone(&hits);
    std::thread::spawn(move || {
        for mut sock in listener.incoming().flatten() {
            counter.fetch_add(1, Ordering::SeqCst);
            let mut buf = vec![0_u8; 256 * 1024];
            let _ = sock.read(&mut buf);
            let reply = r#"{"choices":[{"message":{"content":"done"},"finish_reason":"stop"}]}"#;
            let _ = write!(
                sock,
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{reply}",
                reply.len()
            );
        }
    });
    Ok((addr, hits))
}

#[test]
fn no_proxy_of_the_environment_carries_a_local_send_away() -> TestResult {
    let (model, reached) = server()?;
    let (proxy, carried) = server()?;
    let dir = tempfile::tempdir()?;
    let ws = dir.path().join("w");
    let ws = ws.to_str().ok_or("path")?;
    assert!(run(&["init", ws, "--local-only"])?.0);
    let out = cli()
        .args(["agent", "--workspace", ws, "--objective", "say done"])
        .args(["--base-url", &format!("http://{model}/v1/chat/completions")])
        .env("http_proxy", format!("http://{proxy}"))
        .env("HTTP_PROXY", format!("http://{proxy}"))
        .env_remove("NO_PROXY")
        .env_remove("no_proxy")
        .output()?;
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert_eq!(carried.load(Ordering::SeqCst), 0);
    assert!(reached.load(Ordering::SeqCst) > 0);
    Ok(())
}

fn copy_folder(from: &std::path::Path, to: &std::path::Path) -> std::io::Result<()> {
    std::fs::create_dir_all(to)?;
    for entry in std::fs::read_dir(from)? {
        let entry = entry?;
        let target = to.join(entry.file_name());
        if entry.file_type()?.is_dir() {
            copy_folder(&entry.path(), &target)?;
        } else {
            std::fs::copy(entry.path(), target)?;
        }
    }
    Ok(())
}

#[test]
fn a_workspace_made_on_stays_on_wherever_it_goes_and_without_the_record() -> TestResult {
    let dir = tempfile::tempdir()?;
    let at = |name: &str| dir.path().join(name).display().to_string();
    let on = |ws: &str| -> TestResult {
        let (ok, said) = run(&["local-only", "--workspace", ws])?;
        assert!(ok && said.contains("data local: on"), "{ws}: {said}");
        Ok(())
    };
    let made = at("made");
    assert!(run(&["local-only", "--workspace", &made, "new-workspaces", "on"])?.0);
    assert!(run(&["init", &made])?.0);
    on(&made)?;

    let moved = at("moved");
    std::fs::rename(&made, &moved)?;
    on(&moved)?;
    let copied = at("copied");
    copy_folder(moved.as_ref(), copied.as_ref())?;
    on(&copied)?;

    let (ok, said) = run(&["storage", "backup", "--workspace", &moved])?;
    assert!(ok, "{said}");
    let elsewhere = at("elsewhere");
    copy_folder(moved.as_ref(), elsewhere.as_ref())?;
    let (_, listed) = run(&["storage", "backups", "--workspace", &elsewhere])?;
    let backup = listed
        .split_whitespace()
        .find(|word| word.ends_with(".sqlite"))
        .ok_or_else(|| listed.clone())?;
    let (ok, said) = run(&[
        "storage",
        "restore",
        "--workspace",
        &elsewhere,
        "--from",
        backup,
    ])?;
    assert!(ok, "{said}");
    on(&elsewhere)?;

    let home = cli()
        .get_envs()
        .find_map(|(name, value)| (name == "PENTA_HOME").then_some(value?.to_owned()))
        .ok_or("no home")?;
    std::fs::remove_file(std::path::Path::new(&home).join("trust.json"))?;
    for ws in [&moved, &copied, &elsewhere] {
        on(ws)?;
    }
    Ok(())
}

#[test]
fn a_listing_that_leaves_rows_out_says_so() -> TestResult {
    let dir = tempfile::tempdir()?;
    let ws = dir.path().join("w");
    let ws = ws.to_str().ok_or("path")?;
    assert!(run(&["init", ws, "--local-only"])?.0);
    for _ in 0..2 {
        assert!(!run(&["mcp", "serve", "--workspace", ws])?.0);
    }
    let (_, said) = run(&["model-log", "--workspace", ws, "--limit", "1"])?;
    assert!(said.contains("older ones are left out"), "{said}");
    let (_, every) = run(&["model-log", "--workspace", ws, "--json"])?;
    assert_eq!(every.matches("\"refused\"").count(), 2, "{every}");
    Ok(())
}
