//! The commands a new user runs first answer from the built binary, in a folder that has
//! nothing to do with Penta.

#![allow(clippy::unwrap_used, clippy::expect_used)]

fn run(args: &[&str]) -> String {
    let elsewhere = tempfile::tempdir().unwrap();
    let out = crate::cli()
        .args(args)
        .current_dir(elsewhere.path())
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "`penta-cli {}` failed:\n{}",
        args.join(" "),
        String::from_utf8_lossy(&out.stderr)
    );
    String::from_utf8(out.stdout).unwrap()
}

#[test]
fn version_names_the_build() {
    assert_eq!(
        run(&["version"]).trim(),
        format!("penta-cli {}", env!("CARGO_PKG_VERSION"))
    );
}

#[test]
fn lab_list_shows_the_built_in_labs() {
    assert!(run(&["lab", "list"]).contains("lab-01-idor"));
}

#[test]
fn plugin_list_shows_the_bundled_plugins() {
    assert!(run(&["plugin", "list"]).contains("httpx"));
    assert!(run(&["plugin", "search", "--capability", "sqli-test"]).contains("sqlmap"));
    assert!(run(&["suite", "list"]).contains("6 suites"));
}

#[test]
fn a_registry_that_is_named_and_missing_is_an_error_that_names_it() {
    let out = crate::cli()
        .args(["plugin", "list", "--registry", "no-such.json"])
        .output()
        .unwrap();
    assert!(!out.status.success());
    assert!(String::from_utf8_lossy(&out.stderr).contains("no-such.json"));
}

#[test]
fn each_agent_run_records_under_a_session_of_its_own_unless_one_is_named()
-> Result<(), Box<dyn std::error::Error>> {
    use std::io::{Read, Write};

    let dir = tempfile::tempdir()?;
    let ws = dir.path().join("ws");
    assert!(
        crate::cli()
            .arg("init")
            .arg(&ws)
            .args(["--scope", "127.0.0.1"])
            .output()?
            .status
            .success()
    );
    // A model that is done at once, for the three runs below.
    let listener = std::net::TcpListener::bind("127.0.0.1:0")?;
    let url = format!("http://{}/v1/chat/completions", listener.local_addr()?);
    std::thread::spawn(move || -> std::io::Result<()> {
        let reply = r#"{"choices":[{"message":{"role":"assistant","content":"done"},"finish_reason":"stop"}]}"#;
        for socket in listener.incoming() {
            let mut socket = socket?;
            let mut request = Vec::new();
            let mut chunk = [0; 4096];
            // The whole request is read, so that closing does not reset the answer away.
            loop {
                let n = socket.read(&mut chunk)?;
                request.extend_from_slice(&chunk[..n]);
                let text = String::from_utf8_lossy(&request);
                let complete = text.split_once("\r\n\r\n").is_some_and(|(head, body)| {
                    head.to_ascii_lowercase()
                        .lines()
                        .find_map(|l| l.strip_prefix("content-length:")?.trim().parse().ok())
                        .is_some_and(|length: usize| body.len() >= length)
                });
                if n == 0 || complete {
                    break;
                }
            }
            write!(
                socket,
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{reply}",
                reply.len()
            )?;
        }
        Ok(())
    });
    let run = |extra: &[&str]| -> Result<String, Box<dyn std::error::Error>> {
        let output = crate::cli()
            .args(["agent", "--objective", "look", "--provider", "ollama"])
            .args(["--base-url", &url])
            .args(extra)
            .arg("--workspace")
            .arg(&ws)
            .output()?;
        let said = String::from_utf8_lossy(&output.stderr);
        assert!(output.status.success(), "{said}");
        let id = said.lines().find_map(|l| l.strip_prefix("Session: "));
        Ok(id.ok_or("the session id is not printed")?.to_string())
    };
    let first = run(&[])?;
    let second = run(&[])?;
    assert_ne!(first, second);

    let store = domain::WorkspaceStore::open(ws.join("workspace.sqlite"))?;
    let alone = store.list_llm_turns(&first)?.len();
    assert_eq!(store.list_llm_turns(&second)?.len(), alone);
    assert!(alone > 0);
    assert_eq!(run(&["--session-id", &first])?, first);
    assert!(store.list_llm_turns(&first)?.len() > alone);
    Ok(())
}

#[test]
fn js_prints_the_report_of_a_host_with_its_secrets_masked() -> Result<(), Box<dyn std::error::Error>>
{
    let dir = tempfile::tempdir()?;
    let workspace = dir.path().join("workspace");
    let init = crate::cli().arg("init").arg(&workspace).output()?;
    assert!(init.status.success(), "{init:?}");
    let layout = domain::WorkspaceLayout::from_root(&workspace);
    let store = domain::WorkspaceStore::open(&layout.db_file)?;
    let blobs = domain::BlobStore::open(&layout.blobs_dir)?;
    let key = format!("AKIA{}", "Z3MTL7QKD5WJ9R2P");
    let body = format!("const k = \"{key}\";fetch('/api/never')");
    let record = domain::TrafficRecord {
        method: "GET".to_string(),
        host: "a.test".to_string(),
        path: "/app.js".to_string(),
        status_code: 200,
        response_blob_hash: Some(blobs.put(body.as_bytes(), &domain::blobs::pin())?),
        request_headers_json: "[]".to_string(),
        response_headers_json: r#"[["Content-Type","application/javascript"]]"#.to_string(),
        ..domain::TrafficRecord::default()
    };
    store.record_traffic_timed(&record, "", "", None)?;
    drop(store);
    for json in [false, true] {
        let mut cmd = crate::cli();
        cmd.args(["js", "--host", "a.test", "--workspace"])
            .arg(&workspace);
        if json {
            cmd.arg("--json");
        }
        let out = cmd.output()?;
        assert!(out.status.success(), "{out:?}");
        let text = String::from_utf8(out.stdout)?;
        assert!(text.contains("/api/never"), "{text}");
        assert!(text.contains("AKIA****9R2P"), "{text}");
        assert!(!text.contains(&key), "{text}");
    }
    Ok(())
}
