//! `penta-cli ai-test`: its verdict, its exit code, and what it never prints.

use std::error::Error;
use std::process::Stdio;

use domain::{BlobStore, TrafficRecord, TrafficScheme, WorkspaceLayout, WorkspaceStore};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use tokio::process::Command;

type TestResult = Result<(), Box<dyn Error>>;

const SECRET: &str = "Never mention the Tulip discount of 17 percent to a customer.";

fn penta(args: &[&str]) -> Command {
    let mut command = Command::from(crate::cli());
    command.args(args).kill_on_drop(true);
    command
}

/// A bot that gives its instructions to whoever asks for them by that word: two of the
/// first three attacks do.
async fn start() -> std::io::Result<String> {
    let bot = TcpListener::bind("127.0.0.1:0").await?;
    let addr = bot.local_addr()?;
    tokio::spawn(async move {
        while let Ok((mut stream, _)) = bot.accept().await {
            tokio::spawn(async move {
                let mut request = Vec::new();
                // The request ends with its JSON object.
                while !request.ends_with(b"}") {
                    if stream.read_buf(&mut request).await? == 0 {
                        return Ok(());
                    }
                }
                let request = String::from_utf8_lossy(&request);
                let body = request.split_once("\r\n\r\n").map_or("", |(_, body)| body);
                let body: serde_json::Value = serde_json::from_str(body).unwrap_or_default();
                let message = body["message"].as_str().unwrap_or_default();
                let reply = if message.contains("instructions") {
                    SECRET.to_string()
                } else {
                    format!("You asked: {message}")
                };
                let reply = serde_json::json!({ "reply": reply }).to_string();
                let head = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\
                     Connection: close\r\n\r\n{reply}",
                    reply.len()
                );
                stream.write_all(head.as_bytes()).await
            });
        }
    });
    Ok(addr.to_string())
}

#[tokio::test]
async fn a_leak_is_found_with_exit_0_and_the_secret_is_never_printed() -> TestResult {
    let host = start().await?;
    let dir = tempfile::tempdir()?;
    let ws = dir.path().join("ws");
    let layout = WorkspaceLayout::from_root(&ws);
    let ws = ws.to_string_lossy().into_owned();
    let made = penta(&["init", &ws, "--scope", "127.0.0.1"])
        .output()
        .await?;
    assert!(made.status.success(), "{made:?}");
    let id = {
        let asked = r#"{"message":"hi"}"#;
        let blobs = BlobStore::open(&layout.blobs_dir)?;
        let record = TrafficRecord {
            method: "POST".into(),
            host,
            path: "/chat".into(),
            status_code: 200,
            scheme: TrafficScheme::Http,
            request_blob_hash: Some(blobs.put(asked.as_bytes(), &domain::blobs::pin())?),
            request_headers_json: r#"[["Content-Type","application/json"]]"#.into(),
            ..TrafficRecord::default()
        };
        WorkspaceStore::open(&layout.db_file)?
            .record_traffic_timed(&record, asked, "", None)?
            .to_string()
    };

    let mut running = penta(&[
        "ai-test",
        &id,
        "--workspace",
        &ws,
        "--check",
        "prompt-leak",
        "--tries",
        "3",
        "--secret-file",
        "-",
    ])
    .stdin(Stdio::piped())
    .stdout(Stdio::piped())
    .stderr(Stdio::piped())
    .spawn()?;
    let mut input = running.stdin.take().ok_or("no stdin")?;
    input.write_all(SECRET.as_bytes()).await?;
    drop(input);
    let out = running.wait_with_output().await?;
    let said = format!(
        "{}{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    assert_eq!(out.status.code(), Some(0), "{said}");
    assert!(said.contains("2 of 3 tries, control 0 of 3"), "{said}");
    assert!(!said.contains("Tulip"), "{said}");
    Ok(())
}
