//! `penta-cli script run`, from a file to History and findings, and its exit codes.

use std::error::Error;
use std::path::Path;
use std::process::Stdio;

use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::net::TcpListener;
use tokio::process::Command;

type TestResult = Result<(), Box<dyn Error>>;

/// With this test's own Penta folder, so that `stop` ends nothing of another test.
fn penta(args: &[&str]) -> Command {
    let mut command = Command::from(crate::cli());
    command.args(args).kill_on_drop(true);
    command
}

/// Run the script `source` and give back its exit code and everything it printed.
async fn run(
    dir: &Path,
    ws: &str,
    source: &str,
    more: &[&str],
) -> Result<(Option<i32>, String), Box<dyn Error>> {
    let file = dir.join("script.luau");
    std::fs::write(&file, source)?;
    let file = file.to_string_lossy().into_owned();
    let mut args = vec!["script", "run", file.as_str(), "--workspace", ws];
    args.extend_from_slice(more);
    let out = penta(&args).output().await?;
    let said = format!(
        "{}{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    Ok((out.status.code(), said))
}

#[tokio::test]
async fn a_script_file_sends_records_and_says_how_it_ended() -> TestResult {
    let origin = TcpListener::bind("127.0.0.1:0").await?;
    let addr = origin.local_addr()?;
    tokio::spawn(async move {
        while let Ok((mut sock, _)) = origin.accept().await {
            let mut buf = [0_u8; 4096];
            let _ = sock.read(&mut buf).await;
            let _ = sock
                .write_all(b"HTTP/1.1 200 OK\r\ncontent-length: 2\r\nconnection: close\r\n\r\nok")
                .await;
        }
    });
    let dir = tempfile::tempdir()?;
    let ws = dir.path().join("ws").to_string_lossy().into_owned();
    let made = penta(&["init", &ws, "--scope", "127.0.0.1"])
        .output()
        .await?;
    assert!(made.status.success(), "{made:?}");

    let script = format!(
        r#"function run(msg)
            local r = assert(penta.send{{ url = msg and msg.url or "http://{addr}/first" }})
            penta.log("got", r.status, r.body)
            penta.finding{{ title = "Answers anyone", severity = "info", cwe = "CWE-200",
                summary = "No sign-in asked.", evidence = {{ r.id }} }}
        end"#
    );
    let (code, said) = run(dir.path(), &ws, &script, &[]).await?;
    assert_eq!(code, Some(0), "{said}");
    assert!(said.contains("got\t200\tok"), "{said}");
    assert!(
        said.contains("[info] Answers anyone (History #1)"),
        "{said}"
    );
    assert!(
        said.contains("Done: 1 request sent, 1 finding recorded."),
        "{said}"
    );
    // The chosen exchange is what `run` gets.
    let (code, said) = run(dir.path(), &ws, &script, &["--exchange", "1"]).await?;
    assert_eq!(code, Some(0), "{said}");

    let (code, said) = run(dir.path(), &ws, "function run() error('boom') end", &[]).await?;
    assert_eq!(code, Some(1), "{said}");
    assert!(said.contains("boom"), "{said}");

    let twice =
        format!("function run() for i = 1, 2 do penta.send{{ url = 'http://{addr}/' }} end end");
    let (code, said) = run(dir.path(), &ws, &twice, &["--max-requests", "1"]).await?;
    assert_eq!(code, Some(1), "{said}");
    assert!(
        said.contains("the limit of 1 requests was reached: 1 request sent"),
        "{said}"
    );

    let file = dir.path().join("sleeper.luau");
    std::fs::write(
        &file,
        "function run() print('asleep') penta.sleep(60000) end",
    )?;
    let file = file.to_string_lossy().into_owned();
    let mut running = penta(&["script", "run", &file, "--workspace", &ws])
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()?;
    let mut lines = BufReader::new(running.stdout.take().ok_or("no stdout")?).lines();
    // The line arrives while the script is still running.
    assert_eq!(lines.next_line().await?.as_deref(), Some("asleep"));
    let stop = penta(&["stop", "--workspace", &ws]).output().await?;
    assert!(stop.status.success(), "{stop:?}");
    let out = tokio::time::timeout(
        std::time::Duration::from_secs(20),
        running.wait_with_output(),
    )
    .await??;
    let said = String::from_utf8_lossy(&out.stderr);
    assert_eq!(out.status.code(), Some(1), "{said}");
    assert!(said.contains("stopped: 0 requests sent"), "{said}");
    Ok(())
}
