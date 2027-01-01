//! `penta-cli hook` and `penta-cli host-rule`: what they save holds for `penta-cli replay`.

use std::error::Error;
use std::process::Output;

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use tokio::process::Command;

type TestResult = Result<(), Box<dyn Error>>;

async fn penta(args: &[&str]) -> std::io::Result<Output> {
    let mut command = Command::from(crate::cli());
    command.envs(os::penta_home().map(|home| ("PENTA_HOME", home)));
    command.args(args).kill_on_drop(true).output().await
}

fn out(o: &Output) -> String {
    format!(
        "{}{}",
        String::from_utf8_lossy(&o.stdout),
        String::from_utf8_lossy(&o.stderr)
    )
}

#[tokio::test]
async fn a_saved_hook_and_host_rule_hold_for_what_is_sent() -> TestResult {
    let origin = TcpListener::bind("127.0.0.1:0").await?;
    let addr = origin.local_addr()?;
    let (tx, mut seen) = tokio::sync::mpsc::unbounded_channel();
    tokio::spawn(async move {
        while let Ok((mut sock, _)) = origin.accept().await {
            let mut buf = [0_u8; 4096];
            let n = sock.read(&mut buf).await.unwrap_or_default();
            let _ = tx.send(String::from_utf8_lossy(&buf[..n]).to_lowercase());
            let _ = sock
                .write_all(b"HTTP/1.1 200 OK\r\ncontent-length: 2\r\nconnection: close\r\n\r\nok")
                .await;
        }
    });
    let dir = tempfile::tempdir()?;
    let ws = dir.path().join("ws").to_string_lossy().into_owned();
    let script = dir.path().join("tag.luau");
    std::fs::write(
        &script,
        "function on_request(req) req.headers[\"X-Tag\"] = \"mine\" return req end",
    )?;
    let script = script.to_string_lossy().into_owned();
    let url = format!("http://{addr}/");
    let made = penta(&["init", &ws, "--scope", "127.0.0.1"]).await?;
    assert!(made.status.success(), "{}", out(&made));

    let ok = async |args: &[&str]| -> Result<String, Box<dyn Error>> {
        let o = penta(args).await?;
        assert!(o.status.success(), "{args:?}: {}", out(&o));
        Ok(out(&o))
    };
    let send = ["replay", "--workspace", &ws, "--url", &url];
    ok(&[
        "hook",
        "save",
        "--workspace",
        &ws,
        "--name",
        "tag",
        "--phase",
        "request",
        "--file",
        &script,
    ])
    .await?;
    ok(&send).await?;
    assert!(!seen.recv().await.ok_or("nothing sent")?.contains("x-tag"));

    let tried = ok(&["hook", "test", "--workspace", &ws, "tag", "--exchange", "1"]).await?;
    assert!(tried.contains("X-Tag: mine"), "{tried}");
    ok(&["hook", "on", "--workspace", &ws, "tag"]).await?;
    ok(&send).await?;
    assert!(
        seen.recv()
            .await
            .ok_or("nothing sent")?
            .contains("x-tag: mine")
    );

    ok(&[
        "host-rule",
        "add",
        "--workspace",
        &ws,
        "--name",
        "no",
        "--kind",
        "ip",
        "--pattern",
        "127.0.0.1",
    ])
    .await?;
    let refused = penta(&send).await?;
    assert!(!refused.status.success(), "{}", out(&refused));
    ok(&["host-rule", "off", "--workspace", &ws, "no"]).await?;
    ok(&["hook", "delete", "--workspace", &ws, "tag"]).await?;

    let view = dir.path().join("view.luau");
    std::fs::write(
        &view,
        "function on_view(msg) if msg.side == 'response' then return 'body ' .. msg.body end end",
    )?;
    let view = view.to_string_lossy().into_owned();
    let save = [
        "hook",
        "save",
        "--workspace",
        &ws,
        "--name",
        "v",
        "--phase",
        "view",
    ];
    ok(&[&save[..], &["--file", &view]].concat()).await?;
    let tried = ok(&["hook", "test", "--workspace", &ws, "v", "--exchange", "1"]).await?;
    assert!(
        tried.contains("--- request\n(no view)\n--- response\nbody ok"),
        "{tried}"
    );
    ok(&["hook", "on", "--workspace", &ws, "v"]).await?;
    ok(&["hook", "off", "--workspace", &ws, "v"]).await?;
    ok(&send).await?;
    assert!(!seen.recv().await.ok_or("nothing sent")?.contains("x-tag"));
    Ok(())
}

#[test]
fn search_filters_shows_columns_and_tallies_values() -> Result<(), Box<dyn std::error::Error>> {
    let temp = tempfile::tempdir()?;
    let dir = temp.path().join("w");
    let layout = domain::init_workspace(&dir, "w", &["127.0.0.1:3000".to_string()])?;
    let store = domain::WorkspaceStore::open(&layout.db_file)?;
    for (path, cookie) in [
        ("/weak?user=7", "sid=a"),
        ("/safe?user=7", "sid=b; Secure"),
        ("/formula?user=%3D1%2B1", "sid=c"),
    ] {
        store.record_traffic(&domain::TrafficRecord {
            method: "GET".into(),
            host: "127.0.0.1:3000".into(),
            path: path.into(),
            status_code: 200,
            response_headers_json: serde_json::json!([
                ["Set-Cookie", cookie],
                ["X-Name", "a\u{202e}b"]
            ])
            .to_string(),
            ..domain::TrafficRecord::default()
        })?;
    }
    drop(store);
    let run = |args: &[&str]| -> std::io::Result<(bool, String, String)> {
        let out = crate::cli()
            .args(["search", "--workspace"])
            .arg(&dir)
            .args(args)
            .output()?;
        Ok((
            out.status.success(),
            String::from_utf8_lossy(&out.stdout).into_owned(),
            String::from_utf8_lossy(&out.stderr).into_owned(),
        ))
    };
    let (ok, out, err) = run(&[
        "--filter",
        "resp.cookie_without:secure",
        "--column",
        "req.param.user",
    ])?;
    assert!(ok, "{err}");
    assert!(
        out.contains("/weak") && out.contains("req.param.user=7"),
        "{out}"
    );
    assert!(!out.contains("/safe"), "{out}");
    let (ok, out, err) = run(&["--values", "req.param.user", "--csv"])?;
    assert!(ok, "{err}");
    assert_eq!(out, "value,count,exchanges\r\n7,2,2 1\r\n\"'=1+1\",1,3\r\n");
    // A value that turns the line around is spelled out, beside its exchange and on its own.
    for args in [
        &["--column", "resp.header.x-name"][..],
        &["--values", "resp.header.x-name"],
    ] {
        let (ok, out, err) = run(args)?;
        assert!(ok, "{err}");
        assert!(
            out.contains("a\\u{202e}b") && !out.contains('\u{202e}'),
            "{out}"
        );
    }
    let (ok, _, err) = run(&["--filter", "stauts == 1"])?;
    assert!(!ok && err.contains("unknown field 'stauts'"), "{err}");
    Ok(())
}
