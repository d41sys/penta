//! `penta mcp serve` as an agent host starts it: a child process on stdio, handed the workspace
//! and a source folder, offering the write tools behind the workspace's scope.

use std::error::Error;
use std::fs;
use std::io::Write;
use std::path::PathBuf;
use std::process::{Command, Stdio};
use std::time::{SystemTime, UNIX_EPOCH};

use serde_json::{Value, json};

fn temp_dir(label: &str) -> Result<PathBuf, Box<dyn Error>> {
    let nanos = SystemTime::now().duration_since(UNIX_EPOCH)?.as_nanos();
    let dir = std::env::temp_dir().join(format!(
        "penta-mcpcli-{label}-{}-{nanos}",
        std::process::id()
    ));
    fs::create_dir_all(&dir)?;
    Ok(dir)
}

fn call(id: u64, name: &str, arguments: Value) -> Value {
    json!({ "jsonrpc": "2.0", "id": id, "method": "tools/call", "params": { "name": name, "arguments": arguments } })
}

#[test]
fn mcp_serve_offers_write_tools_and_enforces_scope_and_source_confinement()
-> Result<(), Box<dyn Error>> {
    let ws = temp_dir("ws")?;
    let src = temp_dir("src")?;
    fs::write(src.join("a.txt"), "alpha\nbeta\n")?;
    let ws_arg = ws.display().to_string();
    let init = Command::new(env!("CARGO_BIN_EXE_cli"))
        .args(["init", &ws_arg, "--scope", "127.0.0.1"])
        .output()?;
    assert!(
        init.status.success(),
        "{}",
        String::from_utf8_lossy(&init.stderr)
    );

    let mut child = Command::new(env!("CARGO_BIN_EXE_cli"))
        .args(["mcp", "serve", "--workspace", &ws_arg, "--source"])
        .arg(&src)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()?;
    let mut stdin = child.stdin.take().ok_or("stdin")?;
    let requests = [
        json!({ "jsonrpc": "2.0", "id": 1, "method": "tools/list", "params": {} }),
        call(
            2,
            "source_read",
            json!({ "path": "a.txt", "start_line": 2 }),
        ),
        call(3, "source_read", json!({ "path": "../outside" })),
        call(4, "send_http", json!({ "url": "http://example.com/" })),
        call(
            5,
            "record_finding",
            json!({
                "title": "Probe", "cwe": "CWE-200", "severity": "low", "summary": "s",
                "evidence": [{ "file": "a.txt", "line": 1 }], "counterevidence": "none found",
            }),
        ),
        call(6, "list_findings", json!({})),
    ];
    for r in &requests {
        writeln!(stdin, "{r}")?;
    }
    drop(stdin);
    let out = child.wait_with_output()?;
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let replies: Vec<Value> = String::from_utf8(out.stdout)?
        .lines()
        .map(serde_json::from_str)
        .collect::<Result<_, _>>()?;
    assert_eq!(replies.len(), requests.len());

    let listed = replies[0]["result"]["tools"].to_string();
    for tool in [
        "send_http",
        "repeat_request",
        "run_plugin_action",
        "source_list",
        "source_read",
        "source_grep",
        "record_finding",
    ] {
        assert!(listed.contains(tool), "{tool} missing from tools/list");
    }
    assert!(!listed.contains("verify_poc"), "no proof gate is attached");

    let text = |i: usize| {
        replies[i]["result"]["content"][0]["text"]
            .as_str()
            .unwrap_or("")
            .to_string()
    };
    assert!(
        text(1).contains("beta") && !text(1).contains("alpha"),
        "{}",
        text(1)
    );
    assert_eq!(replies[2]["result"]["isError"], true);
    assert_eq!(replies[3]["result"]["isError"], true);
    assert!(text(3).contains("refused"), "{}", text(3));
    assert!(replies[4]["result"]["isError"].is_null(), "{}", text(4));
    assert!(text(5).contains("candidate"), "{}", text(5));
    Ok(())
}
