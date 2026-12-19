//! `penta mcp serve` as an agent host starts it: a child process on stdio, handed the workspace
//! and a source folder, offering the write tools behind the workspace's scope.

use std::error::Error;
use std::fs;
use std::io::{BufRead, BufReader, Read, Write};
use std::net::{SocketAddr, TcpListener};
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
        "verify_poc",
    ] {
        assert!(listed.contains(tool), "{tool} missing from tools/list");
    }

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

/// Serves `reply(request target)` as a 200 body to every connection, on a loopback port.
fn serve_pages(reply: fn(&str) -> String) -> Result<SocketAddr, Box<dyn Error>> {
    let listener = TcpListener::bind("127.0.0.1:0")?;
    let addr = listener.local_addr()?;
    std::thread::spawn(move || {
        for stream in listener.incoming() {
            let Ok(mut sock) = stream else { break };
            let mut buf = [0_u8; 8192];
            let n = sock.read(&mut buf).unwrap_or(0);
            let req = String::from_utf8_lossy(&buf[..n]).into_owned();
            let target = req.split_whitespace().nth(1).unwrap_or("/").to_string();
            let body = reply(&target);
            let _ = write!(
                sock,
                "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                body.len()
            );
        }
    });
    Ok(addr)
}

fn reflect_q(target: &str) -> String {
    let query = target.split_once('?').map_or("", |(_, q)| q);
    let q = url::form_urlencoded::parse(query.as_bytes())
        .find(|(k, _)| k == "q")
        .map(|(_, v)| v.into_owned())
        .unwrap_or_default();
    format!("<html>results for {q}</html>")
}

fn always_matching(_: &str) -> String {
    "<svg/onload=alert(1)> is on every page".to_string()
}

fn xss_submission(id: &str, addr: SocketAddr, traffic_id: i64) -> Value {
    json!({
        "finding_id": id,
        "title": "Reflected XSS in /search",
        "cwe": "CWE-79",
        "summary": "q is echoed without encoding",
        "cvss_metrics": {
            "AV": "N", "AC": "L", "AT": "N", "PR": "N", "UI": "P",
            "VC": "N", "VI": "N", "VA": "N", "SC": "L", "SI": "L", "SA": "N"
        },
        "attack": {
            "method": "GET",
            "url": format!("http://{addr}/search?q=%3Csvg%2Fonload%3Dalert(1)%3E")
        },
        "control": { "method": "GET", "url": format!("http://{addr}/search?q=harmless") },
        "oracle": { "type": "body_regex", "pattern": "<svg/onload=alert\\(1\\)>" },
        "evidence": {
            "traffic_ids": [traffic_id],
            "code_refs": [{
                "path": "app.js", "line_start": 1, "line_end": 1,
                "excerpt": "res.send('results for ' + req.query.q);"
            }]
        },
        "counterevidence": "A benign q value is not reflected as markup."
    })
}

#[test]
fn mcp_verify_poc_verifies_a_reflected_xss_and_dismisses_an_always_matching_page()
-> Result<(), Box<dyn Error>> {
    let ws = temp_dir("poc-ws")?;
    let src = temp_dir("poc-src")?;
    fs::write(
        src.join("app.js"),
        "res.send('results for ' + req.query.q);\n",
    )?;
    let real = serve_pages(reflect_q)?;
    let noisy = serve_pages(always_matching)?;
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
    let mut stdout = BufReader::new(child.stdout.take().ok_or("stdout")?);
    let mut id = 0_u64;
    let mut rpc = |request: Value| -> Result<Value, Box<dyn Error>> {
        writeln!(stdin, "{request}")?;
        let mut line = String::new();
        stdout.read_line(&mut line)?;
        Ok(serde_json::from_str(&line)?)
    };
    let mut tool = |name: &str, arguments: Value| -> Result<(bool, String), Box<dyn Error>> {
        id += 1;
        let reply = rpc(call(id, name, arguments))?;
        let text = reply["result"]["content"][0]["text"]
            .as_str()
            .unwrap_or("")
            .to_string();
        Ok((reply["result"]["isError"] == true, text))
    };

    // The gate wants a recorded exchange with the host under attack among the evidence.
    let mut recorded = |addr: SocketAddr| -> Result<i64, Box<dyn Error>> {
        let (err, text) = tool(
            "send_http",
            json!({ "url": format!("http://{addr}/search?q=x") }),
        )?;
        assert!(!err, "{text}");
        let sent: Value = serde_json::from_str(&text)?;
        Ok(sent["traffic_id"].as_i64().ok_or("traffic id")?)
    };
    let real_traffic = recorded(real)?;
    let noisy_traffic = recorded(noisy)?;

    let (err, text) = tool("verify_poc", xss_submission("F-XSS-1", real, real_traffic))?;
    assert!(!err, "{text}");
    let verified: Value = serde_json::from_str(&text)?;
    assert_eq!(verified["stage"], "verified", "{verified}");
    assert_eq!(verified["poe_level"], "L3", "{verified}");
    assert_eq!(verified["severity"], "medium", "{verified}");

    let (err, text) = tool(
        "verify_poc",
        xss_submission("F-NOISE-1", noisy, noisy_traffic),
    )?;
    assert!(!err, "{text}");
    let dismissed: Value = serde_json::from_str(&text)?;
    assert_eq!(dismissed["stage"], "dismissed", "{dismissed}");

    let mut with_role = xss_submission("F-ROLE", real, real_traffic);
    with_role["attack"]["role"] = json!("user_a");
    let (err, text) = tool("verify_poc", with_role)?;
    assert!(err && text.contains("role"), "{text}");

    let (_, findings) = tool("list_findings", json!({}))?;
    assert!(
        findings.contains("F-XSS-1") && findings.contains("verified"),
        "{findings}"
    );
    assert!(
        findings.contains("F-NOISE-1") && findings.contains("dismissed"),
        "{findings}"
    );
    assert!(!findings.contains("F-ROLE"), "{findings}");

    let listed = rpc(json!({ "jsonrpc": "2.0", "id": 99, "method": "tools/list", "params": {} }))?;
    let verify = listed["result"]["tools"]
        .as_array()
        .and_then(|tools| tools.iter().find(|t| t["name"] == "verify_poc"))
        .ok_or("verify_poc is not listed")?;
    assert!(verify["inputSchema"]["properties"]["oracle"].is_object());

    drop(stdin);
    let status = child.wait()?;
    assert!(status.success());
    Ok(())
}
