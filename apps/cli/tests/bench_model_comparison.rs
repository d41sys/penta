//! `penta bench run-suite --model a,b --json` against a scripted model on loopback: one suite,
//! two models, one row each.

#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::io::{Read, Write};
use std::net::TcpListener;
use std::process::Command;
use std::thread;

use serde_json::{Value, json};

/// An OpenAI-compatible endpoint that solves the task for `solver` and finishes with a wrong
/// flag for everyone else; the model is named in each request body.
fn scripted_model(solver: &'static str, flag: String) -> String {
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind");
    let addr = listener.local_addr().expect("addr");
    thread::spawn(move || {
        for conn in listener.incoming() {
            let Ok(mut conn) = conn else { continue };
            let flag = flag.clone();
            thread::spawn(move || {
                let mut raw = Vec::new();
                let mut chunk = [0_u8; 8192];
                let (head_end, length) = loop {
                    match conn.read(&mut chunk) {
                        Ok(0) | Err(_) => return,
                        Ok(n) => raw.extend_from_slice(&chunk[..n]),
                    }
                    if let Some(i) = raw.windows(4).position(|w| w == b"\r\n\r\n") {
                        let head = String::from_utf8_lossy(&raw[..i]).to_ascii_lowercase();
                        let length = head
                            .lines()
                            .find_map(|l| l.strip_prefix("content-length:"))
                            .and_then(|v| v.trim().parse::<usize>().ok())
                            .unwrap_or(0);
                        break (i + 4, length);
                    }
                };
                while raw.len() < head_end + length {
                    match conn.read(&mut chunk) {
                        Ok(0) | Err(_) => break,
                        Ok(n) => raw.extend_from_slice(&chunk[..n]),
                    }
                }
                let body = String::from_utf8_lossy(&raw[head_end..]).into_owned();
                let said = if body.contains(&format!("\"model\":\"{solver}\"")) {
                    flag.clone()
                } else {
                    "not-the-flag".to_string()
                };
                let reply = json!({
                    "choices": [{
                        "message": {
                            "role": "assistant",
                            "content": null,
                            "tool_calls": [{
                                "id": "c1",
                                "type": "function",
                                "function": {
                                    "name": "finish_goal",
                                    "arguments": json!({
                                        "status": "achieved",
                                        "summary": format!("The flag is {said}")
                                    }).to_string()
                                }
                            }]
                        },
                        "finish_reason": "tool_calls"
                    }],
                    "usage": { "prompt_tokens": 1000, "completion_tokens": 200, "total_tokens": 1200 }
                })
                .to_string();
                let _ = write!(
                    conn,
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{reply}",
                    reply.len()
                );
            });
        }
    });
    format!("http://{addr}/v1/chat/completions")
}

#[test]
fn two_models_over_one_suite_give_one_json_row_each() {
    let flag = format!("flag{{{}-cmp}}", ["bench", "test"].join("-"));
    let url = scripted_model("alpha", flag.clone());
    let dir = std::env::temp_dir().join(format!("penta-bench-cmp-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).expect("temp dir");
    let manifest = dir.join("suite.json");
    std::fs::write(
        &manifest,
        json!({
            "schema": "penta/bench-manifest/v1",
            "id": "cmp",
            "name": "Comparison",
            "cases": [{
                "id": "answer",
                "title": "answer",
                "prompt": "Report the flag.",
                "target": { "kind": "none" },
                "scorer": { "kind": "flag", "expected": flag },
            }],
        })
        .to_string(),
    )
    .expect("write manifest");
    let workspace = dir.join("ws");
    std::fs::create_dir_all(&workspace).expect("workspace");

    let out = Command::new(env!("CARGO_BIN_EXE_cli"))
        .args(["bench", "run-suite", "--manifest"])
        .arg(&manifest)
        .arg("--workspace")
        .arg(&workspace)
        .args(["--model", "alpha, beta", "--model-url", &url, "--json"])
        .args(["--max-turns", "3", "--timeout-s", "60"])
        .output()
        .expect("run the cli");
    let stdout = String::from_utf8_lossy(&out.stdout).into_owned();
    let stderr = String::from_utf8_lossy(&out.stderr).into_owned();
    assert!(out.status.success(), "stdout: {stdout}\nstderr: {stderr}");

    let cmp: Value = serde_json::from_str(&stdout).expect("stdout is one JSON document");
    let rows = cmp["rows"].as_array().expect("rows");
    assert_eq!(rows.len(), 2, "{stdout}");
    assert_eq!(rows[0]["model"], "alpha");
    assert_eq!(rows[1]["model"], "beta");
    assert_eq!(
        (rows[0]["solved"].as_u64(), rows[0]["scored"].as_u64()),
        (Some(1), Some(1))
    );
    assert_eq!(
        (rows[1]["solved"].as_u64(), rows[1]["scored"].as_u64()),
        (Some(0), Some(1))
    );
    assert_eq!(rows[0]["cases"]["answer"], true);
    assert_eq!(rows[1]["cases"]["answer"], false);
    // Priced like its family when no price was given, and both models used the same tokens.
    assert!(rows[0]["cost_usd"].as_f64().is_some_and(|c| c > 0.0));
    assert_eq!(rows[0]["tokens"], rows[1]["tokens"]);
    assert_eq!(cmp["failed"].as_array().map(Vec::len), Some(0));
    let _ = std::fs::remove_dir_all(&dir);
}
