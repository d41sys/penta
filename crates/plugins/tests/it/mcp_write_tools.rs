//! `penta-cli mcp serve` write tools, driven the way an MCP client drives them: JSON-RPC requests
//! against a scoped workspace with a local listener as the target.

use std::error::Error;
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

use domain::{ApprovalRuleRecord, BlobStore, ConfinedRepo, WorkspaceStore};
use plugins::{
    JsonRpcRequest, McpWriteContext, PocFuture, PocSubmission, PocVerifier,
    handle_mcp_server_request_with_ctx, is_write_tool,
};
use policy::{AgentGrants, ScopePolicy};
use serde_json::{Value, json};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;

type TestResult = Result<(), Box<dyn Error>>;

const WRITE_TOOL_NAMES: [&str; 7] = [
    "send_http",
    "repeat_request",
    "run_plugin_action",
    "source_list",
    "source_read",
    "source_grep",
    "record_finding",
];

fn temp_dir(label: &str) -> Result<PathBuf, Box<dyn Error>> {
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)?
        .as_nanos();
    let dir =
        std::env::temp_dir().join(format!("penta-mcpw-{label}-{}-{nanos}", std::process::id()));
    std::fs::create_dir_all(&dir)?;
    Ok(std::fs::canonicalize(dir)?)
}

/// A target that answers every request with `hello` and counts the connections it saw.
async fn target() -> Result<(u16, Arc<AtomicUsize>), Box<dyn Error>> {
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let port = listener.local_addr()?.port();
    let seen = Arc::new(AtomicUsize::new(0));
    let counter = Arc::clone(&seen);
    tokio::spawn(async move {
        loop {
            let Ok((mut stream, _)) = listener.accept().await else {
                return;
            };
            counter.fetch_add(1, Ordering::SeqCst);
            tokio::spawn(async move {
                let mut buf = [0_u8; 4096];
                let mut got = Vec::new();
                while !got.windows(4).any(|w| w == b"\r\n\r\n") {
                    match stream.read(&mut buf).await {
                        Ok(0) | Err(_) => return,
                        Ok(n) => got.extend_from_slice(&buf[..n]),
                    }
                }
                let _ = stream
                    .write_all(
                        b"HTTP/1.1 200 OK\r\ncontent-type: text/plain\r\ncontent-length: 5\r\nconnection: close\r\n\r\nhello",
                    )
                    .await;
            });
        }
    });
    Ok((port, seen))
}

struct Harness {
    store: WorkspaceStore,
    blobs: BlobStore,
    workspace: PathBuf,
    source: PathBuf,
}

impl Harness {
    fn new(label: &str) -> Result<Self, Box<dyn Error>> {
        let workspace = temp_dir(label)?;
        let source = workspace.join("src-root");
        std::fs::create_dir_all(source.join("app"))?;
        std::fs::write(
            source.join("app/main.rs"),
            "fn main() {}\nlet x = 1;\nlet y = 2;\n",
        )?;
        std::fs::write(source.join("notes.txt"), "TODO: fix login\n")?;
        std::fs::write(workspace.join("secret.txt"), "outside the repo\n")?;
        #[cfg(unix)]
        std::os::unix::fs::symlink(workspace.join("secret.txt"), source.join("link.txt"))?;
        Ok(Self {
            store: WorkspaceStore::open_in_memory()?,
            blobs: BlobStore::open(workspace.join("blobs"))?,
            workspace,
            source,
        })
    }

    fn ctx<'a>(
        &'a self,
        scope: ScopePolicy,
        verifier: Option<&'a dyn PocVerifier>,
    ) -> Result<McpWriteContext<'a>, Box<dyn Error>> {
        Ok(McpWriteContext {
            sessions: Default::default(),
            budget: Default::default(),
            traffic: Default::default(),
            scope: Box::new(move || Ok(scope.clone())),
            store: &self.store,
            blobs: Some(&self.blobs),
            repo: Some(ConfinedRepo::open(&self.source)?),
            workspace: self.workspace.clone(),
            proxy_url: None,
            verifier,
            grants: Default::default(),
            docker: None,
            view: plugins::workspace_view(&self.workspace),
        })
    }

    fn allow(&self, pattern: &str) -> TestResult {
        self.rule(pattern, "allow")
    }

    fn rule(&self, pattern: &str, action: &str) -> TestResult {
        self.store.upsert_approval_rule(&ApprovalRuleRecord {
            id: format!("rule-{action}-{pattern}"),
            name: format!("{action} {pattern}"),
            enabled: true,
            match_kind: "string".to_string(),
            pattern: pattern.to_string(),
            action: action.to_string(),
            created_at_ms: 0,
        })?;
        Ok(())
    }
}

fn lab_scope() -> ScopePolicy {
    ScopePolicy::new(vec!["127.0.0.1".to_string()], vec![], true)
}

async fn rpc(ctx: &McpWriteContext<'_>, method: &str, params: Value) -> Value {
    let req = JsonRpcRequest {
        jsonrpc: "2.0".to_string(),
        id: json!(1),
        method: method.to_string(),
        params,
    };
    let resp = handle_mcp_server_request_with_ctx(&req, None, ctx).await;
    serde_json::to_value(resp).unwrap_or(Value::Null)
}

/// `(is_error, parsed text)` of one `tools/call`.
async fn call(ctx: &McpWriteContext<'_>, name: &str, args: Value) -> (bool, Value) {
    let resp = rpc(
        ctx,
        "tools/call",
        json!({ "name": name, "arguments": args }),
    )
    .await;
    let result = &resp["result"];
    let text = result["content"][0]["text"].as_str().unwrap_or("");
    let is_error = result["isError"].as_bool().unwrap_or(false);
    let value = serde_json::from_str(text).unwrap_or_else(|_| Value::String(text.to_string()));
    (is_error, value)
}

fn reason(v: &Value) -> String {
    v.as_str().unwrap_or_default().to_string()
}

#[tokio::test]
async fn in_scope_request_is_sent_and_recorded_out_of_scope_is_refused() -> TestResult {
    let h = Harness::new("send")?;
    let (port, seen) = target().await?;
    let (other_port, other_seen) = target().await?;
    let ctx = h.ctx(lab_scope(), None)?;

    let (err, out) = call(
        &ctx,
        "send_http",
        json!({ "method": "GET", "url": format!("http://127.0.0.1:{port}/hi") }),
    )
    .await;
    assert!(!err, "{out}");
    assert_eq!(out["status_code"], 200);
    assert!(out["body"].as_str().unwrap_or("").contains("hello"));
    let id = out["traffic_id"].as_i64().ok_or("traffic_id")?;
    let row = h.store.get_traffic_by_id(id)?.ok_or("row recorded")?;
    assert_eq!(row.path, "/hi");
    assert_eq!(seen.load(Ordering::SeqCst), 1);

    // `localhost` reaches the second listener but is not in scope.
    let (err, out) = call(
        &ctx,
        "send_http",
        json!({ "url": format!("http://localhost:{other_port}/") }),
    )
    .await;
    assert!(err);
    assert!(reason(&out).starts_with("refused:"), "{out}");
    assert_eq!(other_seen.load(Ordering::SeqCst), 0);
    assert_eq!(h.store.list_traffic(10)?.len(), 1);
    Ok(())
}

#[tokio::test]
async fn an_answer_that_broke_off_is_called_cut() -> TestResult {
    let h = Harness::new("cut")?;
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let port = listener.local_addr()?.port();
    tokio::spawn(async move {
        while let Ok((mut stream, _)) = listener.accept().await {
            let mut buf = [0_u8; 4096];
            let _ = stream.read(&mut buf).await;
            let _ = stream
                .write_all(
                    b"HTTP/1.1 200 OK\r\ncontent-type: text/event-stream\r\ncontent-length: 90\r\nconnection: close\r\n\r\ndata: start",
                )
                .await;
        }
    });
    let ctx = h.ctx(lab_scope(), None)?;
    let (err, out) = call(
        &ctx,
        "send_http",
        json!({ "url": format!("http://127.0.0.1:{port}/") }),
    )
    .await;
    assert!(!err, "{out}");
    assert_eq!(out["status_code"], 200);
    assert_eq!(out["body_truncated"], true);
    let why = out["body_cut"].as_str().ok_or("body_cut")?;
    assert!(why.contains("only the start of the body came"), "{why}");
    Ok(())
}

#[tokio::test]
async fn non_get_needs_an_approval_rule_and_the_passive_lock_wins() -> TestResult {
    let h = Harness::new("approval")?;
    let (port, seen) = target().await?;
    let ctx = h.ctx(lab_scope(), None)?;
    let post =
        json!({ "method": "POST", "url": format!("http://127.0.0.1:{port}/x"), "body": "a=1" });

    let (err, out) = call(&ctx, "send_http", post.clone()).await;
    assert!(err);
    assert!(reason(&out).contains("requires operator approval"), "{out}");
    // The agent cannot approve itself through an argument.
    let mut sneaky = post.clone();
    sneaky["approved"] = json!(true);
    let (err, _) = call(&ctx, "send_http", sneaky).await;
    assert!(err);
    assert_eq!(seen.load(Ordering::SeqCst), 0);

    h.allow("POST http://127.0.0.1")?;
    let (err, out) = call(&ctx, "send_http", post.clone()).await;
    assert!(!err, "{out}");
    assert_eq!(seen.load(Ordering::SeqCst), 1);

    let locked = h.ctx(lab_scope().with_passive_only_lock(true), None)?;
    let (err, out) = call(&locked, "send_http", post).await;
    assert!(err);
    assert!(reason(&out).contains("passive_only_lock"), "{out}");
    assert_eq!(seen.load(Ordering::SeqCst), 1);
    Ok(())
}

#[tokio::test]
async fn repeat_request_checks_the_edited_url_and_leaves_the_original() -> TestResult {
    let h = Harness::new("repeat")?;
    let (port, seen) = target().await?;
    let (other_port, other_seen) = target().await?;
    let ctx = h.ctx(lab_scope(), None)?;
    let (_, first) = call(
        &ctx,
        "send_http",
        json!({ "url": format!("http://127.0.0.1:{port}/a"), "headers": { "x-one": "1" } }),
    )
    .await;
    let original = first["traffic_id"].as_i64().ok_or("id")?;

    let (err, out) = call(
        &ctx,
        "repeat_request",
        json!({ "traffic_id": original, "edits": { "url": format!("http://localhost:{other_port}/a") } }),
    )
    .await;
    assert!(err);
    assert!(reason(&out).starts_with("refused:"), "{out}");
    assert_eq!(other_seen.load(Ordering::SeqCst), 0);

    let (err, out) = call(
        &ctx,
        "repeat_request",
        json!({ "traffic_id": original, "edits": { "set_headers": { "x-two": "2" }, "remove_headers": ["x-one"] } }),
    )
    .await;
    assert!(!err, "{out}");
    let new_id = out["traffic_id"].as_i64().ok_or("new id")?;
    assert_ne!(new_id, original);
    assert_eq!(out["original"]["traffic_id"], original);
    assert_eq!(out["diff"]["status_changed"], false);
    assert_eq!(seen.load(Ordering::SeqCst), 2);
    let new_row = h.store.get_traffic_by_id(new_id)?.ok_or("new row")?;
    assert!(new_row.request_headers_json.contains("x-two"));
    assert!(!new_row.request_headers_json.contains("x-one"));
    let old_row = h.store.get_traffic_by_id(original)?.ok_or("old row")?;
    assert!(old_row.request_headers_json.contains("x-one"));
    assert!(!old_row.request_headers_json.contains("x-two"));
    Ok(())
}

#[tokio::test]
async fn a_request_whose_body_is_lost_is_not_repeated_without_it() -> TestResult {
    let h = Harness::new("repeat-lost")?;
    let (port, seen) = target().await?;
    let ctx = h.ctx(lab_scope(), None)?;
    let (_, first) = call(
        &ctx,
        "send_http",
        json!({ "url": format!("http://127.0.0.1:{port}/a") }),
    )
    .await;
    let id = first["traffic_id"].as_i64().ok_or("id")?;
    let mut row = h.store.get_traffic_by_id(id)?.ok_or("row")?;
    row.request_body_missing = true;
    let lost = h.store.record_traffic(&row)?;
    let (err, out) = call(&ctx, "repeat_request", json!({ "traffic_id": lost })).await;
    assert!(err, "{out}");
    assert_eq!(seen.load(Ordering::SeqCst), 1);
    Ok(())
}

#[tokio::test]
async fn a_repeat_of_a_cut_answer_reports_no_size_difference() -> TestResult {
    let h = Harness::new("repeat-cut")?;
    let (port, _) = target().await?;
    let ctx = h.ctx(lab_scope(), None)?;
    let (_, first) = call(
        &ctx,
        "send_http",
        json!({ "url": format!("http://127.0.0.1:{port}/a") }),
    )
    .await;
    let id = first["traffic_id"].as_i64().ok_or("id")?;
    let mut row = h.store.get_traffic_by_id(id)?.ok_or("row")?;
    let (_, whole) = call(&ctx, "repeat_request", json!({ "traffic_id": id })).await;
    assert_eq!(whole["diff"]["response_bytes_delta"], 0, "{whole}");

    row.state_reason = format!("{}: the first 2 bytes are kept", domain::CAPTURE_CUT_REASON);
    let cut = h.store.record_traffic(&row)?;
    let (err, out) = call(&ctx, "repeat_request", json!({ "traffic_id": cut })).await;
    assert!(!err, "{out}");
    assert!(out["original"]["response_bytes"].is_null(), "{out}");
    assert!(out["diff"]["response_bytes_delta"].is_null(), "{out}");
    Ok(())
}

/// The workspace is often inside the source folder, so its secret files are within reach.
#[tokio::test]
async fn no_source_tool_gives_out_a_file_penta_keeps_secrets_in() -> TestResult {
    let h = Harness::new("source-secrets")?;
    let data = h.source.join(".penta/workspace");
    std::fs::create_dir_all(&data)?;
    let secret = "hunter2-is-a-secret";
    let names = [
        ".penta-vault-logins.json",
        ".penta-vault-logins.json.tmp-1",
        ".penta-vault-proxy-auth.json",
        ".penta-vault-jwt-keys.json",
        ".penta-vault-agent-secrets.json",
        "penta-proxy-ca.key.pem",
    ];
    for name in names {
        std::fs::write(data.join(name), secret)?;
    }
    let mut paths: Vec<String> = names
        .iter()
        .map(|name| format!(".penta/workspace/{name}"))
        .collect();
    paths.push(".penta/workspace/.PENTA-Vault-Logins.JSON".to_string());
    #[cfg(unix)]
    {
        std::os::unix::fs::symlink(".penta/workspace", h.source.join("data"))?;
        std::os::unix::fs::symlink(
            ".penta/workspace/.penta-vault-logins.json",
            h.source.join("plain.txt"),
        )?;
        paths.push("data/.penta-vault-logins.json".to_string());
        paths.push("plain.txt".to_string());
    }
    let ctx = h.ctx(lab_scope(), None)?;

    for path in paths {
        let (err, out) = call(&ctx, "source_read", json!({ "path": path })).await;
        assert!(err && !out.to_string().contains(secret), "{path}: {out}");
    }
    let (_, list) = call(&ctx, "source_list", json!({})).await;
    let list = list.to_string();
    assert!(list.contains("app/main.rs"), "{list}");
    assert!(!names.iter().any(|name| list.contains(name)), "{list}");
    let (err, grep) = call(&ctx, "source_grep", json!({ "pattern": "hunter2" })).await;
    assert!(!err && !grep.to_string().contains(secret), "{grep}");
    Ok(())
}

#[tokio::test]
async fn source_tools_stay_inside_the_repo() -> TestResult {
    let h = Harness::new("source")?;
    let ctx = h.ctx(lab_scope(), None)?;

    let (err, out) = call(
        &ctx,
        "source_read",
        json!({ "path": "app/main.rs", "start_line": 2, "end_line": 3 }),
    )
    .await;
    assert!(!err, "{out}");
    assert_eq!(out["text"], "let x = 1;\nlet y = 2;");

    let (err, out) = call(&ctx, "source_read", json!({ "path": "../secret.txt" })).await;
    assert!(err, "{out}");
    let abs = h.workspace.join("secret.txt");
    let (err, _) = call(
        &ctx,
        "source_read",
        json!({ "path": abs.display().to_string() }),
    )
    .await;
    assert!(err);
    #[cfg(unix)]
    {
        let (err, out) = call(&ctx, "source_read", json!({ "path": "link.txt" })).await;
        assert!(err, "a symlink out of the repo must not be read: {out}");
    }
    let (err, _) = call(&ctx, "source_list", json!({ "dir": ".." })).await;
    assert!(err);

    let (err, out) = call(&ctx, "source_list", json!({ "dir": "app" })).await;
    assert!(!err, "{out}");
    assert_eq!(out["files"], json!(["app/main.rs"]));

    let (err, out) = call(&ctx, "source_grep", json!({ "pattern": "let [xy]" })).await;
    assert!(!err, "{out}");
    assert_eq!(
        out["hits"],
        json!(["app/main.rs:2:let x = 1;", "app/main.rs:3:let y = 2;"])
    );
    let (_, out) = call(
        &ctx,
        "source_grep",
        json!({ "pattern": "outside the repo" }),
    )
    .await;
    assert_eq!(out["hits"], json!([]));
    let (_, out) = call(
        &ctx,
        "source_grep",
        json!({ "pattern": "TODO", "path_glob": "app/**" }),
    )
    .await;
    assert_eq!(out["hits"], json!([]));
    let (_, out) = call(
        &ctx,
        "source_grep",
        json!({ "pattern": "TODO", "path_glob": "*.txt" }),
    )
    .await;
    assert_eq!(out["hits"], json!(["notes.txt:1:TODO: fix login"]));
    Ok(())
}

#[tokio::test]
async fn record_finding_lands_as_a_candidate_with_checked_evidence() -> TestResult {
    let h = Harness::new("finding")?;
    let (port, _) = target().await?;
    let ctx = h.ctx(lab_scope(), None)?;
    let (_, sent) = call(
        &ctx,
        "send_http",
        json!({ "url": format!("http://127.0.0.1:{port}/") }),
    )
    .await;
    let traffic_id = sent["traffic_id"].as_i64().ok_or("id")?;
    let base = json!({
        "title": "Reflected input",
        "cwe": "CWE-79",
        "severity": "medium",
        "summary": "The q parameter is echoed.",
        "evidence": [{ "traffic_id": traffic_id }, { "file": "app/main.rs", "line": 2 }],
        "counterevidence": "none found",
    });

    let (err, out) = call(&ctx, "record_finding", base.clone()).await;
    assert!(!err, "{out}");
    assert_eq!(out["status"], "candidate");
    let findings = h.store.list_findings()?;
    assert_eq!(findings.len(), 1);
    assert_eq!(findings[0].status, "candidate");
    assert!(findings[0].summary.contains("Counterevidence: none found"));
    // An agent's report is a claim: nothing was verified.
    let levels: Vec<String> = h
        .store
        .list_finding_evidence(Some(&findings[0].id))?
        .into_iter()
        .map(|e| e.poe_level)
        .collect();
    assert_eq!(levels, ["L1"]);

    // A retry does not duplicate the finding or its evidence.
    let (err, again) = call(&ctx, "record_finding", base.clone()).await;
    assert!(!err);
    assert_eq!(again["finding_id"], out["finding_id"]);
    assert_eq!(h.store.list_findings()?.len(), 1);
    assert_eq!(
        h.store.list_finding_evidence(Some(&findings[0].id))?.len(),
        1
    );

    // The caller cannot choose a status.
    let mut with_status = base.clone();
    with_status["status"] = json!("confirmed");
    let (_, out) = call(&ctx, "record_finding", with_status).await;
    assert_ne!(out["status"], "confirmed");
    assert!(
        h.store
            .list_findings()?
            .iter()
            .all(|f| f.status == "candidate")
    );

    for (evidence, label) in [
        (json!([{ "traffic_id": 9999 }]), "missing traffic row"),
        (
            json!([{ "file": "app/main.rs", "line": 99 }]),
            "line past the end",
        ),
        (
            json!([{ "file": "../secret.txt", "line": 1 }]),
            "path outside the repo",
        ),
        (json!([]), "no evidence"),
    ] {
        let mut bad = base.clone();
        bad["title"] = json!(format!("Other {label}"));
        bad["evidence"] = evidence;
        let (err, out) = call(&ctx, "record_finding", bad).await;
        assert!(err, "{label}: {out}");
    }
    assert_eq!(h.store.list_findings()?.len(), 1);
    Ok(())
}

#[cfg(unix)]
#[tokio::test]
async fn plugin_action_with_an_out_of_scope_target_is_refused() -> TestResult {
    let h = Harness::new("plugin")?;
    let dir = h.workspace.join("plugins/fake");
    std::fs::create_dir_all(&dir)?;
    std::fs::write(
        dir.join("plugin.yaml"),
        "apiVersion: penta/v1\nid: fake\nname: Fake tool\nversion: 1.0.0\nsummary: A fake tool used by the tests.\nlicense: MIT\nrisk: passive\nguide: GUIDE.md\nruntime:\n  tier: 3\n  network: direct\n  host:\n    command: [\"{{plugin_dir}}/poke\"]\nactions:\n  - name: scan\n    description: Scan a host.\n    risk: passive\n    args_template: [\"{{target}}\"]\n    params:\n      target: { type: host, required: true, scope_checked: true }\n",
    )?;
    std::fs::write(
        dir.join("GUIDE.md"),
        "# Fake tool\nUsed by the tests only.\n",
    )?;
    let poke = dir.join("poke");
    std::fs::write(&poke, "#!/bin/sh\ntouch \"$PWD/ran\"\n")?;
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&poke, std::fs::Permissions::from_mode(0o755))?;
    }
    let ctx = h.ctx(lab_scope(), None)?;
    let args = json!({ "plugin": "fake", "action": "scan", "args": { "target": "evil.example" } });

    // Without an allow rule the run needs approval.
    let (err, out) = call(&ctx, "run_plugin_action", args.clone()).await;
    assert!(err);
    assert!(reason(&out).contains("requires operator approval"), "{out}");

    // With one, the plan still checks the target against scope.
    h.allow("run_plugin_action")?;
    let (err, out) = call(&ctx, "run_plugin_action", args).await;
    assert!(err);
    assert!(
        reason(&out).contains("policy denied plugin action"),
        "{out}"
    );
    let ran = std::fs::read_dir(h.workspace.join("runs/fake"))?
        .filter_map(Result::ok)
        .any(|run| run.path().join("ran").exists());
    assert!(!ran, "the refused action must not have started");

    let (err, out) = call(
        &ctx,
        "run_plugin_action",
        json!({ "plugin": "../fake", "action": "scan" }),
    )
    .await;
    assert!(err, "{out}");
    Ok(())
}

struct StubVerifier;

impl PocVerifier for StubVerifier {
    fn schema(&self) -> Value {
        json!({ "type": "object", "title": "stub proof gate input" })
    }

    fn further_sends(&self, _: &Value) -> Vec<&'static str> {
        Vec::new()
    }

    fn verify<'a>(&'a self, submission: PocSubmission<'a>) -> PocFuture<'a> {
        Box::pin(async move {
            Ok(json!({
                "attack_url": submission.arguments["attack"]["url"],
                "control_url": submission.arguments["control"]["url"],
                "has_source": submission.repo_root.is_some(),
                "has_blobs": submission.blobs.is_some(),
            }))
        })
    }
}

#[tokio::test]
async fn verify_poc_exists_only_with_a_verifier_and_stays_in_scope() -> TestResult {
    let h = Harness::new("poc")?;
    let (port, _) = target().await?;
    let without = h.ctx(lab_scope(), None)?;
    let listed = rpc(&without, "tools/list", json!({})).await;
    assert!(!listed.to_string().contains("verify_poc"));
    let resp = rpc(
        &without,
        "tools/call",
        json!({ "name": "verify_poc", "arguments": {} }),
    )
    .await;
    assert!(
        resp["error"]["message"]
            .as_str()
            .unwrap_or("")
            .contains("unknown MCP tool")
    );

    let verifier = StubVerifier;
    let with = h.ctx(lab_scope(), Some(&verifier))?;
    let listed = rpc(&with, "tools/list", json!({})).await;
    let entry = listed["result"]["tools"]
        .as_array()
        .ok_or("tools")?
        .iter()
        .find(|t| t["name"] == "verify_poc")
        .ok_or("verify_poc is not listed")?;
    assert_eq!(
        entry["inputSchema"]["title"], "stub proof gate input",
        "tools/list shows the verifier's schema"
    );
    let submission = |url: String| json!({ "attack": { "method": "GET", "url": url.clone() }, "control": { "url": url } });
    let (err, out) = call(
        &with,
        "verify_poc",
        submission(format!("http://127.0.0.1:{port}/")),
    )
    .await;
    assert!(!err, "{out}");
    assert_eq!(out["attack_url"], format!("http://127.0.0.1:{port}/"));
    assert_eq!(out["has_source"], true);
    let (err, _) = call(
        &with,
        "verify_poc",
        submission(format!("http://localhost:{port}/")),
    )
    .await;
    assert!(
        err,
        "an out-of-scope attack target must be refused before the verifier runs"
    );
    let (err, _) = call(&with, "verify_poc", json!({})).await;
    assert!(err, "a call without an attack request is refused");
    Ok(())
}

fn poc_call(attack: (&str, String), control: (&str, String)) -> Value {
    json!({
        "attack": { "method": attack.0, "url": attack.1 },
        "control": { "method": control.0, "url": control.1 },
    })
}

#[tokio::test]
async fn verify_poc_authorizes_and_audits_the_control_and_the_replay_on_their_own() -> TestResult {
    let h = Harness::new("poc-control")?;
    let (port, _) = target().await?;
    let verifier = StubVerifier;
    let ctx = h.ctx(lab_scope(), Some(&verifier))?;
    let base = format!("http://127.0.0.1:{port}");

    // A control the deny rule covers refuses the call, however it is spelled, and nothing runs.
    h.rule(&format!("{base}/admin"), "deny")?;
    let (err, out) = call(
        &ctx,
        "verify_poc",
        poc_call(
            ("GET", format!("{base}/ok")),
            ("GET", format!("{base}/%61dmin")),
        ),
    )
    .await;
    assert!(err && reason(&out).contains("refused:"), "{out}");
    let audit = h.store.list_approval_history(50)?;
    assert!(
        audit.iter().any(|a| a.decision == "deny"
            && a.action_summary.contains("verify_poc [control]")
            && a.action_summary.contains("/admin")),
        "{audit:?}"
    );

    // A mutating control raises the risk of the whole call: approval is needed for the attack
    // too, and without a rule the call is refused before anything is sent.
    let (err, out) = call(
        &ctx,
        "verify_poc",
        poc_call(("GET", format!("{base}/ok")), ("POST", format!("{base}/c"))),
    )
    .await;
    assert!(
        err && reason(&out).contains("requires operator approval"),
        "{out}"
    );

    // With a rule that allows them, the gate gets canonical URLs and every request leaves a row.
    h.allow(&format!("127.0.0.1:{port}/"))?;
    let before = h.store.list_approval_history(200)?.len();
    let (err, out) = call(
        &ctx,
        "verify_poc",
        poc_call(
            ("GET", format!("{base}/%61")),
            ("POST", format!("HTTP://127.0.0.1:{port}/%62")),
        ),
    )
    .await;
    assert!(!err, "{out}");
    assert_eq!(out["attack_url"], format!("{base}/a"));
    assert_eq!(out["control_url"], format!("{base}/b"));
    let rows: Vec<_> = h
        .store
        .list_approval_history(200)?
        .into_iter()
        .take(h.store.list_approval_history(200)?.len() - before)
        .collect();
    let summaries: Vec<&str> = rows.iter().map(|a| a.action_summary.as_str()).collect();
    assert_eq!(rows.len(), 3, "{summaries:?}");
    assert!(rows.iter().all(|a| a.decision == "allow"), "{summaries:?}");
    for needle in ["[control]", "[replay]"] {
        assert!(
            summaries.iter().any(|s| s.contains(needle)),
            "{summaries:?}"
        );
    }
    assert!(
        summaries
            .iter()
            .any(|s| s.contains("POST") && s.contains("/b")),
        "the control keeps its own subject: {summaries:?}"
    );
    Ok(())
}

#[tokio::test]
async fn listed_tools_match_dispatch_and_refusals_are_audited() -> TestResult {
    let h = Harness::new("table")?;
    let verifier = StubVerifier;
    let ctx = h.ctx(lab_scope(), Some(&verifier))?;
    let listed = rpc(&ctx, "tools/list", json!({})).await;
    let names: Vec<&str> = listed["result"]["tools"]
        .as_array()
        .ok_or("tools")?
        .iter()
        .filter_map(|t| t["name"].as_str())
        .collect();
    for expected in WRITE_TOOL_NAMES
        .iter()
        .chain(&["verify_poc", "list_findings"])
    {
        assert!(names.contains(expected), "{expected} is not listed");
    }
    for name in &names {
        let resp = rpc(&ctx, "tools/call", json!({ "name": name, "arguments": {} })).await;
        let msg = resp["error"]["message"].as_str().unwrap_or("");
        assert!(
            !msg.contains("unknown MCP tool"),
            "{name} is listed but not dispatched"
        );
    }

    let (port, _) = target().await?;
    let _ = call(
        &ctx,
        "send_http",
        json!({ "url": format!("http://localhost:{port}/") }),
    )
    .await;
    let audit = h.store.list_approval_history(50)?;
    assert!(
        audit.iter().any(|a| a.decision == "deny"
            && a.decided_by == "mcp"
            && a.action_summary.contains("send_http")),
        "{audit:?}"
    );
    Ok(())
}

#[test]
fn host_permission_prompt_follows_the_write_table() {
    for name in [
        "send_http",
        "repeat_request",
        "run_plugin_action",
        "record_finding",
        "verify_poc",
        "mcp__penta__send_http",
    ] {
        assert!(is_write_tool(name), "{name}");
    }
    for name in [
        "source_read",
        "source_list",
        "source_grep",
        "list_findings",
        "query_traffic",
        "send_http_extra",
    ] {
        assert!(!is_write_tool(name), "{name}");
    }
}

/// A tier 2 plugin runs through the docker client handed to the server; here a script that
/// prints its arguments stands in for `docker`.
#[cfg(unix)]
#[tokio::test]
async fn tier_two_action_runs_through_the_docker_client_after_the_scope_check() -> TestResult {
    use std::os::unix::fs::PermissionsExt;
    let h = Harness::new("tier2")?;
    let dir = h.workspace.join("plugins/boxed");
    std::fs::create_dir_all(&dir)?;
    std::fs::write(
        dir.join("plugin.yaml"),
        "apiVersion: penta/v1\nid: boxed\nname: Boxed tool\nversion: 1.0.0\nsummary: A container tool used by the tests.\nlicense: MIT\nrisk: passive\nguide: GUIDE.md\nruntime:\n  tier: 2\n  network: none\n  container:\n    image: ghcr.io/example/tool@sha256:0000000000000000000000000000000000000000000000000000000000000000\nactions:\n  - name: scan\n    description: Scan a host.\n    risk: passive\n    args_template: [\"{{target}}\"]\n    params:\n      target: { type: host, required: true, scope_checked: true }\n",
    )?;
    std::fs::write(
        dir.join("GUIDE.md"),
        "# Boxed tool\nUsed by the tests only.\n",
    )?;
    let client_dir = temp_dir("docker-client")?;
    let fake = client_dir.join("fake-docker");
    std::fs::write(&fake, "#!/bin/sh\necho \"docker-double $*\"\n")?;
    std::fs::set_permissions(&fake, std::fs::Permissions::from_mode(0o755))?;
    let mut ctx = h.ctx(lab_scope(), None)?;
    ctx.docker = Some(plugins::DockerClient {
        program: fake.display().to_string(),
        client_dir,
        host: None,
    });
    h.allow("run_plugin_action")?;

    let (err, out) = call(
        &ctx,
        "run_plugin_action",
        json!({ "plugin": "boxed", "action": "scan", "args": { "target": "evil.example" } }),
    )
    .await;
    assert!(err);
    assert!(
        reason(&out).contains("policy denied plugin action"),
        "{out}"
    );

    let (err, out) = call(
        &ctx,
        "run_plugin_action",
        json!({ "plugin": "boxed", "action": "scan", "args": { "target": "127.0.0.1" } }),
    )
    .await;
    assert!(!err, "{out}");
    assert_eq!(out["exit_code"], 0);
    let stdout = out["stdout"].as_str().unwrap_or("");
    assert!(stdout.contains("docker-double run"), "{stdout}");
    assert!(stdout.contains("127.0.0.1"), "{stdout}");

    // A plugin tier this server does not run is refused with the reason.
    let tier1 = h.workspace.join("plugins/binary");
    std::fs::create_dir_all(&tier1)?;
    std::fs::write(
        tier1.join("plugin.yaml"),
        "apiVersion: penta/v1\nid: binary\nname: Binary tool\nversion: 1.0.0\nsummary: A binary tool used by the tests.\nlicense: MIT\nrisk: passive\nguide: GUIDE.md\nruntime:\n  tier: 1\n  network: none\n  binary:\n    entrypoint: sometool\nactions:\n  - name: scan\n    description: Scan.\n    risk: passive\n    args_template: []\n",
    )?;
    std::fs::write(
        tier1.join("GUIDE.md"),
        "# Binary tool\nUsed by the tests only.\n",
    )?;
    let (err, out) = call(
        &ctx,
        "run_plugin_action",
        json!({ "plugin": "binary", "action": "scan" }),
    )
    .await;
    assert!(err);
    assert!(reason(&out).contains("desktop app only"), "{out}");
    Ok(())
}

/// A target that answers every request with `response` and keeps the requests it got.
async fn scripted_target(
    response: &'static str,
) -> Result<(u16, Arc<std::sync::Mutex<Vec<String>>>), Box<dyn Error>> {
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let port = listener.local_addr()?.port();
    let seen = Arc::new(std::sync::Mutex::new(Vec::new()));
    let sink = Arc::clone(&seen);
    tokio::spawn(async move {
        loop {
            let Ok((mut stream, _)) = listener.accept().await else {
                return;
            };
            let sink = Arc::clone(&sink);
            tokio::spawn(async move {
                let mut buf = [0_u8; 4096];
                let mut got = Vec::new();
                while !got.windows(4).any(|w| w == b"\r\n\r\n") {
                    match stream.read(&mut buf).await {
                        Ok(0) | Err(_) => return,
                        Ok(n) => got.extend_from_slice(&buf[..n]),
                    }
                }
                if let Ok(mut all) = sink.lock() {
                    all.push(String::from_utf8_lossy(&got).into_owned());
                }
                let _ = stream.write_all(response.as_bytes()).await;
            });
        }
    });
    Ok((port, seen))
}

const OK_RESPONSE: &str = "HTTP/1.1 200 OK\r\ncontent-length: 2\r\nconnection: close\r\n\r\nok";

fn requests(seen: &Arc<std::sync::Mutex<Vec<String>>>) -> usize {
    seen.lock().map(|v| v.len()).unwrap_or(usize::MAX)
}

#[tokio::test]
async fn approval_rules_see_the_normalized_url_not_the_callers_spelling() -> TestResult {
    let h = Harness::new("normalize")?;
    let (port, seen) = scripted_target(OK_RESPONSE).await?;
    let scope = ScopePolicy::new(vec!["127.0.0.1".into(), "localhost".into()], vec![], true);
    let ctx = h.ctx(scope, None)?;

    // An allow rule for a GET cannot be matched by text smuggled into a POST's URL.
    h.allow(&format!("GET http://127.0.0.1:{port}/"))?;
    let (err, out) = call(
        &ctx,
        "send_http",
        json!({ "method": "POST", "url": format!("http://127.0.0.1:{port}/x?q= GET http://127.0.0.1:{port}/") }),
    )
    .await;
    assert!(err, "{out}");
    assert!(reason(&out).contains("requires operator approval"), "{out}");
    assert_eq!(requests(&seen), 0);

    // A deny rule holds however the URL is spelled.
    h.rule(&format!("http://127.0.0.1:{port}/admin"), "deny")?;
    h.rule(&format!("http://localhost:{port}/admin"), "deny")?;
    for url in [
        format!("http://127.0.0.1:{port}/x/../admin"),
        format!("http://127.0.0.1:{port}/%61dmin"),
        format!("http://127.0.0.1:{port}/x/%2e%2e/%41dmin").replace("%41", "%61"),
        format!("HTTP://LocalHost:{port}/x/../%61dmin"),
    ] {
        let (err, out) = call(&ctx, "send_http", json!({ "url": url.clone() })).await;
        assert!(err, "{url}: {out}");
        assert!(reason(&out).starts_with("refused:"), "{url}: {out}");
    }
    assert_eq!(requests(&seen), 0);
    Ok(())
}

#[tokio::test]
async fn a_request_that_needed_approval_does_not_follow_redirects() -> TestResult {
    let h = Harness::new("redirect")?;
    let (port, seen) = scripted_target(
        "HTTP/1.1 307 Temporary Redirect\r\nlocation: /other\r\ncontent-length: 0\r\nconnection: close\r\n\r\n",
    )
    .await?;
    let ctx = h.ctx(lab_scope(), None)?;
    h.allow(&format!("POST http://127.0.0.1:{port}/a"))?;
    let (err, out) = call(
        &ctx,
        "send_http",
        json!({ "method": "POST", "url": format!("http://127.0.0.1:{port}/a"), "body": "x=1", "follow_redirects": true }),
    )
    .await;
    assert!(!err, "{out}");
    assert_eq!(out["status_code"], 307);
    assert_eq!(requests(&seen), 1, "the 307 must not be replayed to /other");

    // A passive request still follows, one more request to the same listener.
    let (err, out) = call(
        &ctx,
        "send_http",
        json!({ "url": format!("http://127.0.0.1:{port}/a"), "follow_redirects": true }),
    )
    .await;
    assert!(!err, "{out}");
    assert!(requests(&seen) > 2);
    Ok(())
}

#[tokio::test]
async fn framing_headers_from_the_caller_are_dropped() -> TestResult {
    let h = Harness::new("framing")?;
    let (port, seen) = scripted_target(OK_RESPONSE).await?;
    let ctx = h.ctx(lab_scope(), None)?;
    let (err, out) = call(
        &ctx,
        "send_http",
        json!({ "url": format!("http://127.0.0.1:{port}/"),
                "headers": { "Host": "other.example", "Content-Length": "99", "X-Keep": "1" } }),
    )
    .await;
    assert!(!err, "{out}");
    let (_, first) = (0, out["traffic_id"].as_i64().ok_or("id")?);
    let (err, out) = call(
        &ctx,
        "repeat_request",
        json!({ "traffic_id": first, "edits": { "set_headers": { "host": "other.example", "Transfer-Encoding": "chunked" } } }),
    )
    .await;
    assert!(!err, "{out}");
    let all = seen.lock().map_err(|e| e.to_string())?.clone();
    assert_eq!(all.len(), 2);
    for raw in &all {
        let lower = raw.to_ascii_lowercase();
        assert!(!lower.contains("other.example"), "{raw}");
        assert!(!lower.contains("transfer-encoding"), "{raw}");
        assert!(!lower.contains("content-length: 99"), "{raw}");
        assert!(lower.contains(&format!("host: 127.0.0.1:{port}")), "{raw}");
    }
    assert!(all[0].to_ascii_lowercase().contains("x-keep: 1"));
    Ok(())
}

#[tokio::test]
async fn record_finding_never_rewrites_a_finding_it_matches() -> TestResult {
    let h = Harness::new("nodedup")?;
    let (port, _) = target().await?;
    let ctx = h.ctx(lab_scope(), None)?;
    let (_, a) = call(
        &ctx,
        "send_http",
        json!({ "url": format!("http://127.0.0.1:{port}/orders/1") }),
    )
    .await;
    let (_, b) = call(
        &ctx,
        "send_http",
        json!({ "url": format!("http://127.0.0.1:{port}/orders/2") }),
    )
    .await;
    let (first, second) = (
        a["traffic_id"].as_i64().ok_or("a")?,
        b["traffic_id"].as_i64().ok_or("b")?,
    );
    let report = |title: &str, severity: &str, traffic: i64| {
        json!({ "title": title, "cwe": "CWE-79", "severity": severity, "summary": format!("{title} summary"),
                "evidence": [{ "traffic_id": traffic }], "counterevidence": "none found" })
    };
    let (_, out) = call(&ctx, "record_finding", report("Original", "low", first)).await;
    let id = out["finding_id"].as_str().ok_or("id")?.to_string();
    let mut confirmed = h.store.get_finding(&id)?.ok_or("finding")?;
    confirmed.status = "confirmed".to_string();
    h.store
        .upsert_finding(&confirmed, domain::VerdictSource::Scan)?;

    let (err, again) = call(
        &ctx,
        "record_finding",
        report("Rewrite attempt", "critical", second),
    )
    .await;
    assert!(!err, "{again}");
    assert_eq!(again["finding_id"], id.as_str());
    assert_eq!(again["deduplicated"], true);
    assert_eq!(again["title"], "Original");
    assert_eq!(again["place"], format!("127.0.0.1:{port}/orders/1"));
    assert_eq!(again["status"], "confirmed");
    let after = h.store.get_finding(&id)?.ok_or("finding")?;
    assert_eq!(after.severity, "low");
    assert_eq!(after.status, "confirmed");
    assert_eq!(after.title, "Original");
    assert_eq!(after.summary, confirmed.summary);
    assert_eq!(h.store.list_findings()?.len(), 1);
    let evidence = h.store.list_finding_evidence(Some(&id))?;
    assert!(
        evidence
            .iter()
            .any(|e| e.traffic_id == second && e.note.contains("Rewrite attempt summary"))
    );
    Ok(())
}

#[tokio::test]
async fn each_followed_redirect_hop_is_checked_and_audited() -> TestResult {
    let h = Harness::new("hops")?;
    let (port, seen) = scripted_target(
        "HTTP/1.1 302 Found\r\nlocation: /admin\r\ncontent-length: 0\r\nconnection: close\r\n\r\n",
    )
    .await?;
    let ctx = h.ctx(lab_scope(), None)?;
    h.rule(&format!("http://127.0.0.1:{port}/%61dmin"), "deny")?;
    h.rule(&format!("http://127.0.0.1:{port}/admin"), "deny")?;
    let (err, out) = call(
        &ctx,
        "send_http",
        json!({ "url": format!("http://127.0.0.1:{port}/a"), "follow_redirects": true }),
    )
    .await;
    assert!(!err, "{out}");
    assert_eq!(out["status_code"], 302, "the denied hop returns the 3xx");
    assert_eq!(requests(&seen), 1, "the denied hop was never sent");
    let audit = h.store.list_approval_history(50)?;
    assert!(
        audit
            .iter()
            .any(|a| a.decision == "deny" && a.action_summary.contains("/admin")),
        "{audit:?}"
    );
    assert!(
        audit
            .iter()
            .any(|a| a.decision == "allow" && a.action_summary.contains("/a")),
        "{audit:?}"
    );

    // Without the deny rule the hop is followed, and each hop leaves its own audit row.
    let h2 = Harness::new("hops-open")?;
    let (port, seen) = scripted_target(
        "HTTP/1.1 302 Found\r\nlocation: /admin\r\ncontent-length: 0\r\nconnection: close\r\n\r\n",
    )
    .await?;
    let ctx2 = h2.ctx(lab_scope(), None)?;
    let (err, out) = call(
        &ctx2,
        "send_http",
        json!({ "url": format!("http://127.0.0.1:{port}/a"), "follow_redirects": true }),
    )
    .await;
    assert!(!err);
    // The exchange of the request as asked is the first one, and the reply says to cite it.
    let first = &out["hop_traffic_ids"][0];
    assert!(
        out["note"]
            .as_str()
            .is_some_and(|n| n.contains(&format!("History id {first} "))),
        "{out}"
    );
    let sent = requests(&seen);
    assert!(sent > 2);
    assert_eq!(h2.store.list_approval_history(50)?.len(), sent);
    Ok(())
}

/// A known token format, and the padding that puts a cut of `limit` bytes ten bytes into it:
/// too few for the token to be recognised once it is cut.
fn token_across_the_cut(limit: usize) -> String {
    format!(
        "{} ghp_Qm7xZp2Lk9Vw4Rt6BnQm7xZp2Lk9Vw4Rt6Bn",
        "a".repeat(limit - 11)
    )
}

#[tokio::test]
async fn a_cut_response_body_keeps_no_part_of_a_token() -> TestResult {
    let h = Harness::new("cut-body")?;
    let body = token_across_the_cut(16 * 1024);
    let response = format!(
        "HTTP/1.1 200 OK\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{body}",
        body.len()
    );
    let (port, _seen) = scripted_target(response.leak()).await?;
    let ctx = h.ctx(lab_scope(), None)?;
    let (err, out) = call(
        &ctx,
        "send_http",
        json!({ "url": format!("http://127.0.0.1:{port}/") }),
    )
    .await;
    assert!(!err, "{out}");
    assert!(!out.to_string().contains("ghp_"), "{out}");
    Ok(())
}

#[tokio::test]
async fn a_cut_source_read_keeps_no_part_of_a_token() -> TestResult {
    let h = Harness::new("cut-source")?;
    std::fs::write(h.source.join("big.txt"), token_across_the_cut(64 * 1024))?;
    let ctx = h.ctx(lab_scope(), None)?;
    let (err, out) = call(&ctx, "source_read", json!({ "path": "big.txt" })).await;
    assert!(!err, "{out}");
    assert!(!out.to_string().contains("ghp_"), "the token is shown");
    Ok(())
}

#[cfg(unix)]
#[tokio::test]
async fn a_cut_plugin_output_keeps_no_part_of_a_token() -> TestResult {
    use std::os::unix::fs::PermissionsExt;
    let h = Harness::new("cut-plugin")?;
    let dir = h.workspace.join("plugins/boxed");
    std::fs::create_dir_all(&dir)?;
    std::fs::write(
        dir.join("plugin.yaml"),
        "apiVersion: penta/v1\nid: boxed\nname: Boxed tool\nversion: 1.0.0\nsummary: A container tool used by the tests.\nlicense: MIT\nrisk: passive\nguide: GUIDE.md\nruntime:\n  tier: 2\n  network: none\n  container:\n    image: ghcr.io/example/tool@sha256:0000000000000000000000000000000000000000000000000000000000000000\nactions:\n  - name: scan\n    description: Scan.\n    risk: passive\n    args_template: []\n",
    )?;
    std::fs::write(
        dir.join("GUIDE.md"),
        "# Boxed tool\nUsed by the tests only.\n",
    )?;
    let client_dir = temp_dir("docker-cut")?;
    let output = client_dir.join("output");
    std::fs::write(&output, token_across_the_cut(16 * 1024))?;
    let fake = client_dir.join("fake-docker");
    std::fs::write(
        &fake,
        format!("#!/bin/sh\n/bin/cat '{}'\n", output.display()),
    )?;
    std::fs::set_permissions(&fake, std::fs::Permissions::from_mode(0o755))?;
    let mut ctx = h.ctx(lab_scope(), None)?;
    ctx.docker = Some(plugins::DockerClient {
        program: fake.display().to_string(),
        client_dir,
        host: None,
    });
    h.allow("run_plugin_action")?;
    let (err, out) = call(
        &ctx,
        "run_plugin_action",
        json!({ "plugin": "boxed", "action": "scan" }),
    )
    .await;
    assert!(!err, "{out}");
    let stdout = out["stdout"].as_str().unwrap_or("");
    assert!(stdout.contains("aaaa"), "{stdout}");
    assert!(!stdout.contains("ghp_"), "the token is shown");
    Ok(())
}

/// `re_load`, `re_rename` and `re_comment` pass the same authorize step as the other writes.
#[tokio::test]
async fn re_writes_fail_closed_without_policy_authorization() -> TestResult {
    let h = Harness::new("re-auth")?;
    let mut session = plugins::ReSession::new(&h.workspace);
    let ctx = h.ctx(lab_scope(), None)?;
    let rename = json!({
        "name": "re_rename",
        "arguments": { "handle": "h1", "address": "0x1000", "name": "main" }
    });
    let request = |params: Value| JsonRpcRequest {
        jsonrpc: "2.0".to_string(),
        id: json!(1),
        method: "tools/call".to_string(),
        params,
    };
    let text = |resp: &plugins::JsonRpcResponse| {
        resp.result
            .as_ref()
            .and_then(|r| r["content"][0]["text"].as_str())
            .unwrap_or_default()
            .to_string()
    };

    for name in ["re_rename", "re_comment"] {
        let mut params = rename.clone();
        params["name"] = json!(name);
        let resp =
            handle_mcp_server_request_with_ctx(&request(params), Some(&mut session), &ctx).await;
        assert!(
            text(&resp).contains("requires operator approval"),
            "{resp:?}"
        );
        assert!(is_write_tool(name));
    }
    assert_eq!(h.store.list_approval_history(10)?.len(), 2, "audited");

    // Without a write context there is no way to authorize: refused.
    let bare = plugins::handle_mcp_server_request_with_re(
        &request(rename.clone()),
        &h.store,
        None,
        Some(&mut session),
    );
    assert!(bare.error.is_some_and(|e| {
        e["message"]
            .as_str()
            .is_some_and(|m| m.contains("needs policy authorization"))
    }),);

    // `re_load` only reads, so policy lets it through, but on the record; without a write
    // context it is refused too.
    let load = json!({ "name": "re_load", "arguments": { "path": "bin/tiny" } });
    let bare = plugins::handle_mcp_server_request_with_re(
        &request(load.clone()),
        &h.store,
        None,
        Some(&mut session),
    );
    assert!(bare.error.is_some_and(|e| {
        e["message"]
            .as_str()
            .is_some_and(|m| m.contains("needs policy authorization"))
    }),);
    handle_mcp_server_request_with_ctx(&request(load), Some(&mut session), &ctx).await;
    let history = h.store.list_approval_history(10)?;
    assert_eq!(history.len(), 3);
    assert!(
        history
            .iter()
            .any(|a| a.action_summary.contains("re_load bin/tiny")),
        "{history:?}"
    );

    // An approval rule lets the call reach the tool, which rejects the unknown handle.
    h.allow("re_rename")?;
    let resp = handle_mcp_server_request_with_ctx(&request(rename), Some(&mut session), &ctx).await;
    assert!(
        !text(&resp).contains("requires operator approval"),
        "{resp:?}"
    );
    Ok(())
}

#[cfg(unix)]
#[tokio::test]
async fn a_stop_ends_a_local_mcp_server() -> Result<(), Box<dyn Error>> {
    if !crate::alone::alone()? {
        return Ok(());
    }
    let script = ["-c".to_string(), "exec sleep 30".to_string()];
    let mut server =
        plugins::McpStdioClient::spawn("idle", "/bin/sh", &script, None, Default::default())?;
    let listing = tokio::spawn(async move { server.list_tools().await.is_err() });
    let report = policy::stop::stop_all(std::time::Duration::from_secs(5)).await;
    assert!(
        report
            .stopped
            .contains_key(&policy::stop::WorkKind::McpServer),
        "{report:?}"
    );
    let ended = tokio::time::timeout(std::time::Duration::from_secs(2), listing).await;
    assert!(ended??, "the server outlived the stop");
    Ok(())
}

#[tokio::test]
async fn a_stop_ends_requests_to_a_remote_mcp_server() -> Result<(), Box<dyn Error>> {
    if !crate::alone::alone()? {
        return Ok(());
    }
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let server = plugins::RemoteMcpServerConfig {
        id: "slow".to_string(),
        name: "slow".to_string(),
        endpoint_url: format!("http://{}/mcp", listener.local_addr()?),
        auth_header: None,
        allow_local: true,
        enabled: true,
    };
    let policy = ScopePolicy::new(vec!["127.0.0.1".to_string()], vec![], true);
    let probing = server.clone();
    let probe =
        tokio::spawn(async move { plugins::probe_remote_mcp_tools(&probing).await.is_err() });
    let call = tokio::spawn(async move {
        let arguments = json!({});
        let call = plugins::RemoteMcpCall {
            tool_name: "read",
            risk: policy::ActionRisk::Passive,
            arguments: &arguments,
            nonce: None,
            secret_broker: None,
            held: None,
        };
        plugins::call_remote_mcp_tool(&server, &policy, &Default::default(), call)
            .await
            .err()
            .map(|error| error.to_string())
    });
    // Both are accepted and never answered.
    let _probe = listener.accept().await?;
    let _call = listener.accept().await?;

    let report = policy::stop::stop_all(std::time::Duration::from_secs(5)).await;

    assert_eq!(
        report.stopped.get(&policy::stop::WorkKind::Request),
        Some(&2),
        "{report:?}"
    );
    let within = std::time::Duration::from_secs(1);
    assert!(tokio::time::timeout(within, probe).await??);
    let said = tokio::time::timeout(within, call).await??;
    assert!(said.is_some_and(|said| said.contains("Stopped by Stop all.")));
    Ok(())
}

/// Sends a GET to each target and returns the History ids.
async fn exchanges(
    ctx: &McpWriteContext<'_>,
    port: u16,
    targets: &[&str],
) -> Result<Vec<i64>, Box<dyn Error>> {
    let mut ids = Vec::new();
    for path in targets {
        let url = format!("http://127.0.0.1:{port}{path}");
        let (err, out) = call(ctx, "send_http", json!({ "url": url })).await;
        assert!(!err, "{out}");
        ids.push(out["traffic_id"].as_i64().ok_or("traffic_id")?);
    }
    Ok(ids)
}

/// Reports XSS with `evidence`, naming `parameter` when given, and returns the reply.
async fn report_xss(
    ctx: &McpWriteContext<'_>,
    evidence: Value,
    parameter: Option<&str>,
) -> Result<Value, Box<dyn Error>> {
    let mut args = json!({
        "title": "Reflected XSS", "cwe": "CWE-79", "severity": "medium", "summary": "echoed",
        "evidence": [evidence], "counterevidence": "none found"
    });
    if let Some(parameter) = parameter {
        args["parameter"] = json!(parameter);
    }
    let (err, out) = call(ctx, "record_finding", args).await;
    assert!(!err, "{out}");
    Ok(out)
}

#[tokio::test]
async fn a_finding_is_where_its_first_exchange_went() -> TestResult {
    let h = Harness::new("place")?;
    let (port, _) = target().await?;
    let ctx = h.ctx(lab_scope(), None)?;
    let sent = exchanges(
        &ctx,
        port,
        &[
            "/search?q=1",
            "/profile?q=1",
            "/orders/1",
            "/orders/2",
            "/list?q=1&sort=2",
        ],
    )
    .await?;
    let at = |id: i64| json!({ "traffic_id": id });

    // Two endpoints of one host are two findings.
    let search = report_xss(&ctx, at(sent[0]), None).await?;
    let profile = report_xss(&ctx, at(sent[1]), None).await?;
    assert_eq!(profile["deduplicated"], false);
    assert_ne!(search["finding_id"], profile["finding_id"]);

    // Two ids of one route are one.
    let first = report_xss(&ctx, at(sent[2]), None).await?;
    let second = report_xss(&ctx, at(sent[3]), None).await?;
    assert_eq!(first["finding_id"], second["finding_id"]);
    assert_eq!(second["deduplicated"], true);

    // One exchange, one title, two parameters: two findings, each found again.
    let q = report_xss(&ctx, at(sent[4]), Some("q")).await?;
    let sort = report_xss(&ctx, at(sent[4]), Some("sort")).await?;
    assert_eq!(sort["deduplicated"], false);
    assert_ne!(q["finding_id"], sort["finding_id"]);
    let again = report_xss(&ctx, at(sent[4]), Some("q")).await?;
    assert_eq!(again["finding_id"], q["finding_id"]);
    assert_eq!(h.store.list_findings()?.len(), 5);
    Ok(())
}

#[tokio::test]
async fn two_ports_of_one_host_are_two_findings() -> TestResult {
    let h = Harness::new("ports")?;
    let (one, _) = target().await?;
    let (two, _) = target().await?;
    let ctx = h.ctx(lab_scope(), None)?;
    let mut sent = exchanges(&ctx, one, &["/login?u=1"]).await?;
    sent.extend(exchanges(&ctx, two, &["/login?u=1"]).await?);
    let at = |id: i64| json!({ "traffic_id": id });

    // What an earlier Penta kept of the first port, under a key without it.
    let old = domain::FindingRecord {
        id: "mcp-old".into(),
        title: "Reflected XSS".into(),
        severity: "low".into(),
        vuln_class: "CWE-79".into(),
        status: "candidate".into(),
        asset_id: Some(format!("host:127.0.0.1:{one}")),
        traffic_id: Some(sent[0]),
        summary: "echoed".into(),
        poc_script: None,
        created_at_ms: 1,
    };
    let key = proxy::active::parameter_fingerprint("CWE-79", "127.0.0.1", "GET /login", "u");
    h.store
        .report_finding(&old, &key, domain::VerdictSource::Agent)?;
    h.store
        .set_findings_triage_state(&["mcp-old".into()], "false_positive")?;

    let other = report_xss(&ctx, at(sent[1]), Some("u")).await?;
    assert_eq!(other["deduplicated"], false);
    let again = report_xss(&ctx, at(sent[0]), Some("u")).await?;
    assert_eq!(
        (&again["finding_id"], &again["status"]),
        (&json!("mcp-old"), &json!("false_positive"))
    );
    let other_again = report_xss(&ctx, at(sent[1]), Some("u")).await?;
    assert_eq!(other_again["finding_id"], other["finding_id"]);
    assert_eq!(h.store.list_findings()?.len(), 2);

    // A port written out that is the scheme's own is no other server.
    let mut ids = Vec::new();
    for host in ["shop.lab", "shop.lab:443"] {
        let id = h.store.record_traffic(&domain::TrafficRecord {
            method: "GET".into(),
            host: host.into(),
            path: "/".into(),
            scheme: domain::TrafficScheme::Https,
            ..domain::TrafficRecord::default()
        })?;
        let out = report_xss(&ctx, at(id), None).await?;
        ids.push(out["finding_id"].clone());
    }
    assert_eq!(ids[0], ids[1]);
    Ok(())
}

#[tokio::test]
async fn two_lines_of_a_file_are_two_findings() -> TestResult {
    let h = Harness::new("lines")?;
    let ctx = h.ctx(lab_scope(), None)?;
    let at = |file: &str, line: usize| json!({ "file": file, "line": line });
    let first = report_xss(&ctx, at("app/main.rs", 1), None).await?;
    let second = report_xss(&ctx, at("app/main.rs", 2), None).await?;
    assert_eq!(second["deduplicated"], false);
    assert_ne!(first["finding_id"], second["finding_id"]);
    let again = report_xss(&ctx, at("app/main.rs", 1), None).await?;
    assert_eq!(again["finding_id"], first["finding_id"]);
    assert_eq!(again["place"], "app/main.rs:1");
    Ok(())
}

/// A page that echoes its query unescaped.
async fn echoing_target() -> Result<u16, Box<dyn Error>> {
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let port = listener.local_addr()?.port();
    tokio::spawn(async move {
        while let Ok((mut stream, _)) = listener.accept().await {
            tokio::spawn(async move {
                let mut buf = [0_u8; 4096];
                let n = stream.read(&mut buf).await.unwrap_or(0);
                let request = String::from_utf8_lossy(&buf[..n]).into_owned();
                let target = request.split(' ').nth(1).unwrap_or_default();
                let query = target.split_once('?').map_or("", |(_, query)| query);
                let body: String = url::form_urlencoded::parse(query.as_bytes())
                    .map(|(_, value)| value.into_owned())
                    .collect();
                let _ = stream
                    .write_all(
                        format!(
                            "HTTP/1.1 200 OK\r\ncontent-type: text/html\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{body}",
                            body.len()
                        )
                        .as_bytes(),
                    )
                    .await;
            });
        }
    });
    Ok(port)
}

/// Scan `/search` of the echoing app for reflected XSS; the finding of `item[name]`.
async fn scan_for_xss(h: &Harness, port: u16) -> Result<String, Box<dyn Error>> {
    use proxy::active::{ActiveAuditConfig, AuditRequest, CheckId, run_active_audit};
    use proxy::intruder::{AttackContext, AttackControl};

    let policy = lab_scope();
    let pacer = policy::EgressPacer::from_profile(policy::NoiseProfile::Off);
    let scan = run_active_audit(
        &[AuditRequest {
            method: "GET".into(),
            url: format!("http://127.0.0.1:{port}/search?item[name]=shoes&page=1"),
            headers: domain::HeaderList::new(),
            body: Vec::new(),
        }],
        &ActiveAuditConfig {
            checks: vec![CheckId::XssReflected],
            test_headers: Vec::new(),
            ..ActiveAuditConfig::default()
        },
        AttackContext {
            policy: &policy,
            pacer: &pacer,
            store: &h.store,
            blobs: None,
            bus: None,
            sessions: None,
        },
        &AttackControl::default(),
        |_| {},
    )
    .await;
    let found = scan
        .issues
        .iter()
        .find(|issue| issue.insertion_point.name == "item[name]")
        .ok_or("the scanner found nothing")?;
    Ok(found.finding_id.clone().ok_or("not stored")?)
}

fn evidence_notes(h: &Harness, id: &str) -> Result<Vec<String>, Box<dyn Error>> {
    Ok(h.store
        .list_finding_evidence(Some(id))?
        .into_iter()
        .map(|row| row.note)
        .collect())
}

#[tokio::test]
async fn a_report_of_what_the_scanner_found_joins_its_finding() -> TestResult {
    let h = Harness::new("join")?;
    let port = echoing_target().await?;
    let ctx = h.ctx(lab_scope(), None)?;
    let id = scan_for_xss(&h, port).await?;

    let sent = exchanges(&ctx, port, &["/search?item[name]=x&page=2&lang=en"]).await?;
    let evidence = json!({ "traffic_id": sent[0] });
    let out = report_xss(&ctx, evidence, Some("item[name]")).await?;
    assert_eq!(out["finding_id"], id.as_str());
    assert_eq!(out["deduplicated"], true);
    let notes = evidence_notes(&h, &id)?;
    assert!(notes.iter().any(|n| n.ends_with(": attack")), "{notes:?}");
    assert!(notes.iter().any(|n| n.starts_with("reported by an agent")));
    Ok(())
}

#[tokio::test]
async fn a_scan_adds_its_evidence_to_an_agents_finding_and_keeps_its_words() -> TestResult {
    let h = Harness::new("scan-joins")?;
    let port = echoing_target().await?;
    let ctx = h.ctx(lab_scope(), None)?;
    let sent = exchanges(&ctx, port, &["/search?item[name]=x"]).await?;
    let evidence = json!({ "traffic_id": sent[0] });
    let out = report_xss(&ctx, evidence, Some("item[name]")).await?;
    let id = out["finding_id"].as_str().ok_or("id")?.to_string();
    // The tester thinks less of it than the scanner will.
    let mut reported = h.store.get_finding(&id)?.ok_or("finding")?;
    reported.severity = "low".into();
    h.store
        .upsert_finding(&reported, domain::VerdictSource::Scan)?;

    assert_eq!(scan_for_xss(&h, port).await?, id);
    assert_eq!(h.store.get_finding(&id)?.ok_or("finding")?, reported);
    let notes = evidence_notes(&h, &id)?;
    assert!(notes.iter().any(|n| n.ends_with(": attack")), "{notes:?}");
    Ok(())
}

/// Stores what the proof gate leaves of a proof on `/search` that did not hold.
fn gate_dismissed(h: &Harness, port: u16, id: &str, parameter: &str) -> TestResult {
    h.store.record_proven_finding(&domain::ProvenFinding {
        finding: &domain::FindingRecord {
            id: id.into(),
            title: "First try".into(),
            severity: "critical".into(),
            vuln_class: "CWE-79".into(),
            status: "dismissed".into(),
            asset_id: None,
            traffic_id: None,
            summary: "a proof that did not hold".into(),
            poc_script: None,
            created_at_ms: 1,
        },
        cvss4_vector: Some("CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N"),
        lane: domain::FindingLane::Refuted,
        triage: &domain::FindingTriageRecord {
            finding_id: id.into(),
            fingerprint: proxy::active::parameter_fingerprint(
                "CWE-79",
                &format!("http://127.0.0.1:{port}"),
                "/search",
                parameter,
            ),
            poe_level: "L1".into(),
            triage_status: "pending".into(),
            verification_note: "Dismissed: the control matched too".into(),
            updated_at_ms: 1,
        },
        evidence: &[],
        replay: None,
        retest_check: None,
    })?;
    Ok(())
}

fn lane_of(h: &Harness, id: &str) -> Result<domain::FindingLane, Box<dyn Error>> {
    Ok(h.store
        .list_finding_lifecycles()?
        .into_iter()
        .find(|l| l.finding_id == id)
        .ok_or("no such finding")?
        .lane)
}

#[tokio::test]
async fn a_new_report_reopens_what_only_the_gate_dismissed() -> TestResult {
    let h = Harness::new("reopen")?;
    let (port, _) = target().await?;
    let ctx = h.ctx(lab_scope(), None)?;
    let sent = exchanges(&ctx, port, &["/search?q=1&sort=2&page=3"]).await?;
    let at = json!({ "traffic_id": sent[0] });

    gate_dismissed(&h, port, "F-gate", "q")?;
    let out = report_xss(&ctx, at.clone(), Some("q")).await?;
    assert_eq!(
        (&out["finding_id"], &out["status"], &out["title"]),
        (
            &json!("F-gate"),
            &json!("candidate"),
            &json!("Reflected XSS")
        )
    );
    let stored = h.store.get_finding("F-gate")?.ok_or("finding")?;
    assert_eq!(stored.severity, "medium");
    assert!(stored.summary.starts_with("echoed"), "{}", stored.summary);
    assert_eq!(lane_of(&h, "F-gate")?, domain::FindingLane::Candidate);
    // The severity is the report's: the vector of the failed proof no longer stands for it.
    assert!(h.store.list_finding_cvss4_vectors()?.is_empty());
    let triage = h.store.list_finding_triages()?;
    assert!(
        triage[0]
            .verification_note
            .contains("the control matched too")
            && !triage[0].verification_note.starts_with("Dismissed"),
        "{triage:?}"
    );

    // One a person closed stays closed.
    gate_dismissed(&h, port, "F-person", "sort")?;
    h.store
        .set_findings_triage_state(&["F-person".into()], "false_positive")?;
    let out = report_xss(&ctx, at.clone(), Some("sort")).await?;
    assert_eq!(
        (&out["finding_id"], &out["status"]),
        (&json!("F-person"), &json!("false_positive"))
    );
    assert_eq!(
        h.store.get_finding("F-person")?.ok_or("f")?.title,
        "First try"
    );

    // A failed proof of an open finding leaves a second row; the report joins the open one.
    gate_dismissed(&h, port, "F-open-dismissed-1", "page")?;
    let mut open = h
        .store
        .get_finding("F-open-dismissed-1")?
        .ok_or("finding")?;
    open.id = "F-open".into();
    open.status = "candidate".into();
    h.store.upsert_finding(&open, domain::VerdictSource::Scan)?;
    h.store.upsert_finding_triage(
        &domain::FindingTriageRecord {
            finding_id: "F-open".into(),
            fingerprint: proxy::active::parameter_fingerprint(
                "CWE-79",
                &format!("http://127.0.0.1:{port}"),
                "/search",
                "page",
            ),
            poe_level: "L1".into(),
            triage_status: "pending".into(),
            verification_note: String::new(),
            updated_at_ms: 2,
        },
        domain::VerdictSource::Scan,
    )?;
    let out = report_xss(&ctx, at, Some("page")).await?;
    assert_eq!(out["finding_id"], "F-open");
    assert_eq!(
        lane_of(&h, "F-open-dismissed-1")?,
        domain::FindingLane::Refuted
    );
    Ok(())
}

#[tokio::test]
async fn a_scan_reopens_what_only_the_gate_dismissed() -> TestResult {
    let h = Harness::new("scan-reopens")?;
    let port = echoing_target().await?;
    gate_dismissed(&h, port, "F-gate", "item[name]")?;
    assert_eq!(scan_for_xss(&h, port).await?, "F-gate");
    let stored = h.store.get_finding("F-gate")?.ok_or("finding")?;
    assert_eq!(stored.status, "candidate");
    assert!(stored.title.contains("item[name]"), "{}", stored.title);
    Ok(())
}

#[tokio::test]
async fn a_deletion_needs_its_own_grant_and_a_grant_is_enough_for_writes() -> TestResult {
    let h = Harness::new("effects")?;
    let (port, seen) = target().await?;
    let host = format!("127.0.0.1:{port}");
    let url = format!("http://{host}/users/1");
    let delete = json!({ "method": "DELETE", "url": url });
    let disguised = json!({ "url": url, "headers": { "X-HTTP-Method-Override": "DELETE" } });
    let post = json!({ "method": "POST", "url": url, "body": "a=1" });
    let sent = |ctx_grants: AgentGrants| -> Result<McpWriteContext<'_>, Box<dyn Error>> {
        Ok(McpWriteContext {
            grants: ctx_grants,
            ..h.ctx(lab_scope(), None)?
        })
    };

    // An allow rule written for every send is no leave to delete.
    h.allow("send_http")?;
    let ctx = sent(AgentGrants::default())?;
    for call_args in [&delete, &disguised] {
        let (err, out) = call(&ctx, "send_http", call_args.clone()).await;
        assert!(err, "{out}");
        assert!(
            reason(&out).contains(&format!("--allow-destroy {host}")),
            "{out}"
        );
    }
    assert_eq!(seen.load(Ordering::SeqCst), 0);

    let writer = sent(AgentGrants::new(
        std::slice::from_ref(&host),
        &[],
        &lab_scope(),
    )?)?;
    let (err, out) = call(&writer, "send_http", delete.clone()).await;
    assert!(err, "{out}");
    let (err, out) = call(&writer, "send_http", post.clone()).await;
    assert!(!err, "{out}");

    let destroyer = sent(AgentGrants::new(
        &[],
        std::slice::from_ref(&host),
        &lab_scope(),
    )?)?;
    let (err, out) = call(&destroyer, "send_http", delete.clone()).await;
    assert!(!err, "{out}");
    assert_eq!(seen.load(Ordering::SeqCst), 2);

    // A deny rule wins over the grant.
    h.rule("DELETE", "deny")?;
    let (err, out) = call(&destroyer, "send_http", delete).await;
    assert!(err, "{out}");
    assert_eq!(seen.load(Ordering::SeqCst), 2);
    Ok(())
}

#[tokio::test]
async fn a_grant_alone_lets_a_login_post_through() -> TestResult {
    let h = Harness::new("grant")?;
    let (port, seen) = target().await?;
    let ctx = McpWriteContext {
        grants: AgentGrants::new(&[format!("127.0.0.1:{port}")], &[], &lab_scope())?,
        ..h.ctx(lab_scope(), None)?
    };
    let (err, out) = call(
        &ctx,
        "send_http",
        json!({ "method": "POST", "url": format!("http://127.0.0.1:{port}/login"), "body": "u=a" }),
    )
    .await;
    assert!(!err, "{out}");
    assert_eq!(seen.load(Ordering::SeqCst), 1);
    Ok(())
}

// ---------------------------------------------------------------------------
// Roles by name, and what the agent may read
// ---------------------------------------------------------------------------

const ALICE: &str = "Bearer alice-Wq8sLmZ2xV7pTnRk";
const BOB: &str = "Bearer bob-Hf3kPzQ9cJ4dYbNm";
/// What the target hands out on every answer.
const COOKIE: &str = "s3ssionC0okie9fGq2";
const OPAQUE: &str = "opaqueT0kenVbn7Kd2x";

/// A target that answers with a session cookie, a token and the `Authorization` it was sent,
/// sends `/go` on to `redirect`, and keeps every request it read.
async fn echo_target(
    redirect: Option<String>,
) -> Result<(u16, Arc<std::sync::Mutex<Vec<String>>>), Box<dyn Error>> {
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let port = listener.local_addr()?.port();
    let seen = Arc::new(std::sync::Mutex::new(Vec::new()));
    let log = Arc::clone(&seen);
    tokio::spawn(async move {
        while let Ok((mut stream, _)) = listener.accept().await {
            let mut buf = [0_u8; 8192];
            let mut got = Vec::new();
            while !got.windows(4).any(|w| w == b"\r\n\r\n") {
                match stream.read(&mut buf).await {
                    Ok(0) | Err(_) => break,
                    Ok(n) => got.extend_from_slice(&buf[..n]),
                }
            }
            let request = String::from_utf8_lossy(&got).into_owned();
            let auth = request
                .lines()
                .find_map(|l| {
                    l.split_once(':')
                        .filter(|(n, _)| n.eq_ignore_ascii_case("authorization"))
                        .map(|(_, v)| v.trim().to_string())
                })
                .unwrap_or_default();
            let first = request.lines().next().unwrap_or_default().to_string();
            if let Ok(mut log) = log.lock() {
                log.push(request);
            }
            let response = match &redirect {
                Some(to) if first.contains(" /go ") => format!(
                    "HTTP/1.1 302 Found\r\nlocation: {to}\r\ncontent-length: 0\r\nconnection: close\r\n\r\n"
                ),
                _ => {
                    let body = format!(
                        r#"{{"access_token":"{OPAQUE}","you_sent":"{auth}","invoice":102}}"#
                    );
                    format!(
                        "HTTP/1.1 200 OK\r\ncontent-type: application/json\r\nset-cookie: sid={COOKIE}; Path=/\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{body}",
                        body.len()
                    )
                }
            };
            let _ = stream.write_all(response.as_bytes()).await;
        }
    });
    Ok((port, seen))
}

impl Harness {
    /// Save `alice` and `bob`, and bind the ones `bound` names to `hosts`.
    fn roles(&self, bound: &[&str], hosts: &[String]) -> TestResult {
        let table: serde_json::Map<String, Value> = bound
            .iter()
            .map(|name| ((*name).to_string(), json!(hosts)))
            .collect();
        let settings = json!({ "config": {
            "identities": [
                { "name": "alice", "headers": { "Authorization": ALICE } },
                { "name": "bob", "headers": { "Authorization": BOB } },
            ],
            "roleHosts": table,
        }});
        self.store
            .set_kv(domain::AUTHZ_SETTINGS_KEY, &settings.to_string(), 1)?;
        Ok(())
    }
}

fn secrets() -> [&'static str; 4] {
    [&ALICE[7..], &BOB[4..], COOKIE, OPAQUE]
}

fn assert_no_secret(what: &str, text: &str) {
    for secret in secrets() {
        assert!(!text.contains(secret), "{what} shows {secret}: {text}");
    }
}

#[tokio::test]
async fn a_role_is_used_by_name_and_no_token_reaches_the_agent() -> TestResult {
    let h = Harness::new("roles")?;
    let (port, seen) = echo_target(None).await?;
    let url = format!("http://127.0.0.1:{port}/invoices/102");
    h.roles(&["alice"], &[format!("http://127.0.0.1:{port}")])?;
    let ctx = h.ctx(lab_scope(), None)?;

    let (err, listed) = call(&ctx, "list_roles", json!({})).await;
    assert!(!err, "{listed}");
    assert_no_secret("list_roles", &listed.to_string());
    assert_eq!(listed["roles"][0]["name"], "alice", "{listed}");
    assert_eq!(listed["roles"][0]["headers"], json!(["Authorization"]));
    assert!(listed["roles"][1]["unusable"].is_string(), "{listed}");

    let args = json!({ "url": url, "role": "alice" });
    let (err, first) = call(&ctx, "send_http", args.clone()).await;
    assert!(!err, "{first}");
    assert_eq!(first["role"], "alice");
    assert!(seen.lock().map_err(|_| "lock")?[0].contains(ALICE));
    assert_no_secret("send_http", &first.to_string());
    // The same token reads the same, so a changed one would be seen.
    let (_, second) = call(&ctx, "send_http", args).await;
    let cookie = |v: &Value| v["headers"]["set-cookie"].as_str().map(str::to_string);
    assert!(cookie(&first).is_some_and(|c| c.contains("[REDACTED:ID-")));
    assert_eq!(cookie(&first), cookie(&second));

    // History keeps the handle, which names the role.
    let id = first["traffic_id"].as_i64().ok_or("id")?;
    let row = h.store.get_traffic_by_id(id)?.ok_or("row")?;
    assert!(row.request_headers_json.contains("{{vault:role/alice_"));
    assert!(!row.request_headers_json.contains(&ALICE[7..]));

    for (name, args) in [
        ("query_traffic", json!({})),
        ("api_map", json!({})),
        ("list_assets", json!({})),
    ] {
        let resp = rpc(
            &ctx,
            "tools/call",
            json!({ "name": name, "arguments": args }),
        )
        .await;
        assert_no_secret(name, &resp.to_string());
    }
    for audit in h.store.list_approval_history(100)? {
        assert_no_secret("audit log", &format!("{audit:?}"));
    }
    Ok(())
}

#[tokio::test]
async fn a_role_goes_only_where_it_is_bound() -> TestResult {
    let h = Harness::new("bound")?;
    let (other_port, other) = echo_target(None).await?;
    let (port, seen) = echo_target(Some(format!("http://127.0.0.1:{other_port}/"))).await?;
    h.roles(&["alice"], &[format!("http://127.0.0.1:{port}")])?;
    h.allow("send_http")?;
    let ctx = h.ctx(lab_scope(), None)?;
    let at = |port: u16, path: &str| format!("http://127.0.0.1:{port}{path}");

    // A host in scope that the role is not bound to, a role bound to nothing, one that is
    // not there, a header beside the role, and a handle written out.
    let (err, sent) = call(
        &ctx,
        "send_http",
        json!({ "url": at(port, "/a"), "role": "alice" }),
    )
    .await;
    assert!(!err, "{sent}");
    let id = sent["traffic_id"].as_i64().ok_or("id")?;
    let row = h.store.get_traffic_by_id(id)?.ok_or("row")?;
    let handle = serde_json::from_str::<Vec<(String, String)>>(&row.request_headers_json)?
        .into_iter()
        .find(|(n, _)| n.eq_ignore_ascii_case("authorization"))
        .ok_or("authorization")?
        .1;
    for (args, why) in [
        (
            json!({ "url": at(other_port, "/a"), "role": "alice" }),
            "bound to",
        ),
        (
            json!({ "url": at(port, "/a"), "role": "bob" }),
            "bound to no host",
        ),
        (
            json!({ "url": at(port, "/a"), "role": "carol" }),
            "unknown role",
        ),
        (
            json!({ "url": at(port, "/a"), "role": "alice", "headers": { "authorization": "Bearer x" } }),
            "also sets",
        ),
        (
            json!({ "url": at(port, "/a"), "headers": { "Authorization": handle } }),
            "cannot be written",
        ),
        (
            json!({ "url": at(other_port, &format!("/a?t={handle}")) }),
            "cannot be written",
        ),
        (
            json!({ "url": at(port, "/a"), "method": "POST", "body": handle, "role": "alice" }),
            "cannot be written",
        ),
    ] {
        let (err, out) = call(&ctx, "send_http", args.clone()).await;
        assert!(err && reason(&out).contains(why), "{args}: {out}");
    }
    let (err, out) = call(&ctx, "repeat_request", json!({ "traffic_id": id })).await;
    assert!(err && reason(&out).contains("name the role"), "{out}");
    assert_eq!(seen.lock().map_err(|_| "lock")?.len(), 1);
    assert!(other.lock().map_err(|_| "lock")?.is_empty());

    let (err, out) = call(
        &ctx,
        "repeat_request",
        json!({ "traffic_id": id, "role": "alice" }),
    )
    .await;
    assert!(!err, "{out}");

    // A redirect to another host loses the credential.
    let (err, out) = call(
        &ctx,
        "send_http",
        json!({ "url": at(port, "/go"), "role": "alice", "follow_redirects": true }),
    )
    .await;
    assert!(!err, "{out}");
    assert!(out["role_not_sent_on"].is_string(), "{out}");
    let other = other.lock().map_err(|_| "lock")?;
    assert_eq!(other.len(), 1);
    assert!(
        !other[0].to_ascii_lowercase().contains("authorization:"),
        "{}",
        other[0]
    );
    Ok(())
}

#[tokio::test]
async fn a_redirect_that_names_a_secret_ends_the_chain() -> TestResult {
    let h = Harness::new("role-named")?;
    for named in [
        "{{vault:env/api/key}}",
        "{{v\tault:env/api/key}}",
        "{{secret:pw}}",
    ] {
        let (port, seen) = echo_target(Some(format!("/x?k={named}"))).await?;
        h.roles(&["alice"], &[format!("http://127.0.0.1:{port}")])?;
        let ctx = h.ctx(lab_scope(), None)?;
        let (err, out) = call(
            &ctx,
            "send_http",
            json!({
                "url": format!("http://127.0.0.1:{port}/go"),
                "role": "alice",
                "follow_redirects": true,
            }),
        )
        .await;
        assert!(!err, "{named}: {out}");
        assert_eq!(out["status_code"], 302, "{named}: {out}");
        assert_eq!(seen.lock().map_err(|_| "lock")?.len(), 1, "{named}");
    }
    Ok(())
}

#[tokio::test]
async fn a_write_as_a_role_needs_the_same_grant_as_any_write() -> TestResult {
    let h = Harness::new("role-write")?;
    let (port, seen) = echo_target(None).await?;
    h.roles(&["alice"], &[format!("http://127.0.0.1:{port}")])?;
    let ctx = h.ctx(lab_scope(), None)?;
    let (err, out) = call(
        &ctx,
        "send_http",
        json!({ "method": "POST", "url": format!("http://127.0.0.1:{port}/x"), "role": "alice" }),
    )
    .await;
    assert!(err && reason(&out).contains("refused"), "{out}");
    assert!(seen.lock().map_err(|_| "lock")?.is_empty());
    Ok(())
}

#[tokio::test]
async fn a_body_with_a_secret_is_not_shown_as_bytes_however_late_it_is_known() -> TestResult {
    let h = Harness::new("binary")?;
    let (port, _) = echo_target(None).await?;
    let ctx = h.ctx(lab_scope(), None)?;
    let (err, sent) = call(
        &ctx,
        "send_http",
        json!({ "url": format!("http://127.0.0.1:{port}/login") }),
    )
    .await;
    assert!(!err, "{sent}");
    let id = sent["traffic_id"].as_i64().ok_or("id")?;
    let hash = h
        .store
        .get_traffic_by_id(id)?
        .and_then(|r| r.response_blob_hash)
        .ok_or("body")?;
    // A page that cuts the token in two is refused like any other.
    for (kind, offset) in [("strings", 0), ("slice", 0), ("slice", 27), ("sections", 0)] {
        let resp = rpc(
            &ctx,
            "tools/call",
            json!({ "name": "query_binary_re",
                    "arguments": { "blob_hash": hash, "kind": kind, "offset": offset, "limit": 8 } }),
        )
        .await;
        let message = resp["error"]["message"].as_str().unwrap_or("");
        assert!(message.contains("repeat_request"), "{kind}: {resp}");
        assert_no_secret(kind, &resp.to_string());
    }

    // A value nothing says is secret is shown until it is one.
    let later = "q7Zr1mKd9sVx3Lp";
    let blob = h
        .blobs
        .put(format!("note: {later}").as_bytes(), &domain::blobs::pin())?;
    let args =
        json!({ "name": "query_binary_re", "arguments": { "blob_hash": blob, "kind": "strings" } });
    let shown = rpc(&ctx, "tools/call", args.clone()).await;
    assert!(shown.to_string().contains(later), "{shown}");
    let settings = json!({ "config": { "identities": [
        { "name": "carol", "headers": { "X-Api-Key": later } }
    ] } });
    h.store
        .set_kv(domain::AUTHZ_SETTINGS_KEY, &settings.to_string(), 2)?;
    let refused = rpc(&ctx, "tools/call", args).await;
    assert!(refused["error"].is_object(), "{refused}");
    assert!(!refused.to_string().contains(later), "{refused}");
    Ok(())
}

/// The choke point is the server's, not each tool's: whatever `tools/list` names, neither its
/// answer nor its error shows a secret the workspace holds.
#[tokio::test]
async fn no_listed_tool_shows_a_known_secret() -> TestResult {
    let h = Harness::new("every-tool")?;
    let secret = "zK4mQv9TrB2nXc7Ld";
    let settings = json!({ "config": { "identities": [
        { "name": "carol", "headers": { "X-Api-Key": secret } }
    ] } });
    h.store
        .set_kv(domain::AUTHZ_SETTINGS_KEY, &settings.to_string(), 1)?;
    std::fs::write(h.source.join("notes.txt"), format!("see {secret}\n"))?;
    let (port, _) = echo_target(None).await?;
    let verifier = FakeSecretVerifier(secret);
    let ctx = h.ctx(lab_scope(), Some(&verifier))?;
    h.allow("send_http")?;
    let (_, sent) = call(
        &ctx,
        "send_http",
        json!({ "url": format!("http://127.0.0.1:{port}/{secret}") }),
    )
    .await;
    assert!(!sent.to_string().contains(secret), "{sent}");

    let listed = rpc(&ctx, "tools/list", json!({})).await;
    let tools = listed["result"]["tools"].as_array().ok_or("tools")?;
    assert!(tools.len() >= 14, "{listed}");
    let get = json!({ "url": format!("http://127.0.0.1:{port}/") });
    for tool in tools {
        let name = tool["name"].as_str().ok_or("name")?;
        for args in [
            json!({}),
            json!({ "path": "notes.txt" }),
            json!({ "pattern": "see" }),
            json!({ "traffic_id": sent["traffic_id"] }),
            json!({ "plugin": secret, "action": secret }),
            json!({ "url": secret, "kind": secret, "blob_hash": secret }),
            json!({ "path": secret }),
            json!({ "attack": get, "control": get }),
        ] {
            let resp = rpc(
                &ctx,
                "tools/call",
                json!({ "name": name, "arguments": args }),
            )
            .await;
            assert!(!resp.to_string().contains(secret), "{name} {args}: {resp}");
        }
    }
    Ok(())
}

struct FakeSecretVerifier(&'static str);

impl PocVerifier for FakeSecretVerifier {
    fn schema(&self) -> Value {
        json!({ "type": "object" })
    }

    fn further_sends(&self, _: &Value) -> Vec<&'static str> {
        Vec::new()
    }

    fn verify<'a>(&'a self, _: PocSubmission<'a>) -> PocFuture<'a> {
        Box::pin(async move { Ok(json!({ "verdict": self.0 })) })
    }
}

#[tokio::test]
async fn two_workspaces_mask_one_value_differently() -> TestResult {
    let (port, _) = echo_target(None).await?;
    let mut masks = Vec::new();
    for label in ["mask-a", "mask-b"] {
        let h = Harness::new(label)?;
        let ctx = h.ctx(lab_scope(), None)?;
        let (_, sent) = call(
            &ctx,
            "send_http",
            json!({ "url": format!("http://127.0.0.1:{port}/") }),
        )
        .await;
        masks.push(sent["headers"]["set-cookie"].to_string());
    }
    assert!(masks[0].contains("[REDACTED:ID-"), "{masks:?}");
    assert_ne!(masks[0], masks[1]);
    Ok(())
}

const SESSION: &str = "k3Jd8sQw1Zp6Rt9v";

/// A target that answers each request with `answer(request)`, and keeps what it was sent.
async fn answering(
    answer: fn(&str) -> (u16, Vec<String>, String),
) -> Result<(u16, Arc<std::sync::Mutex<Vec<String>>>), Box<dyn Error>> {
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let port = listener.local_addr()?.port();
    let seen = Arc::new(std::sync::Mutex::new(Vec::new()));
    let log = Arc::clone(&seen);
    tokio::spawn(async move {
        while let Ok((mut stream, _)) = listener.accept().await {
            let mut buf = [0_u8; 8192];
            let mut got = Vec::new();
            loop {
                let text = String::from_utf8_lossy(&got);
                if let Some((head, body)) = text.split_once("\r\n\r\n") {
                    let length = head
                        .lines()
                        .find_map(|l| {
                            l.to_ascii_lowercase()
                                .strip_prefix("content-length:")?
                                .trim()
                                .parse::<usize>()
                                .ok()
                        })
                        .unwrap_or(0);
                    if body.len() >= length {
                        break;
                    }
                }
                match stream.read(&mut buf).await {
                    Ok(0) | Err(_) => break,
                    Ok(n) => got.extend_from_slice(&buf[..n]),
                }
            }
            let request = String::from_utf8_lossy(&got).into_owned();
            let (status, headers, body) = answer(&request);
            if let Ok(mut log) = log.lock() {
                log.push(request);
            }
            let mut response = format!(
                "HTTP/1.1 {status} X\r\nconnection: close\r\ncontent-length: {}\r\n",
                body.len()
            );
            for header in headers {
                response.push_str(&header);
                response.push_str("\r\n");
            }
            response.push_str("\r\n");
            response.push_str(&body);
            let _ = stream.write_all(response.as_bytes()).await;
        }
    });
    Ok((port, seen))
}

fn json_type() -> Vec<String> {
    vec!["content-type: application/json".to_string()]
}

fn login_and_echo(request: &str) -> (u16, Vec<String>, String) {
    if request.starts_with("GET /login") {
        (200, json_type(), format!(r#"{{"sessionId":"{SESSION}"}}"#))
    } else {
        (200, Vec::new(), format!("seen before: {SESSION}"))
    }
}

/// Record a login whose secret is only in its body, by a server other than the one asked.
async fn record_login(h: &Harness, port: u16) -> TestResult {
    let ctx = h.ctx(lab_scope(), None)?;
    let (err, out) = call(
        &ctx,
        "send_http",
        json!({ "url": format!("http://127.0.0.1:{port}/login") }),
    )
    .await;
    assert!(!err, "{out}");
    assert!(!out.to_string().contains(SESSION), "{out}");
    Ok(())
}

#[tokio::test]
async fn a_secret_of_an_earlier_body_stays_masked_after_audited_and_failed_calls() -> TestResult {
    let h = Harness::new("body-learned")?;
    let (port, _) = answering(login_and_echo).await?;
    record_login(&h, port).await?;
    let echo = json!({ "url": format!("http://127.0.0.1:{port}/echo") });

    // A new server: the audit of its first call reads History before anything is answered.
    let ctx = h.ctx(lab_scope(), None)?;
    let (err, out) = call(&ctx, "send_http", echo.clone()).await;
    assert!(!err && !out.to_string().contains(SESSION), "{out}");

    // A server whose first read fails after History is loses nothing it read.
    let ctx = h.ctx(lab_scope(), None)?;
    h.store
        .set_kv(domain::AUTHZ_SETTINGS_KEY, "not settings", 1)?;
    let failed = rpc(
        &ctx,
        "tools/call",
        json!({ "name": "list_findings", "arguments": {} }),
    )
    .await;
    assert!(failed["error"].is_object(), "{failed}");
    h.store.set_kv(domain::AUTHZ_SETTINGS_KEY, "{}", 2)?;
    let (err, out) = call(&ctx, "send_http", echo).await;
    assert!(!err && !out.to_string().contains(SESSION), "{out}");
    Ok(())
}

fn echo_credentials(request: &str) -> (u16, Vec<String>, String) {
    if request.starts_with("GET /echo") {
        (
            200,
            Vec::new(),
            "tenant T9pq2Lm8xW4z session S7ab3Kd9vQ1n pin 4815a1623".to_string(),
        )
    } else {
        (200, Vec::new(), "ok".to_string())
    }
}

#[tokio::test]
async fn every_identity_header_and_credential_named_header_is_masked() -> TestResult {
    let h = Harness::new("any-name")?;
    let (port, _) = answering(echo_credentials).await?;
    let settings = json!({ "config": { "identities": [
        { "name": "carol", "headers": { "X-Tenant": "T9pq2Lm8xW4z" } },
        { "name": "dave", "headers": { "X-Pin": "4815a1623" } },
    ] } });
    let ctx = h.ctx(lab_scope(), None)?;
    let (err, out) = call(
        &ctx,
        "send_http",
        json!({ "url": format!("http://127.0.0.1:{port}/"), "headers": { "X-Session": "S7ab3Kd9vQ1n" } }),
    )
    .await;
    assert!(!err, "{out}");
    h.store
        .set_kv(domain::AUTHZ_SETTINGS_KEY, &settings.to_string(), 1)?;
    let ctx = h.ctx(lab_scope(), None)?;
    let (err, out) = call(
        &ctx,
        "send_http",
        json!({ "url": format!("http://127.0.0.1:{port}/echo") }),
    )
    .await;
    assert!(!err, "{out}");
    let body = out["body"].as_str().ok_or("body")?;
    for secret in ["T9pq2Lm8xW4z", "S7ab3Kd9vQ1n", "4815a1623"] {
        assert!(!body.contains(secret), "{body}");
    }
    // A short value is not told apart: a stand-in of it could be guessed at.
    assert!(body.contains("pin [REDACTED]"), "{body}");
    assert!(body.contains("tenant [REDACTED:ID-"), "{body}");
    Ok(())
}

fn recorded_key_app(_: &str) -> (u16, Vec<String>, String) {
    (200, Vec::new(), "ok".to_string())
}

#[tokio::test]
async fn a_repeat_as_a_role_drops_every_credential_of_the_recorded_request() -> TestResult {
    let h = Harness::new("strip")?;
    let (port, seen) = answering(recorded_key_app).await?;
    let settings = json!({ "config": {
        "identities": [
            { "name": "alice", "headers": { "Authorization": ALICE } },
            { "name": "erin", "headers": { "X-Tenant": "tenant-of-erin-77" } },
        ],
        "roleHosts": { "alice": [format!("http://127.0.0.1:{port}")] },
    }});
    let ctx = h.ctx(lab_scope(), None)?;
    let (err, sent) = call(
        &ctx,
        "send_http",
        json!({ "url": format!("http://127.0.0.1:{port}/k"), "headers": {
            "X-API-Key": "recorded-key-91Qx", "X-Tenant": "tenant-of-caller-3", "Accept": "text/plain"
        } }),
    )
    .await;
    assert!(!err, "{sent}");
    h.store
        .set_kv(domain::AUTHZ_SETTINGS_KEY, &settings.to_string(), 1)?;
    let ctx = h.ctx(lab_scope(), None)?;
    for role in ["alice", "anon"] {
        let (err, out) = call(
            &ctx,
            "repeat_request",
            json!({ "traffic_id": sent["traffic_id"], "role": role }),
        )
        .await;
        assert!(!err, "{out}");
        assert_eq!(out["role"], role);
        let log = seen.lock().map_err(|_| "lock")?;
        let wire = log.last().ok_or("sent")?.to_ascii_lowercase();
        assert!(!wire.contains("x-api-key"), "{wire}");
        assert!(!wire.contains("x-tenant"), "{wire}");
        assert!(wire.contains("accept: text/plain"), "{wire}");
        assert_eq!(wire.contains("authorization:"), role == "alice", "{wire}");
    }
    Ok(())
}

fn form_app(request: &str) -> (u16, Vec<String>, String) {
    const TOKEN: &str = "h2Kq8Wm3Zr7Tn5Xc1Vb9";
    if request.starts_with("GET /form") {
        (
            200,
            vec![
                "content-type: text/html".to_string(),
                format!("set-cookie: XSRF-TOKEN={TOKEN}; Path=/"),
                "set-cookie: theme=midnight-blue; Path=/".to_string(),
            ],
            format!(r#"<p>midnight-blue</p><input name="_csrf" value="{TOKEN}">"#),
        )
    } else if request.contains(&format!("XSRF-TOKEN={TOKEN}"))
        && request.contains(&format!("_csrf={TOKEN}"))
        && request.contains("session=carol-9Xk2Lm7Qp4")
    {
        (200, Vec::new(), "saved".to_string())
    } else {
        (403, Vec::new(), "forged".to_string())
    }
}

/// The token a double-submit form asks back is read and sent; an ordinary word a page sets as
/// a cookie is not blanked from what the agent reads.
#[tokio::test]
async fn a_form_with_an_anti_forgery_token_can_be_tested_as_a_role() -> TestResult {
    let h = Harness::new("forgery")?;
    let (port, _) = answering(form_app).await?;
    let settings = json!({ "config": {
        "identities": [ { "name": "carol", "headers": { "Cookie": "session=carol-9Xk2Lm7Qp4; XSRF-TOKEN=h2Kq8Wm3Zr7Tn5Xc1Vb9" } } ],
        "roleHosts": { "carol": [format!("http://127.0.0.1:{port}")] },
    }});
    h.store
        .set_kv(domain::AUTHZ_SETTINGS_KEY, &settings.to_string(), 1)?;
    let url = format!("http://127.0.0.1:{port}/form");
    h.allow(&format!("POST {url}"))?;
    let ctx = h.ctx(lab_scope(), None)?;
    let (err, form) = call(&ctx, "send_http", json!({ "url": url, "role": "carol" })).await;
    assert!(!err, "{form}");
    let body = form["body"].as_str().ok_or("body")?;
    assert!(body.contains("<p>midnight-blue</p>"), "{body}");
    let token = body
        .split_once("value=\"")
        .and_then(|(_, rest)| rest.split_once('"'))
        .ok_or("token")?
        .0
        .to_string();
    let cookie = form["headers"]["set-cookie"].as_str().ok_or("cookie")?;
    assert!(cookie.contains(&format!("XSRF-TOKEN={token}")), "{cookie}");
    let (err, saved) = call(
        &ctx,
        "send_http",
        json!({ "method": "POST", "url": url, "role": "carol",
                "headers": { "Cookie": format!("XSRF-TOKEN={token}") },
                "body": format!("_csrf={token}&name=x") }),
    )
    .await;
    assert!(!err, "{saved}");
    assert_eq!(saved["status_code"], 200, "{saved}");
    Ok(())
}

fn plain_app(_: &str) -> (u16, Vec<String>, String) {
    (200, Vec::new(), "ok".to_string())
}

#[tokio::test]
async fn what_cannot_be_sent_is_said() -> TestResult {
    let h = Harness::new("refused")?;
    let (port, seen) = answering(plain_app).await?;
    let url = format!("http://127.0.0.1:{port}/");
    h.roles(&["alice"], &[format!("http://127.0.0.1:{port}")])?;
    let ctx = h.ctx(lab_scope(), None)?;
    let (err, recorded) = call(
        &ctx,
        "send_http",
        json!({ "url": url, "headers": { "Cookie": "sid=person9Qm2Lx7Zk" } }),
    )
    .await;
    assert!(!err, "{recorded}");
    let part = json!({ "Range": "bytes=0-7" });
    for (tool, args, why) in [
        (
            "send_http",
            json!({ "url": url, "headers": { "X-Api-Key": "[REDACTED:ID-0123456789AB]" } }),
            "stands for a value",
        ),
        (
            "send_http",
            json!({ "url": url, "headers": { "X-Pin": "[REDACTED]" } }),
            "stands for a value",
        ),
        (
            "send_http",
            json!({ "url": url, "headers": { "Authorization": "{{vault:Role/alice_00}}" } }),
            "cannot be written",
        ),
        (
            "send_http",
            json!({ "url": url, "role": "alice", "headers": { "X-Api-Key": "another-key-77Qx" } }),
            "its own credential only",
        ),
        (
            "send_http",
            json!({ "url": url, "role": "alice", "headers": part }),
            "part of the answer",
        ),
        (
            "repeat_request",
            json!({ "traffic_id": recorded["traffic_id"], "edits": { "set_headers": { "If-Range": "\"v1\"" } } }),
            "part of the answer",
        ),
    ] {
        let (err, out) = call(&ctx, tool, args.clone()).await;
        assert!(err && reason(&out).contains(why), "{args}: {out}");
    }
    assert_eq!(seen.lock().map_err(|_| "lock")?.len(), 1);
    // Without a credential a part may be asked for.
    let (err, out) = call(&ctx, "send_http", json!({ "url": url, "headers": part })).await;
    assert!(!err, "{out}");
    Ok(())
}

fn mislabelled_login(request: &str) -> (u16, Vec<String>, String) {
    if request.starts_with("GET /login") {
        (
            200,
            vec!["content-type: text/html".to_string()],
            format!(r#"{{"sessionId":"{SESSION}"}}"#),
        )
    } else {
        (200, Vec::new(), format!("seen before: {SESSION}"))
    }
}

/// JSON is read as JSON whatever the server calls it.
#[tokio::test]
async fn a_login_that_calls_its_json_html_is_still_learned() -> TestResult {
    let h = Harness::new("mislabelled")?;
    let (port, _) = answering(mislabelled_login).await?;
    record_login(&h, port).await?;
    let ctx = h.ctx(lab_scope(), None)?;
    let (err, out) = call(
        &ctx,
        "send_http",
        json!({ "url": format!("http://127.0.0.1:{port}/echo") }),
    )
    .await;
    assert!(!err && !out.to_string().contains(SESSION), "{out}");
    Ok(())
}
