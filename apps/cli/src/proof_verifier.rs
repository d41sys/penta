//! The proof gate behind `verify_poc` in `penta-cli mcp serve`: the same submission the agent loop
//! sends, decided by the same gate.

use std::sync::Arc;

use agent::{
    GateContext, GateError, ProxyRoute, RunLogins, further_sends, parse_submission, submit_finding,
    verify_poc_input_schema,
};
use plugins::{PocFuture, PocSubmission, PocVerifier};
use serde_json::Value;

#[derive(Debug)]
pub struct ProofGateVerifier;

impl PocVerifier for ProofGateVerifier {
    fn schema(&self) -> Value {
        verify_poc_input_schema("send_http")
    }

    fn further_sends(&self, arguments: &Value) -> Vec<&'static str> {
        further_sends(arguments)
    }

    fn verify<'a>(&'a self, submission: PocSubmission<'a>) -> PocFuture<'a> {
        Box::pin(async move {
            let mut parsed = parse_submission(submission.arguments).map_err(|e| e.to_string())?;
            let applied = parsed.apply_roles(submission.store, &submission.view.vault)?;
            let saved = proxy::Upstream::load(submission.store)?;
            let ctx = GateContext {
                policy: submission.policy,
                store: submission.store,
                blobs: submission.blobs,
                repo_root: submission.repo_root,
                // The workspace's own listener is not sent through: it would pace and hook the
                // proof a second time. The proof goes as the listener would take it.
                proxy: submission.proxy_url.map(|url| {
                    match proxy::is_own_listener(submission.workspace, url) {
                        true => ProxyRoute::Listener {
                            url,
                            store: submission.store,
                            blobs: submission.blobs,
                            chained: saved.chains(),
                        },
                        false => ProxyRoute::External(url, &saved),
                    }
                }),
                vault: Some(&applied.vault),
                logins: &RunLogins {
                    sessions: Arc::clone(submission.sessions),
                    budget: submission.budget.clone(),
                },
                now_ms: now_ms(),
            };
            submit_finding(&ctx, &parsed.draft, &parsed.proof, &parsed.evidence)
                .await
                .map(|outcome| {
                    let mut verdict = outcome.to_json();
                    if !applied.note.is_empty() {
                        verdict["roles"] = Value::String(applied.note.clone());
                    }
                    verdict
                })
                .map_err(|e: GateError| e.to_string())
        })
    }
}

fn now_ms() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .ok()
        .and_then(|d| i64::try_from(d.as_millis()).ok())
        .unwrap_or(0)
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;
    use std::sync::atomic::{AtomicUsize, Ordering};

    use domain::{BlobStore, WorkspaceStore};
    use plugins::{PocSubmission, PocVerifier};
    use policy::ScopePolicy;
    use proxy::{
        AccountSend, Caller, LoginBudget, LoginContext, ReplayOptions, ReplayRequest,
        SessionRegistry, SignInMode, account_login, send_as,
    };
    use serde_json::json;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    use super::ProofGateVerifier;

    /// A server that signs anyone in, and its count of sign-ins.
    async fn serve() -> std::io::Result<(std::net::SocketAddr, Arc<AtomicUsize>)> {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
        let addr = listener.local_addr()?;
        let logins = Arc::new(AtomicUsize::new(0));
        let count = Arc::clone(&logins);
        tokio::spawn(async move {
            while let Ok((mut socket, _)) = listener.accept().await {
                let mut buffer = vec![0_u8; 8192];
                let read = socket.read(&mut buffer).await.unwrap_or(0);
                let request = String::from_utf8_lossy(&buffer[..read]);
                let signed_in = request.contains("sid=CliSid7Qm");
                let (status, cookie, body) = if request.starts_with("POST /login") {
                    count.fetch_add(1, Ordering::SeqCst);
                    ("200 OK", "Set-Cookie: sid=CliSid7Qm; Path=/\r\n", "welcome")
                } else if !signed_in {
                    ("401 Unauthorized", "", "sign in")
                } else if request.starts_with("GET /x") {
                    ("200 OK", "", "the-record")
                } else {
                    ("200 OK", "", "signed in")
                };
                let response = format!(
                    "HTTP/1.1 {status}\r\n{cookie}Content-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                );
                let _ = socket.write_all(response.as_bytes()).await;
            }
        });
        Ok((addr, logins))
    }

    /// The gate signs in with the server's own sessions and budget, not with fresh ones.
    #[tokio::test]
    async fn verify_poc_signs_in_with_the_servers_sessions_and_budget()
    -> Result<(), Box<dyn std::error::Error>> {
        let (addr, logins) = serve().await?;
        let dir = tempfile::tempdir()?;
        let store = WorkspaceStore::open(dir.path().join("workspace.sqlite"))?;
        let blobs = BlobStore::open(dir.path().join("blobs"))?;
        let host = format!("http://{addr}");
        proxy::session_rules::save_session_rules(
            &store,
            &[serde_json::from_value(json!({
                "id": "r-alice", "name": "alice login", "enabled": true,
                "tools": ["scanner"], "url_scope": "",
                "actions": [{
                    "kind": "login_macro",
                    "steps": [{
                        "method": "POST", "url": format!("{host}/login"), "headers": [],
                        "body": "user=alice",
                        "extractor": { "kind": "set_cookie_only" }
                    }],
                    "check": {
                        "invalid_statuses": [401],
                        "page": { "url": format!("{host}/me"), "holds": "signed in" }
                    },
                    "account": "alice",
                    "hosts": [host]
                }]
            }))?],
        )?;
        let policy = ScopePolicy::new(vec![addr.to_string()], vec![], true);
        // The attack and the control as History holds them, sent with a login of their own.
        let earlier = SessionRegistry::new();
        let url = url::Url::parse(&format!("{host}/x"))?;
        let account = account_login(&store, "alice", &url)
            .map_err(|why| why.to_string())?
            .ok_or("no login")?;
        let mut rows = Vec::new();
        for path in ["/x", "/y"] {
            let request = ReplayRequest {
                method: "GET".into(),
                url: format!("{host}{path}"),
                headers: Default::default(),
                body: Vec::new(),
            };
            let send = AccountSend {
                ctx: LoginContext {
                    policy: &policy,
                    store: &store,
                    blobs: Some(&blobs),
                    bus: None,
                    vault_broker: None,
                },
                sessions: &earlier,
                caller: Caller::Operator,
                sign_in: SignInMode::May,
                refused: &|_| false,
                tested: &[],
            };
            let answer = send_as(&account, &request, send, ReplayOptions::default()).await?;
            rows.push(answer.response.traffic_id);
        }
        let arguments = json!({
            "finding_id": "F-1", "title": "t", "cwe": "CWE-200", "summary": "s",
            "cvss_metrics": {
                "AV": "N", "AC": "L", "AT": "N", "PR": "L", "UI": "N",
                "VC": "H", "VI": "N", "VA": "N", "SC": "N", "SI": "N", "SA": "N"
            },
            "attack": { "method": "GET", "url": format!("{host}/x"), "role": "alice" },
            "control": { "method": "GET", "url": format!("{host}/y"), "role": "alice" },
            "oracle": { "type": "body_regex", "pattern": "the-record" },
            "evidence": { "traffic_ids": [rows[0]] },
            "counterevidence": { "control_traffic_id": rows[1], "note": "another page" }
        });
        let sessions = Arc::new(SessionRegistry::new());
        let budget = Arc::new(LoginBudget::hourly());
        let view = plugins::workspace_view(dir.path());

        let verdict = ProofGateVerifier
            .verify(PocSubmission {
                arguments: &arguments,
                policy: &policy,
                store: &store,
                blobs: Some(&blobs),
                repo_root: None,
                proxy_url: None,
                workspace: dir.path(),
                view: &view,
                sessions: &sessions,
                budget: &budget,
            })
            .await?;

        assert_eq!(logins.load(Ordering::SeqCst), 2, "{verdict}");
        assert_eq!(budget.left(&account), 2, "{verdict}");
        let rules = proxy::session_rules::load_session_rules(&store)?;
        let rule = rules.first().ok_or("no rule")?;
        let state = proxy::login_state(&store, &sessions, rule);
        assert!(
            matches!(state, proxy::LoginState::SignedIn { .. }),
            "{state:?} {verdict}"
        );
        Ok(())
    }
}
