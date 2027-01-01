//! Intercept workflows against a real local upstream: rule edits release held messages, a client
//! that goes away leaves the queue, "intercept the response to this request", dropped messages in
//! History, the held target cannot be changed, request controls run before the breakpoint, and
//! History's scope filter reads the full URL.

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use crate::in_folder::ProxyInFolder;
use domain::store::{TrafficPage, TrafficQueryFilter, TrafficSort};
use domain::{BlobStore, EventBus, HeaderList, TrafficState, WorkspaceStore};
use policy::{ScopePolicy, ScopeRule, ScopeRuleSpec};
use proxy::{
    HookHttpRequest, HookHttpResponse, InterceptOutcome, InterceptPhase, InterceptResolution,
    InterceptResolveError, InterceptRule, InterceptRuleAction, InterceptRuleScope,
    PendingIntercept, ProxyConfig, ProxyPipelineControls, RequestResponseHook, RunningProxy,
    SessionJarStore, start_proxy_with_pipeline,
};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::mpsc;

type TestResult = Result<(), Box<dyn std::error::Error>>;

const STEP: Duration = Duration::from_secs(5);

/// One request as the upstream received it.
struct Seen {
    start_line: String,
    headers: Vec<(String, String)>,
}

impl Seen {
    fn values(&self, name: &str) -> Vec<&str> {
        self.headers
            .iter()
            .filter(|(k, _)| k.eq_ignore_ascii_case(name))
            .map(|(_, v)| v.as_str())
            .collect()
    }
}

/// The head of a request in `buf` and where its body starts, once the head is complete.
fn split_head(buf: &[u8]) -> Option<(usize, Seen)> {
    let end = buf.windows(4).position(|w| w == b"\r\n\r\n")?;
    let head = String::from_utf8_lossy(&buf[..end]).into_owned();
    let mut lines = head.split("\r\n");
    let start_line = lines.next().unwrap_or_default().to_string();
    let headers = lines
        .filter_map(|l| l.split_once(':'))
        .map(|(k, v)| (k.trim().to_string(), v.trim().to_string()))
        .collect();
    Some((
        end + 4,
        Seen {
            start_line,
            headers,
        },
    ))
}

/// Answers every request with `200 ok` (JSON) and reports what it received.
async fn upstream() -> std::io::Result<(SocketAddr, mpsc::UnboundedReceiver<Seen>)> {
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let addr = listener.local_addr()?;
    let (tx, rx) = mpsc::unbounded_channel();
    tokio::spawn(async move {
        while let Ok((mut socket, _)) = listener.accept().await {
            let tx = tx.clone();
            tokio::spawn(async move {
                let mut buf = Vec::new();
                let mut chunk = [0u8; 4096];
                let (body_start, seen) = loop {
                    if let Some(parsed) = split_head(&buf) {
                        break parsed;
                    }
                    match socket.read(&mut chunk).await {
                        Ok(0) | Err(_) => return,
                        Ok(n) => buf.extend_from_slice(&chunk[..n]),
                    }
                };
                let len = seen
                    .values("content-length")
                    .first()
                    .and_then(|v| v.parse::<usize>().ok())
                    .unwrap_or(0);
                while buf.len() < body_start + len {
                    match socket.read(&mut chunk).await {
                        Ok(0) | Err(_) => return,
                        Ok(n) => buf.extend_from_slice(&chunk[..n]),
                    }
                }
                let _ = tx.send(seen);
                let _ = socket
                    .write_all(
                        b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 11\r\nConnection: close\r\n\r\n{\"ok\":true}",
                    )
                    .await;
                let _ = socket.shutdown().await;
            });
        }
    });
    Ok((addr, rx))
}

async fn proxy_with(
    upstream: SocketAddr,
    store: &WorkspaceStore,
    pipeline: ProxyPipelineControls,
) -> Result<ProxyInFolder, Box<dyn std::error::Error>> {
    let dir = tempfile::tempdir()?;
    let running = start_proxy_with_pipeline(
        ProxyConfig {
            listen_addr: "127.0.0.1:0".to_string(),
            record_bodies: true,
            max_body_bytes: 1024 * 1024,
        },
        ScopePolicy::new(vec![upstream.to_string()], vec![], true),
        store.clone(),
        BlobStore::open(dir.path().join("blobs"))?,
        EventBus::new(),
        "intercept-flow",
        pipeline,
    )
    .await?;
    Ok(ProxyInFolder::new(running, dir))
}

fn get(upstream: SocketAddr, path: &str) -> String {
    format!("GET http://{upstream}{path} HTTP/1.1\r\nHost: {upstream}\r\nConnection: close\r\n\r\n")
}

async fn send(proxy: SocketAddr, raw: String) -> std::io::Result<String> {
    let mut client = TcpStream::connect(proxy).await?;
    client.write_all(raw.as_bytes()).await?;
    let mut out = Vec::new();
    client.read_to_end(&mut out).await?;
    Ok(String::from_utf8_lossy(&out).into_owned())
}

async fn held(proxy: &RunningProxy, phase: InterceptPhase) -> Result<PendingIntercept, String> {
    tokio::time::timeout(STEP, async {
        loop {
            if let Some(p) = proxy
                .intercept
                .list_pending()
                .into_iter()
                .find(|p| p.phase == phase)
            {
                return p;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .map_err(|_| format!("no {phase:?} was held"))
}

#[tokio::test]
async fn rule_edits_forward_held_messages_they_no_longer_hold() -> TestResult {
    let (up, mut seen) = upstream().await?;
    let store = WorkspaceStore::open_in_memory()?;
    let proxy = proxy_with(up, &store, ProxyPipelineControls::default()).await?;
    proxy.intercept.set_enabled(true);

    let api = tokio::spawn(send(proxy.addr, get(up, "/api/a")));
    let first = held(&proxy, InterceptPhase::Request).await?;
    let page = tokio::spawn(send(proxy.addr, get(up, "/page")));
    tokio::time::timeout(STEP, async {
        while proxy.intercept.list_pending().len() < 2 {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await?;

    let mut exclude_api = InterceptRule::new("no-api", InterceptRuleAction::Exclude);
    exclude_api.path_regex = Some("^/api".to_string());
    proxy.intercept.set_rules(vec![exclude_api])?;

    let resp = tokio::time::timeout(STEP, api).await???;
    assert!(resp.starts_with("HTTP/1.1 200"), "{resp}");
    let sent = tokio::time::timeout(STEP, seen.recv())
        .await?
        .ok_or("upstream saw nothing")?;
    assert!(
        sent.start_line.starts_with("GET /api/a "),
        "{}",
        sent.start_line
    );
    let still = proxy.intercept.list_pending();
    assert_eq!(still.len(), 1);
    assert_eq!(still[0].path, "/page");
    let decision = &proxy.intercept.history()[0];
    assert_eq!(decision.intercept_id, first.id);
    assert_eq!(decision.automatic_reason.as_deref(), Some("rules_changed"));

    proxy.intercept.forward_all();
    tokio::time::timeout(STEP, page).await???;
    proxy.shutdown().await;
    Ok(())
}

#[tokio::test]
async fn a_client_that_disconnects_while_held_leaves_the_queue() -> TestResult {
    let (up, mut seen) = upstream().await?;
    let store = WorkspaceStore::open_in_memory()?;
    let proxy = proxy_with(up, &store, ProxyPipelineControls::default()).await?;
    proxy.intercept.set_enabled(true);

    let mut client = TcpStream::connect(proxy.addr).await?;
    client.write_all(get(up, "/gone").as_bytes()).await?;
    let pending = held(&proxy, InterceptPhase::Request).await?;
    drop(client);

    tokio::time::timeout(STEP, async {
        while !proxy.intercept.list_pending().is_empty() {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await?;
    let decision = &proxy.intercept.history()[0];
    assert_eq!(decision.intercept_id, pending.id);
    assert_eq!(decision.outcome, InterceptOutcome::ClientGone);
    assert_eq!(decision.automatic_reason.as_deref(), Some("client_gone"));
    assert!(matches!(
        proxy
            .intercept
            .resolve(pending.id, InterceptResolution::FORWARD),
        Err(InterceptResolveError::NotPending(_))
    ));
    assert!(seen.try_recv().is_err(), "nothing reaches the upstream");
    proxy.shutdown().await;
    Ok(())
}

#[tokio::test]
async fn intercept_the_response_to_this_request_holds_it_with_responses_off() -> TestResult {
    let (up, _seen) = upstream().await?;
    let store = WorkspaceStore::open_in_memory()?;
    let proxy = proxy_with(up, &store, ProxyPipelineControls::default()).await?;
    proxy.intercept.set_enabled(true);
    assert!(!proxy.intercept.phase_enabled(InterceptPhase::Response));

    // Plain forward: the response passes.
    let plain = tokio::spawn(send(proxy.addr, get(up, "/plain")));
    let req = held(&proxy, InterceptPhase::Request).await?;
    proxy
        .intercept
        .resolve(req.id, InterceptResolution::FORWARD)?;
    let resp = tokio::time::timeout(STEP, plain).await???;
    assert!(resp.starts_with("HTTP/1.1 200"), "{resp}");

    // Forward asking for the response: it is held, then reaches the client.
    let asked = tokio::spawn(send(proxy.addr, get(up, "/asked")));
    let req = held(&proxy, InterceptPhase::Request).await?;
    proxy.intercept.resolve(
        req.id,
        InterceptResolution::Forward {
            intercept_response: true,
        },
    )?;
    let response = held(&proxy, InterceptPhase::Response).await?;
    assert_eq!(response.path, "/asked");
    assert_eq!(response.status_code, Some(200));
    proxy
        .intercept
        .resolve(response.id, InterceptResolution::FORWARD)?;
    let resp = tokio::time::timeout(STEP, asked).await???;
    assert!(resp.ends_with("{\"ok\":true}"), "{resp}");
    proxy.shutdown().await;
    Ok(())
}

#[tokio::test]
async fn response_rule_request_was_intercepted() -> TestResult {
    let (up, _seen) = upstream().await?;
    let store = WorkspaceStore::open_in_memory()?;
    let proxy = proxy_with(up, &store, ProxyPipelineControls::default()).await?;
    let mut quiet = InterceptRule::new("quiet", InterceptRuleAction::Exclude);
    quiet.applies_to = InterceptRuleScope::Request;
    quiet.path_regex = Some("^/quiet".to_string());
    let mut was_held = InterceptRule::new("was-held", InterceptRuleAction::Include);
    was_held.applies_to = InterceptRuleScope::Response;
    was_held.request_intercepted = Some(true);
    proxy.intercept.set_rules(vec![quiet, was_held])?;
    proxy.intercept.set_enabled(true);
    proxy
        .intercept
        .set_phase_enabled(InterceptPhase::Response, true);

    // Request not held: its response passes.
    let resp = tokio::time::timeout(STEP, send(proxy.addr, get(up, "/quiet"))).await??;
    assert!(resp.starts_with("HTTP/1.1 200"), "{resp}");

    // Request held: its response is held too.
    let loud = tokio::spawn(send(proxy.addr, get(up, "/loud")));
    let req = held(&proxy, InterceptPhase::Request).await?;
    proxy
        .intercept
        .resolve(req.id, InterceptResolution::FORWARD)?;
    let response = held(&proxy, InterceptPhase::Response).await?;
    assert_eq!(response.path, "/loud");
    proxy
        .intercept
        .resolve(response.id, InterceptResolution::FORWARD)?;
    tokio::time::timeout(STEP, loud).await???;
    proxy.shutdown().await;
    Ok(())
}

#[tokio::test]
async fn dropped_messages_are_recorded_and_the_client_gets_a_502_page() -> TestResult {
    let (up, mut seen) = upstream().await?;
    let store = WorkspaceStore::open_in_memory()?;
    let proxy = proxy_with(up, &store, ProxyPipelineControls::default()).await?;
    proxy.intercept.set_enabled(true);

    // Request phase: nothing goes upstream; History shows the held request as pending, then
    // keeps it dropped with no response.
    let client = tokio::spawn(send(proxy.addr, get(up, "/drop-req")));
    let req = held(&proxy, InterceptPhase::Request).await?;
    let held_row = store
        .list_traffic(10)?
        .into_iter()
        .find(|r| r.path == "/drop-req")
        .ok_or("a held request is in History while it waits")?;
    assert_eq!(held_row.state, TrafficState::Pending);
    proxy.intercept.resolve(
        req.id,
        InterceptResolution::Drop {
            reason: "test <drop>".to_string(),
        },
    )?;
    let resp = tokio::time::timeout(STEP, client).await???;
    assert!(resp.starts_with("HTTP/1.1 502"), "{resp}");
    assert!(
        resp.to_ascii_lowercase()
            .contains("content-type: text/html"),
        "{resp}"
    );
    assert!(resp.contains("Penta Intercept"), "{resp}");
    assert!(resp.contains("test &lt;drop&gt;"), "{resp}");
    assert!(
        seen.try_recv().is_err(),
        "a dropped request never reaches the upstream"
    );

    // Response phase: History keeps the real upstream response.
    proxy
        .intercept
        .set_phase_enabled(InterceptPhase::Request, false);
    proxy
        .intercept
        .set_phase_enabled(InterceptPhase::Response, true);
    let client = tokio::spawn(send(proxy.addr, get(up, "/drop-resp")));
    let response = held(&proxy, InterceptPhase::Response).await?;
    proxy.intercept.resolve(
        response.id,
        InterceptResolution::Drop {
            reason: String::new(),
        },
    )?;
    let resp = tokio::time::timeout(STEP, client).await???;
    assert!(resp.starts_with("HTTP/1.1 502"), "{resp}");
    assert!(!resp.contains("{\"ok\":true}"), "{resp}");

    let rows = store.list_traffic(10)?;
    let row = |path: &str| {
        rows.iter()
            .find(|r| r.path == path)
            .ok_or_else(|| format!("{path} not recorded"))
    };
    let dropped_req = row("/drop-req")?;
    assert_eq!(
        dropped_req.id, held_row.id,
        "the pending row is the one finished"
    );
    assert_eq!(dropped_req.state, TrafficState::Dropped);
    assert!(
        dropped_req.state_reason.contains("test <drop>"),
        "{dropped_req:?}"
    );
    assert_eq!(dropped_req.status_code, 0);
    assert!(dropped_req.response_blob_hash.is_none());
    let dropped_resp = row("/drop-resp")?;
    assert_eq!(dropped_resp.state, TrafficState::Dropped);
    assert_eq!(dropped_resp.status_code, 200);
    assert!(dropped_resp.response_blob_hash.is_some());
    assert_eq!(rows.len(), 2, "one row per exchange");
    proxy.shutdown().await;
    Ok(())
}

#[tokio::test]
async fn edits_that_change_the_target_are_refused_and_stay_held() -> TestResult {
    let (up, mut seen) = upstream().await?;
    let store = WorkspaceStore::open_in_memory()?;
    let proxy = proxy_with(up, &store, ProxyPipelineControls::default()).await?;
    proxy.intercept.set_enabled(true);

    let client = tokio::spawn(send(proxy.addr, get(up, "/a")));
    let req = held(&proxy, InterceptPhase::Request).await?;
    let modify = |path: &str, headers: HeaderList| InterceptResolution::Modify {
        method: None,
        path: Some(path.to_string()),
        status_code: None,
        headers,
        body_b64: None,
        intercept_response: false,
    };

    let other = proxy
        .intercept
        .resolve(req.id, modify("http://evil.test/a", req.headers.clone()));
    assert!(
        matches!(other, Err(InterceptResolveError::TargetChanged { .. })),
        "{other:?}"
    );
    let mut moved = req.headers.clone();
    moved.set("Host", "evil.test");
    let other = proxy.intercept.resolve(req.id, modify("/a", moved));
    let message = other.err().map(|e| e.to_string()).unwrap_or_default();
    assert!(message.contains("evil.test"), "{message}");
    // Keeping the held Host line and adding a second one is refused too.
    let mut doubled = req.headers.clone();
    doubled.push("Host", "evil.test");
    let other = proxy.intercept.resolve(req.id, modify("/a", doubled));
    assert!(
        matches!(other, Err(InterceptResolveError::TargetChanged { .. })),
        "{other:?}"
    );
    assert_eq!(proxy.intercept.list_pending().len(), 1);

    // The held target in absolute form is accepted and sent in origin form.
    proxy.intercept.resolve(
        req.id,
        modify(&format!("http://{up}/b?x=1"), req.headers.clone()),
    )?;
    let sent = tokio::time::timeout(STEP, seen.recv())
        .await?
        .ok_or("upstream saw nothing")?;
    assert!(
        sent.start_line.starts_with("GET /b?x=1 "),
        "{}",
        sent.start_line
    );
    tokio::time::timeout(STEP, client).await???;
    proxy.shutdown().await;
    Ok(())
}

#[derive(Debug)]
struct StampHook;

impl RequestResponseHook for StampHook {
    fn on_request(&self, req: &mut HookHttpRequest) -> Result<(), String> {
        req.headers.set("X-Hook", "hook");
        Ok(())
    }

    fn on_response(&self, _resp: &mut HookHttpResponse) -> Result<(), String> {
        Ok(())
    }
}

#[tokio::test]
async fn what_the_operator_forwards_is_what_is_sent() -> TestResult {
    let (up, mut seen) = upstream().await?;
    let store = WorkspaceStore::open_in_memory()?;
    let jar = Arc::new(SessionJarStore::new());
    let mut set_cookie = HeaderList::new();
    set_cookie.push("Set-Cookie", "sid=from-jar; Path=/");
    assert_eq!(
        jar.ingest_set_cookie_headers("127.0.0.1", &set_cookie, 0),
        1
    );
    let pipeline = ProxyPipelineControls::default()
        .with_session_jar(Arc::clone(&jar))
        .with_hooks(Arc::new(StampHook));
    let proxy = proxy_with(up, &store, pipeline).await?;
    proxy.intercept.set_enabled(true);

    let client = tokio::spawn(send(proxy.addr, get(up, "/me")));
    let req = held(&proxy, InterceptPhase::Request).await?;
    // The controls already ran: the operator sees the jar cookie and the hook's header.
    assert_eq!(req.headers.get("x-hook"), Some("hook"));
    assert!(
        req.headers
            .get("cookie")
            .is_some_and(|c| c.contains("sid=from-jar")),
        "{:?}",
        req.headers
    );

    let mut headers = req.headers.clone();
    headers.set("Cookie", "sid=operator");
    headers.set("X-Hook", "operator");
    proxy.intercept.resolve(
        req.id,
        InterceptResolution::Modify {
            method: None,
            path: None,
            status_code: None,
            headers,
            body_b64: None,
            intercept_response: false,
        },
    )?;
    let sent = tokio::time::timeout(STEP, seen.recv())
        .await?
        .ok_or("upstream saw nothing")?;
    assert_eq!(sent.values("cookie"), ["sid=operator"]);
    assert_eq!(sent.values("x-hook"), ["operator"]);
    tokio::time::timeout(STEP, client).await???;
    proxy.shutdown().await;
    Ok(())
}

#[tokio::test]
async fn history_scope_filter_reads_the_full_url() -> TestResult {
    let (up, _seen) = upstream().await?;
    let store = WorkspaceStore::open_in_memory()?;
    let proxy = proxy_with(up, &store, ProxyPipelineControls::default()).await?;
    for path in ["/api/users", "/static/app.js"] {
        let resp = tokio::time::timeout(STEP, send(proxy.addr, get(up, path))).await??;
        assert!(resp.starts_with("HTTP/1.1 200"), "{resp}");
    }
    proxy.shutdown().await;

    let spec: ScopeRuleSpec = serde_json::from_value(serde_json::json!({
        "kind": "exclude",
        "host": up.ip().to_string(),
        "path": "/static",
    }))?;
    let scope = ScopePolicy::new(vec![up.to_string()], vec![], true)
        .with_rules(vec![ScopeRule::try_from(spec)?]);
    // Host-level scope keeps both; the full URL drops the excluded path.
    assert!(scope.in_scope(&up.to_string()));
    let keep = |url: &str| scope.url_in_scope(url);
    let result = store.query_traffic_where(
        &TrafficQueryFilter::default(),
        TrafficSort::default(),
        TrafficPage::default(),
        Some(domain::store::ScopeCheck {
            contains: &keep,
            only: true,
        }),
    )?;
    let paths: Vec<&str> = result.rows.iter().map(|r| r.record.path.as_str()).collect();
    assert_eq!(paths, ["/api/users"]);
    Ok(())
}

#[tokio::test]
async fn the_master_switch_keeps_phase_settings_and_releases_everything_held() -> TestResult {
    let (up, _seen) = upstream().await?;
    let store = WorkspaceStore::open_in_memory()?;
    let proxy = proxy_with(up, &store, ProxyPipelineControls::default()).await?;
    let ctrl = &proxy.intercept;
    ctrl.set_phase_enabled(InterceptPhase::Request, false);
    ctrl.set_phase_enabled(InterceptPhase::Response, true);
    ctrl.set_enabled(true);

    // Responses on: a response is held, then forwarded.
    let first = tokio::spawn(send(proxy.addr, get(up, "/r1")));
    let response = held(&proxy, InterceptPhase::Response).await?;
    ctrl.resolve(response.id, InterceptResolution::FORWARD)?;
    assert!(
        tokio::time::timeout(STEP, first)
            .await???
            .starts_with("HTTP/1.1 200")
    );

    // Master off: nothing is held, though the Response setting is still on.
    ctrl.set_enabled(false);
    assert!(!ctrl.is_enabled());
    assert!(ctrl.phase_enabled(InterceptPhase::Response));
    for i in 0..3 {
        let resp =
            tokio::time::timeout(STEP, send(proxy.addr, get(up, &format!("/off{i}")))).await??;
        assert!(resp.starts_with("HTTP/1.1 200"), "{resp}");
    }
    assert!(ctrl.list_pending().is_empty());

    // Master on again: the phase setting survived, so the next response is held.
    ctrl.set_enabled(true);
    let second = tokio::spawn(send(proxy.addr, get(up, "/r2")));
    let response = held(&proxy, InterceptPhase::Response).await?;
    assert_eq!(response.path, "/r2");
    ctrl.resolve(response.id, InterceptResolution::FORWARD)?;
    tokio::time::timeout(STEP, second).await???;

    // Master off while a request and a response are held: both reach their clients.
    ctrl.set_phase_enabled(InterceptPhase::Request, true);
    let with_response = tokio::spawn(send(proxy.addr, get(up, "/held-response")));
    let request = held(&proxy, InterceptPhase::Request).await?;
    ctrl.resolve(request.id, InterceptResolution::FORWARD)?;
    held(&proxy, InterceptPhase::Response).await?;
    let with_request = tokio::spawn(send(proxy.addr, get(up, "/held-request")));
    tokio::time::timeout(STEP, async {
        while ctrl.list_pending().len() < 2 {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await?;
    ctrl.set_enabled(false);
    for client in [with_response, with_request] {
        let resp = tokio::time::timeout(STEP, client).await???;
        assert!(resp.ends_with("{\"ok\":true}"), "{resp}");
    }
    let released: Vec<_> = ctrl.history().into_iter().take(2).collect();
    assert!(
        released
            .iter()
            .all(|d| d.automatic_reason.as_deref() == Some("intercept_off")),
        "{released:?}"
    );
    proxy.shutdown().await;
    Ok(())
}

#[cfg(unix)]
#[tokio::test]
async fn an_edited_body_that_cannot_be_recorded_is_not_sent() -> TestResult {
    use std::os::unix::fs::PermissionsExt;

    let (up, mut seen) = upstream().await?;
    let store = WorkspaceStore::open_in_memory()?;
    let proxy = proxy_with(up, &store, ProxyPipelineControls::default()).await?;
    let blobs = proxy.folder().join("blobs");
    proxy.intercept.set_enabled(true);

    let client = tokio::spawn(send(proxy.addr, get(up, "/a")));
    let req = held(&proxy, InterceptPhase::Request).await?;
    std::fs::set_permissions(&blobs, std::fs::Permissions::from_mode(0o500))?;
    proxy.intercept.resolve(
        req.id,
        InterceptResolution::Modify {
            method: None,
            path: None,
            status_code: None,
            headers: req.headers.clone(),
            body_b64: Some("aGVsbG8=".to_string()),
            intercept_response: false,
        },
    )?;
    let response = tokio::time::timeout(STEP, client).await???;
    std::fs::set_permissions(&blobs, std::fs::Permissions::from_mode(0o700))?;
    assert!(response.starts_with("HTTP/1.1 503"), "{response}");
    assert!(seen.try_recv().is_err(), "the request reached the target");
    Ok(())
}
