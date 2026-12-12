//! Intercept rules decide which messages pause; response interception edits reach the client.

use std::error::Error;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use base64::Engine as _;
use penta_core::{BlobStore, EventBus, HeaderList, WorkspaceStore};
use penta_policy::ScopePolicy;
use penta_proxy::{
    InterceptController, InterceptExchange, InterceptOutcome, InterceptPhase, InterceptResolution,
    InterceptRule, InterceptRuleAction, InterceptRuleScope, ProxyConfig, QuickExclusion,
    start_proxy,
};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::task::JoinHandle;

fn rule(action: InterceptRuleAction) -> InterceptRule {
    InterceptRule::new(format!("{action:?}"), action)
}

fn pause(
    ctrl: &InterceptController,
    host: &str,
    path: &str,
) -> JoinHandle<Option<InterceptResolution>> {
    let (ctrl, host, path) = (ctrl.clone(), host.to_string(), path.to_string());
    tokio::spawn(async move {
        let ex = InterceptExchange {
            method: "GET",
            host: &host,
            path: &path,
            scheme: "http",
            in_scope: true,
            has_params: false,
            request_intercepted: false,
            intercept_response: false,
            http_version: "HTTP/1.1",
            request: None,
        };
        ctrl.maybe_pause(InterceptPhase::Request, &ex, None, &HeaderList::new(), b"")
            .await
    })
}

/// A request the rules pass returns at once; a held one stays queued.
async fn is_held(ctrl: &InterceptController, host: &str, path: &str) -> bool {
    let task = pause(ctrl, host, path);
    for _ in 0..100 {
        if task.is_finished() {
            return false;
        }
        if ctrl
            .list_pending()
            .iter()
            .any(|p| p.host == host && p.path == path)
        {
            return true;
        }
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
    panic!("request neither passed nor paused");
}

#[tokio::test]
async fn ordered_rules_hold_and_pass_requests() -> Result<(), Box<dyn Error>> {
    let ctrl = InterceptController::new(EventBus::new());
    let mut exclude_cdn = rule(InterceptRuleAction::Exclude);
    exclude_cdn.host_regex = Some(r"^cdn\.lab\.test(:\d+)?$".to_string());
    let mut include_api = rule(InterceptRuleAction::Include);
    include_api.path_regex = Some("^/api".to_string());
    ctrl.set_rules(vec![exclude_cdn, include_api])?;
    ctrl.set_enabled(true);

    assert!(!is_held(&ctrl, "cdn.lab.test:443", "/api/users").await);
    assert!(is_held(&ctrl, "app.lab.test:443", "/api/users").await);
    assert!(!is_held(&ctrl, "app.lab.test:443", "/index.html").await);

    // Request interception off: nothing pauses even when a rule includes it.
    ctrl.set_enabled(false);
    assert!(!is_held(&ctrl, "app.lab.test:443", "/api/other").await);
    ctrl.set_enabled(true);

    // Quick exclusion releases the held message and stops future pauses for its host.
    assert!(is_held(&ctrl, "app.lab.test:443", "/api/a").await);
    let held = ctrl.list_pending();
    let added = ctrl.add_quick_exclusion(held[0].id, QuickExclusion::Host);
    assert!(added.is_some());
    assert_eq!(ctrl.rules().len(), 3);
    assert!(ctrl.list_pending().is_empty());
    assert!(!is_held(&ctrl, "app.lab.test:8443", "/api/b").await);

    // Bulk drop clears the queue and every decision lands in the history.
    assert!(is_held(&ctrl, "other.lab.test:443", "/api/c").await);
    assert!(is_held(&ctrl, "other.lab.test:443", "/api/d").await);
    assert_eq!(ctrl.drop_all(), 2);
    assert!(ctrl.list_pending().is_empty());
    let history = ctrl.history();
    assert_eq!(history[0].outcome, InterceptOutcome::Dropped);
    assert_eq!(history[1].outcome, InterceptOutcome::Dropped);
    assert!(
        history
            .iter()
            .any(|d| d.path == "/api/users" && d.automatic_reason.is_some())
    );
    Ok(())
}

/// A browser opens many connections at once: every request they carry stacks in the queue, each
/// can be forwarded on its own, and Forward all releases the rest.
#[tokio::test]
async fn concurrent_requests_all_stack_and_release() -> Result<(), Box<dyn Error>> {
    const CLIENTS: usize = 12;
    let upstream = TcpListener::bind("127.0.0.1:0").await?;
    let upstream_addr = upstream.local_addr()?;
    tokio::spawn(async move {
        while let Ok((mut sock, _)) = upstream.accept().await {
            tokio::spawn(async move {
                let mut buf = [0_u8; 2048];
                let _ = sock.read(&mut buf).await;
                let _ = sock
                    .write_all(
                        b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok",
                    )
                    .await;
            });
        }
    });

    let nanos = SystemTime::now().duration_since(UNIX_EPOCH)?.as_nanos();
    let dir = std::env::temp_dir().join(format!("penta-intercept-stack-{nanos}"));
    let running = start_proxy(
        ProxyConfig {
            listen_addr: "127.0.0.1:0".to_string(),
            ..ProxyConfig::default()
        },
        ScopePolicy::new(vec![upstream_addr.to_string()], vec![], true),
        WorkspaceStore::open_in_memory()?,
        BlobStore::open(dir.join("blobs"))?,
        EventBus::new(),
        "intercept-stack",
    )
    .await?;
    running
        .intercept
        .set_rules(penta_proxy::default_intercept_rules())?;
    running.intercept.set_in_scope_only(true);
    running.intercept.set_enabled(true);

    let proxy_addr = running.addr;
    let clients: Vec<_> = (0..CLIENTS)
        .map(|i| {
            tokio::spawn(async move {
                let mut c = TcpStream::connect(proxy_addr).await?;
                c.write_all(
                    format!(
                        "GET http://{upstream_addr}/api/item/{i} HTTP/1.1\r\nHost: {upstream_addr}\r\nConnection: close\r\n\r\n"
                    )
                    .as_bytes(),
                )
                .await?;
                let mut out = String::new();
                c.read_to_string(&mut out).await?;
                Ok::<_, std::io::Error>(out)
            })
        })
        .collect();

    let held = tokio::time::timeout(Duration::from_secs(5), async {
        loop {
            let held = running.intercept.list_pending();
            if held.len() == CLIENTS {
                break held;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await?;
    // Oldest first, each with its own path and hold time.
    assert!(held.windows(2).all(|w| w[0].id < w[1].id));
    assert!(held.iter().all(|p| p.held_at_ms > 0 && p.request.is_none()));

    running
        .intercept
        .resolve(held[3].id, InterceptResolution::FORWARD)?;
    assert_eq!(running.intercept.list_pending().len(), CLIENTS - 1);
    assert_eq!(running.intercept.forward_all(), CLIENTS - 1);
    for client in clients {
        let out = tokio::time::timeout(Duration::from_secs(5), client).await???;
        assert!(out.starts_with("HTTP/1.1 200"), "{out}");
    }

    running.shutdown();
    let _ = std::fs::remove_dir_all(dir);
    Ok(())
}

#[tokio::test]
async fn response_intercept_edits_reach_the_client() -> Result<(), Box<dyn Error>> {
    let upstream = TcpListener::bind("127.0.0.1:0").await?;
    let upstream_addr = upstream.local_addr()?;
    tokio::spawn(async move {
        if let Ok((mut sock, _)) = upstream.accept().await {
            let mut buf = [0_u8; 2048];
            let _ = sock.read(&mut buf).await;
            let _ = sock
                .write_all(
                    b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 15\r\nConnection: close\r\n\r\n{\"admin\":false}",
                )
                .await;
        }
    });

    let nanos = SystemTime::now().duration_since(UNIX_EPOCH)?.as_nanos();
    let dir = std::env::temp_dir().join(format!("penta-intercept-rules-{nanos}"));
    let running = start_proxy(
        ProxyConfig {
            listen_addr: "127.0.0.1:0".to_string(),
            ..ProxyConfig::default()
        },
        ScopePolicy::new(vec![upstream_addr.to_string()], vec![], true),
        WorkspaceStore::open_in_memory()?,
        BlobStore::open(dir.join("blobs"))?,
        EventBus::new(),
        "intercept-rules",
    )
    .await?;
    let mut json_only = rule(InterceptRuleAction::Include);
    json_only.applies_to = InterceptRuleScope::Response;
    json_only.content_type_regex = Some("json".to_string());
    running.intercept.set_rules(vec![json_only])?;
    running.intercept.set_enabled(true);
    running
        .intercept
        .set_phase_enabled(InterceptPhase::Request, false);
    running
        .intercept
        .set_phase_enabled(InterceptPhase::Response, true);

    let proxy_addr = running.addr;
    let client = tokio::spawn(async move {
        let mut c = TcpStream::connect(proxy_addr).await?;
        c.write_all(
            format!(
                "GET http://{upstream_addr}/me HTTP/1.1\r\nHost: {upstream_addr}\r\nX-Probe: me\r\nConnection: close\r\n\r\n"
            )
            .as_bytes(),
        )
        .await?;
        let mut out = String::new();
        c.read_to_string(&mut out).await?;
        Ok::<_, std::io::Error>(out)
    });

    let held = tokio::time::timeout(Duration::from_secs(3), async {
        loop {
            if let Some(p) = running.intercept.list_pending().pop() {
                break p;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await?;
    assert_eq!(held.phase, InterceptPhase::Response);
    assert_eq!(held.status_code, Some(200));
    assert_eq!(held.body_text.as_deref(), Some("{\"admin\":false}"));
    // The held response carries the request it answers, as sent upstream.
    let request = held
        .request
        .as_ref()
        .ok_or("held response without its request")?;
    assert!(!request.was_held);
    assert_eq!(request.headers.get("x-probe"), Some("me"));
    assert!(held.held_at_ms > 0);

    let mut headers = held.headers.clone();
    headers.push("X-Edited", "yes");
    running.intercept.resolve(
        held.id,
        InterceptResolution::Modify {
            method: None,
            path: None,
            status_code: Some(201),
            headers,
            body_b64: Some(base64::engine::general_purpose::STANDARD.encode("{\"admin\":true}")),
            intercept_response: false,
        },
    )?;

    let out = tokio::time::timeout(Duration::from_secs(3), client).await???;
    assert!(out.starts_with("HTTP/1.1 201"), "{out}");
    assert!(out.to_ascii_lowercase().contains("x-edited: yes"), "{out}");
    assert!(out.ends_with("{\"admin\":true}"), "{out}");
    assert_eq!(
        running.intercept.history()[0].outcome,
        InterceptOutcome::Edited
    );

    running.shutdown();
    let _ = std::fs::remove_dir_all(dir);
    Ok(())
}
