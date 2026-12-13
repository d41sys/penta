//! Live loopback integration tests for the Abuse Control (ACE) Testing Harness.

use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

use bytes::Bytes;
use http_body_util::Full;
use hyper::server::conn::http1;
use hyper::service::service_fn;
use hyper::{Response, StatusCode};
use hyper_util::rt::TokioIo;
use penta_core::{EventBus, EventKind, HeaderList, WorkspaceStore};
use penta_policy::{EgressPacer, PaceConfig, ScopePolicy};
use penta_proxy::{
    AceConfig, AceError, AceScenarioKind, MAX_ACE_DELAY_MS, MAX_ACE_REQUESTS,
    compute_ace_verification_receipt, run_abuse_control_test, run_abuse_control_test_with_pacer,
};
use tokio::net::TcpListener;
use tokio::sync::oneshot;

type TestResult = Result<(), Box<dyn std::error::Error>>;

struct LoopbackServer {
    addr: SocketAddr,
    connections: Arc<AtomicUsize>,
    requests: Arc<AtomicUsize>,
    shutdown_tx: Option<oneshot::Sender<()>>,
}

impl LoopbackServer {
    async fn start<F>(handler: F) -> Result<Self, std::io::Error>
    where
        F: Fn(usize) -> (StatusCode, &'static str) + Send + Sync + 'static,
    {
        let listener = TcpListener::bind("127.0.0.1:0").await?;
        let addr = listener.local_addr()?;
        let connections = Arc::new(AtomicUsize::new(0));
        let requests = Arc::new(AtomicUsize::new(0));
        let handler = Arc::new(handler);

        let conn_ctr = Arc::clone(&connections);
        let req_ctr = Arc::clone(&requests);
        let (shutdown_tx, mut shutdown_rx) = oneshot::channel::<()>();

        tokio::spawn(async move {
            loop {
                tokio::select! {
                    _ = &mut shutdown_rx => break,
                    accepted = listener.accept() => {
                        let Ok((stream, _)) = accepted else {
                            break;
                        };
                        conn_ctr.fetch_add(1, Ordering::SeqCst);
                        let req_ctr = Arc::clone(&req_ctr);
                        let handler = Arc::clone(&handler);
                        tokio::spawn(async move {
                            let svc = service_fn(move |_req| {
                                let count = req_ctr.fetch_add(1, Ordering::SeqCst) + 1;
                                let (status, body) = handler(count);
                                async move {
                                    let resp = Response::builder()
                                        .status(status)
                                        .header("Content-Type", "text/plain")
                                        .body(Full::new(Bytes::from_static(body.as_bytes())));
                                    Ok::<_, std::convert::Infallible>(
                                        resp.unwrap_or_else(|_| Response::new(Full::new(Bytes::new()))),
                                    )
                                }
                            });
                            let _ = http1::Builder::new()
                                .serve_connection(TokioIo::new(stream), svc)
                                .await;
                        });
                    }
                }
            }
        });

        Ok(Self {
            addr,
            connections,
            requests,
            shutdown_tx: Some(shutdown_tx),
        })
    }

    fn base_url(&self) -> String {
        format!("http://{}", self.addr)
    }

    fn connection_count(&self) -> usize {
        self.connections.load(Ordering::SeqCst)
    }

    fn request_count(&self) -> usize {
        self.requests.load(Ordering::SeqCst)
    }

    fn shutdown(mut self) {
        if let Some(tx) = self.shutdown_tx.take() {
            let _ = tx.send(());
        }
    }
}

#[tokio::test]
async fn ace_rate_limit_server_returns_429_after_3_requests_and_stops_early() -> TestResult {
    let server = LoopbackServer::start(|count| {
        if count <= 3 {
            (StatusCode::OK, "ok")
        } else {
            (
                StatusCode::TOO_MANY_REQUESTS,
                "Too many requests - slow down",
            )
        }
    })
    .await?;

    let policy = ScopePolicy::new(vec![server.addr.to_string()], vec![], true);
    let store = WorkspaceStore::open_in_memory()?;
    let bus = EventBus::new();

    let mut headers = HeaderList::new();
    headers.push("Authorization", "Bearer super-secret-ace-token-9999");
    headers.push("X-Api-Key", "sk-live-do-not-leak-in-report");

    let cfg = AceConfig {
        target_url: format!(
            "{}/api/search?api_key=raw-query-secret-123&q=test",
            server.base_url()
        ),
        method: "GET".to_string(),
        headers,
        body_template: None,
        scenario: AceScenarioKind::RateLimit,
        max_requests: 10,
        min_delay_ms: 0,
        block_statuses: vec![429, 403, 423],
        block_body_markers: vec!["rate limit".to_string(), "too many requests".to_string()],
        stop_on_first_block: true,
    };

    let report = run_abuse_control_test(&cfg, &policy, &store, None, Some(&bus)).await?;

    assert!(report.control_effective);
    assert_eq!(report.scenario, AceScenarioKind::RateLimit);
    assert_eq!(report.requests_sent, 4);
    assert_eq!(report.blocked_count, 1);
    assert_eq!(report.first_block_index, Some(3));
    assert_eq!(report.first_block_status, Some(429));
    assert_eq!(server.request_count(), 4);
    assert_eq!(
        report.probes[3].block_indicator.as_deref(),
        Some("status:429")
    );
    assert_eq!(report.receipt_blake3.len(), 64);
    assert!(report.receipt_blake3.bytes().all(|b| b.is_ascii_hexdigit()));
    assert_eq!(
        report.receipt_blake3,
        compute_ace_verification_receipt(
            AceScenarioKind::RateLimit,
            &report.target_url_redacted,
            "GET",
            &report.probes,
        )
    );

    // Secrets in headers and query string MUST NEVER appear in AceReport or EventBus events
    assert_eq!(
        report.target_url_redacted,
        format!(
            "{}/api/search?api_key=[REDACTED]&q=[REDACTED]",
            server.base_url()
        )
    );
    let report_json = serde_json::to_string(&report)?;
    assert!(!report_json.contains("super-secret-ace-token-9999"));
    assert!(!report_json.contains("sk-live-do-not-leak-in-report"));
    assert!(!report_json.contains("raw-query-secret-123"));

    for ev in bus.snapshot() {
        let ev_json = serde_json::to_string(&ev)?;
        assert!(!ev_json.contains("super-secret-ace-token-9999"));
        assert!(!ev_json.contains("sk-live-do-not-leak-in-report"));
        assert!(!ev_json.contains("raw-query-secret-123"));
    }

    server.shutdown();
    Ok(())
}

#[tokio::test]
async fn ace_unprotected_server_returns_200_for_all_5_requests_control_ineffective() -> TestResult {
    let server = LoopbackServer::start(|_| (StatusCode::OK, "unprotected response")).await?;

    let policy = ScopePolicy::new(vec![server.addr.to_string()], vec![], true);
    let store = WorkspaceStore::open_in_memory()?;
    let bus = EventBus::new();

    let mut cfg = AceConfig::new(
        AceScenarioKind::AntiScraping,
        format!("{}/catalog/items", server.base_url()),
    );
    cfg.max_requests = 5;

    let report = run_abuse_control_test(&cfg, &policy, &store, None, Some(&bus)).await?;

    assert!(!report.control_effective);
    assert_eq!(report.requests_sent, 5);
    assert_eq!(report.blocked_count, 0);
    assert_eq!(report.first_block_index, None);
    assert_eq!(report.first_block_status, None);
    assert_eq!(server.request_count(), 5);
    assert!(report.p95_ms >= report.p50_ms);
    assert_eq!(report.receipt_blake3.len(), 64);
    assert!(
        bus.snapshot()
            .iter()
            .any(|ev| ev.kind == EventKind::FindingVerified)
    );

    server.shutdown();
    Ok(())
}

#[tokio::test]
async fn ace_passive_only_lock_and_out_of_scope_fail_closed_with_zero_wire_connections()
-> TestResult {
    let server = LoopbackServer::start(|_| (StatusCode::OK, "should never be reached")).await?;
    let store = WorkspaceStore::open_in_memory()?;

    // 1. passive_only_lock = true on an otherwise in-scope target -> 0 wire connections
    let locked_policy =
        ScopePolicy::new(vec![server.addr.to_string()], vec![], true).with_passive_only_lock(true);
    let mut cfg = AceConfig::new(
        AceScenarioKind::RateLimit,
        format!("{}/api/login", server.base_url()),
    );
    cfg.max_requests = 5;

    let err_locked = run_abuse_control_test(&cfg, &locked_policy, &store, None, None).await;
    assert!(
        matches!(err_locked, Err(AceError::PolicyDenied(_))),
        "expected passive_only_lock to deny ACE run fail-closed, got: {err_locked:?}"
    );
    assert_eq!(server.connection_count(), 0);
    assert_eq!(server.request_count(), 0);

    // 2. Out-of-scope target -> 0 wire connections
    let narrow_policy = ScopePolicy::new(vec!["authorized.example.test".to_string()], vec![], true);
    let err_scope = run_abuse_control_test(&cfg, &narrow_policy, &store, None, None).await;
    assert!(
        matches!(err_scope, Err(AceError::PolicyDenied(_))),
        "expected out-of-scope target to be denied fail-closed, got: {err_scope:?}"
    );
    assert_eq!(server.connection_count(), 0);
    assert_eq!(server.request_count(), 0);
    assert!(store.list_traffic(10)?.is_empty());

    server.shutdown();
    Ok(())
}

#[tokio::test]
async fn ace_over_budget_and_invalid_configs_rejected_upfront_with_zero_wire_connections()
-> TestResult {
    let server = LoopbackServer::start(|_| (StatusCode::OK, "should never be reached")).await?;
    let policy = ScopePolicy::new(vec![server.addr.to_string()], vec![], true);
    let store = WorkspaceStore::open_in_memory()?;

    // 1. max_requests = MAX_ACE_REQUESTS + 1
    let mut over_budget = AceConfig::new(
        AceScenarioKind::BusinessLogicReplay,
        format!("{}/api/redeem", server.base_url()),
    );
    over_budget.max_requests = MAX_ACE_REQUESTS + 1;
    let err_over = run_abuse_control_test(&over_budget, &policy, &store, None, None).await;
    assert!(
        matches!(err_over, Err(AceError::InvalidConfig(_))),
        "expected MAX_ACE_REQUESTS + 1 to fail validation upfront, got: {err_over:?}"
    );

    // 2. max_requests = 0
    let mut zero_budget = AceConfig::new(
        AceScenarioKind::RateLimit,
        format!("{}/api/redeem", server.base_url()),
    );
    zero_budget.max_requests = 0;
    assert!(matches!(
        run_abuse_control_test(&zero_budget, &policy, &store, None, None).await,
        Err(AceError::InvalidConfig(_))
    ));

    // 3. min_delay_ms > MAX_ACE_DELAY_MS
    let mut excessive_delay = AceConfig::new(
        AceScenarioKind::RateLimit,
        format!("{}/api/redeem", server.base_url()),
    );
    excessive_delay.min_delay_ms = MAX_ACE_DELAY_MS + 1;
    assert!(matches!(
        run_abuse_control_test(&excessive_delay, &policy, &store, None, None).await,
        Err(AceError::InvalidConfig(_))
    ));

    // 4. Unsupported non-http/https scheme
    let bad_scheme = AceConfig::new(AceScenarioKind::AntiScraping, "file:///etc/passwd");
    assert!(matches!(
        run_abuse_control_test(&bad_scheme, &policy, &store, None, None).await,
        Err(AceError::InvalidConfig(_))
    ));

    assert_eq!(server.connection_count(), 0);
    assert_eq!(server.request_count(), 0);
    assert!(store.list_traffic(10)?.is_empty());

    server.shutdown();
    Ok(())
}

#[tokio::test]
async fn ace_credential_lockout_detects_body_marker_without_leaking_credentials() -> TestResult {
    let server = LoopbackServer::start(|count| {
        if count < 3 {
            (StatusCode::UNAUTHORIZED, "Invalid username or password")
        } else {
            (
                StatusCode::OK,
                "Account locked due to repeated failed attempts",
            )
        }
    })
    .await?;

    let policy = ScopePolicy::new(vec![server.addr.to_string()], vec![], true);
    let pacer = EgressPacer::new(PaceConfig {
        requests_per_second: 100.0,
        burst: 100.0,
    });
    let store = WorkspaceStore::open_in_memory()?;

    let mut headers = HeaderList::new();
    headers.push("Content-Type", "application/json");
    headers.push("Cookie", "session=raw-cookie-secret-xyz");

    let cfg = AceConfig {
        target_url: format!("{}/auth/login", server.base_url()),
        method: "POST".to_string(),
        headers,
        body_template: Some(
            r#"{"user":"alice","password":"SuperSecretPassword!#{{seq}}"}"#.to_string(),
        ),
        scenario: AceScenarioKind::CredentialLockout,
        max_requests: 6,
        min_delay_ms: 1,
        block_statuses: vec![429, 423],
        block_body_markers: vec!["locked".to_string()],
        stop_on_first_block: true,
    };

    let report =
        run_abuse_control_test_with_pacer(&cfg, &policy, &pacer, &store, None, None).await?;

    assert!(report.control_effective);
    assert_eq!(report.requests_sent, 3);
    assert_eq!(report.blocked_count, 1);
    assert_eq!(report.first_block_index, Some(2));
    assert_eq!(report.first_block_status, Some(200));
    assert_eq!(
        report.probes[2].block_indicator.as_deref(),
        Some("body_marker:locked")
    );

    let report_json = serde_json::to_string(&report)?;
    assert!(!report_json.contains("SuperSecretPassword"));
    assert!(!report_json.contains("raw-cookie-secret-xyz"));

    server.shutdown();
    Ok(())
}
