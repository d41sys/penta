use std::collections::BTreeMap;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

use bytes::Bytes;
use http_body_util::Full;
use hyper::server::conn::http1;
use hyper::service::service_fn;
use hyper::{Request, Response, StatusCode};
use hyper_util::rt::TokioIo;
use penta_policy::ScopePolicy;
use penta_proxy::{
    AuditConfigError, AuditExecutionConfig, AuditStrategy, AuthMacroRefreshEngine, AuthMacroStep,
    FrequentInsertionPointTracker, IssueNoiseReducer, MAX_AUDIT_ALERTS_PER_RULE_PER_ORIGIN,
    MAX_AUDIT_CONSECUTIVE_TIMEOUTS_PER_HOST, MAX_AUDIT_FREQUENT_PARAM_OCCURRENCES,
    MAX_AUDIT_INSERTION_POINTS_PER_REQUEST, MAX_AUDIT_PAYLOADS_PER_POINT, MAX_AUTH_MACRO_STEPS,
    MAX_NOISE_BUCKETS, MAX_REFRESH_RETRIES, MAX_TRACKED_KEYS, NoiseDecision, PayloadRelocationRule,
    PayloadRelocationTarget, RelocatableRequest, SessionJarStore, TokenExtractor,
    apply_payload_relocation,
};
use tokio::net::TcpListener;
use tokio::sync::oneshot;

type TestResult = Result<(), Box<dyn std::error::Error>>;

async fn spawn_http_server<F>(
    handler: F,
) -> Result<(std::net::SocketAddr, oneshot::Sender<()>), std::io::Error>
where
    F: Fn(Request<hyper::body::Incoming>) -> Response<Full<Bytes>> + Send + Sync + 'static,
{
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let addr = listener.local_addr()?;
    let handler = Arc::new(handler);
    let (shutdown_tx, mut shutdown_rx) = oneshot::channel();

    tokio::spawn(async move {
        loop {
            tokio::select! {
                _ = &mut shutdown_rx => break,
                accepted = listener.accept() => {
                    let Ok((stream, _)) = accepted else { break; };
                    let handler = Arc::clone(&handler);
                    tokio::spawn(async move {
                        let io = TokioIo::new(stream);
                        let svc = service_fn(move |req| {
                            let handler = Arc::clone(&handler);
                            async move { Ok::<_, hyper::Error>(handler(req)) }
                        });
                        let _ = http1::Builder::new().serve_connection(io, svc).await;
                    });
                }
            }
        }
    });

    Ok((addr, shutdown_tx))
}

fn json_response(status: StatusCode, body: impl Into<Bytes>) -> Response<Full<Bytes>> {
    Response::builder()
        .status(status)
        .header("Content-Type", "application/json")
        .body(Full::new(body.into()))
        .unwrap_or_else(|_| Response::new(Full::new(Bytes::new())))
}

#[test]
fn audit_strategy_configs_have_bounded_monotonic_defaults() {
    let fast = AuditExecutionConfig::for_strategy(AuditStrategy::Fast);
    let balanced = AuditExecutionConfig::for_strategy(AuditStrategy::Balanced);
    let thorough = AuditExecutionConfig::for_strategy(AuditStrategy::Thorough);

    assert_eq!(AuditExecutionConfig::default(), balanced);
    assert_eq!(fast.strategy, AuditStrategy::Fast);
    assert_eq!(balanced.strategy, AuditStrategy::Balanced);
    assert_eq!(thorough.strategy, AuditStrategy::Thorough);

    assert!(fast.max_insertion_points_per_request < balanced.max_insertion_points_per_request);
    assert!(balanced.max_insertion_points_per_request < thorough.max_insertion_points_per_request);
    assert!(fast.max_payloads_per_point < balanced.max_payloads_per_point);
    assert!(balanced.max_payloads_per_point < thorough.max_payloads_per_point);
    assert!(fast.max_consecutive_timeouts_per_host < balanced.max_consecutive_timeouts_per_host);
    assert!(
        balanced.max_consecutive_timeouts_per_host < thorough.max_consecutive_timeouts_per_host
    );
    assert!(fast.max_frequent_param_occurrences < balanced.max_frequent_param_occurrences);
    assert!(balanced.max_frequent_param_occurrences < thorough.max_frequent_param_occurrences);
    assert!(fast.max_alerts_per_rule_per_origin < balanced.max_alerts_per_rule_per_origin);
    assert!(balanced.max_alerts_per_rule_per_origin < thorough.max_alerts_per_rule_per_origin);
    assert!(fast.noise_reduction_enabled);
    assert!(balanced.noise_reduction_enabled);
    assert!(thorough.noise_reduction_enabled);

    let unbounded = AuditExecutionConfig {
        strategy: AuditStrategy::Thorough,
        max_insertion_points_per_request: usize::MAX,
        max_payloads_per_point: usize::MAX,
        max_consecutive_timeouts_per_host: usize::MAX,
        max_frequent_param_occurrences: usize::MAX,
        max_alerts_per_rule_per_origin: usize::MAX,
        noise_reduction_enabled: false,
    };
    let clamped = unbounded.clamped();
    assert_eq!(
        clamped.max_insertion_points_per_request,
        MAX_AUDIT_INSERTION_POINTS_PER_REQUEST
    );
    assert_eq!(clamped.max_payloads_per_point, MAX_AUDIT_PAYLOADS_PER_POINT);
    assert_eq!(
        clamped.max_consecutive_timeouts_per_host,
        MAX_AUDIT_CONSECUTIVE_TIMEOUTS_PER_HOST
    );
    assert_eq!(
        clamped.max_frequent_param_occurrences,
        MAX_AUDIT_FREQUENT_PARAM_OCCURRENCES
    );
    assert_eq!(
        clamped.max_alerts_per_rule_per_origin,
        MAX_AUDIT_ALERTS_PER_RULE_PER_ORIGIN
    );
    assert!(!clamped.noise_reduction_enabled);

    let zeroed = AuditExecutionConfig {
        strategy: AuditStrategy::Fast,
        max_insertion_points_per_request: 0,
        max_payloads_per_point: 0,
        max_consecutive_timeouts_per_host: 0,
        max_frequent_param_occurrences: 0,
        max_alerts_per_rule_per_origin: 0,
        noise_reduction_enabled: true,
    }
    .clamped();
    assert_eq!(zeroed.max_insertion_points_per_request, 1);
    assert_eq!(zeroed.max_payloads_per_point, 1);
    assert_eq!(zeroed.max_consecutive_timeouts_per_host, 1);
    assert_eq!(zeroed.max_frequent_param_occurrences, 1);
    assert_eq!(zeroed.max_alerts_per_rule_per_origin, 1);
}

#[test]
fn frequent_insertion_point_tracker_caps_repeated_csrf_token_and_respects_bounds() {
    let mut tracker = FrequentInsertionPointTracker::new(2);

    // Same origin + parameter normalized across case and trailing slash.
    assert!(tracker.should_test("https://app.example.test/", "csrf_token"));
    assert!(tracker.should_test("HTTPS://APP.EXAMPLE.TEST", "CSRF_TOKEN"));
    assert!(!tracker.should_test("https://app.example.test", "Csrf_Token"));
    assert!(!tracker.should_test("https://app.example.test", "csrf_token"));
    assert_eq!(tracker.skipped_frequent_count(), 2);
    assert_eq!(
        tracker.seen_count("https://app.example.test", "csrf_token"),
        4
    );

    // Distinct origin starts its own counter.
    assert!(tracker.should_test("https://other.example.test", "csrf_token"));
    assert_eq!(tracker.skipped_frequent_count(), 2);

    // Common anti-CSRF/analytics defaults mode skips immediately when enabled.
    let mut common_filter = FrequentInsertionPointTracker::new(5).with_skip_common_defaults(true);
    assert!(!common_filter.should_test("https://app.example.test", "csrf_token"));
    assert!(!common_filter.should_test("https://app.example.test", "UTM_SOURCE"));
    assert!(!common_filter.should_test("https://app.example.test", "__RequestVerificationToken"));
    assert!(common_filter.should_test("https://app.example.test", "invoice_id"));
    assert_eq!(common_filter.skipped_frequent_count(), 3);

    // Memory bound strictly enforced at MAX_TRACKED_KEYS.
    let mut bounded = FrequentInsertionPointTracker::new(2);
    for idx in 0..(MAX_TRACKED_KEYS + 64) {
        assert!(bounded.should_test("https://large.example.test", &format!("p_{idx}")));
    }
    assert_eq!(bounded.tracked_key_count(), MAX_TRACKED_KEYS);
}

#[test]
fn payload_relocation_handles_query_form_json_header_and_blocks_crlf_and_hop_by_hop() -> TestResult
{
    let mut req = RelocatableRequest {
        method: "POST".to_string(),
        url: "https://target.example.test/search?keep=1&q=baseline".to_string(),
        headers: BTreeMap::new(),
        body: Vec::new(),
    };

    // 1. QueryParam with special characters percent-encoded safely.
    let query_rule =
        PayloadRelocationRule::to(PayloadRelocationTarget::QueryParam("q".to_string()));
    apply_payload_relocation(&mut req, &query_rule, "' OR 1=1&admin=true#frag")?;
    assert!(req.url.contains("keep=1"));
    assert!(!req.url.contains("&admin=true"));
    assert!(req.url.contains("q=%27+OR+1%3D1%26admin%3Dtrue%23frag"));

    // 2. Relocate QueryParam("q") -> FormField("q").
    let form_rule = PayloadRelocationRule::relocate(
        PayloadRelocationTarget::QueryParam("q".to_string()),
        PayloadRelocationTarget::FormField("q".to_string()),
    );
    apply_payload_relocation(&mut req, &form_rule, "a=1&b=2")?;
    assert_eq!(req.url, "https://target.example.test/search?keep=1");
    assert_eq!(
        req.headers.get("Content-Type").map(String::as_str),
        Some("application/x-www-form-urlencoded")
    );
    assert_eq!(std::str::from_utf8(&req.body)?, "q=a%3D1%26b%3D2");

    // 3. Relocate FormField("q") -> JsonField("q") and add nested pointer field.
    req.body = b"q=old&page=2".to_vec();
    let json_rule = PayloadRelocationRule::relocate(
        PayloadRelocationTarget::FormField("q".to_string()),
        PayloadRelocationTarget::JsonField("q".to_string()),
    );
    apply_payload_relocation(&mut req, &json_rule, "<script>alert(1)</script>")?;
    assert_eq!(
        req.headers.get("Content-Type").map(String::as_str),
        Some("application/json")
    );
    let parsed: serde_json::Value = serde_json::from_slice(&req.body)?;
    assert_eq!(parsed["q"], "<script>alert(1)</script>");
    assert_eq!(parsed["page"], "2");

    let nested_json_rule = PayloadRelocationRule::to(PayloadRelocationTarget::JsonField(
        "/filter/term".to_string(),
    ));
    apply_payload_relocation(&mut req, &nested_json_rule, "nested-val")?;
    let parsed_nested: serde_json::Value = serde_json::from_slice(&req.body)?;
    assert_eq!(parsed_nested["filter"]["term"], "nested-val");

    // 4. Custom header relocation (case-insensitive replacement).
    req.headers
        .insert("x-audit-probe".to_string(), "stale".to_string());
    let header_rule =
        PayloadRelocationRule::to(PayloadRelocationTarget::Header("X-Audit-Probe".to_string()));
    apply_payload_relocation(&mut req, &header_rule, "probe-123")?;
    assert_eq!(
        req.headers.get("X-Audit-Probe").map(String::as_str),
        Some("probe-123")
    );
    assert!(!req.headers.contains_key("x-audit-probe"));

    // 5. Reject CR/LF/NUL payloads across all surfaces.
    for bad_payload in [
        "val\r\nX-Injected: 1",
        "val\nInjected",
        "val\rInjected",
        "val\0nul",
    ] {
        let err = apply_payload_relocation(&mut req, &header_rule, bad_payload);
        assert_eq!(err, Err(AuditConfigError::ForbiddenControlChars));
        let err_q = apply_payload_relocation(&mut req, &query_rule, bad_payload);
        assert_eq!(err_q, Err(AuditConfigError::ForbiddenControlChars));
    }

    // 6. Reject invalid RFC 9110 header names.
    for bad_name in ["", "Bad Header", "X-Test:Evil", "X-Test\r\nEvil", "X/Slash"] {
        let bad_rule =
            PayloadRelocationRule::to(PayloadRelocationTarget::Header(bad_name.to_string()));
        let err = apply_payload_relocation(&mut req, &bad_rule, "ok");
        assert!(
            matches!(err, Err(AuditConfigError::InvalidHeaderName(_))),
            "expected InvalidHeaderName for '{bad_name}', got {err:?}"
        );
    }

    // 7. Reject all hop-by-hop and framing headers (case-insensitive).
    for forbidden in [
        "host",
        "Host",
        "content-length",
        "Content-Length",
        "transfer-encoding",
        "Transfer-Encoding",
        "connection",
        "upgrade",
        "keep-alive",
        "proxy-connection",
        "te",
        "trailer",
    ] {
        let bad_rule =
            PayloadRelocationRule::to(PayloadRelocationTarget::Header(forbidden.to_string()));
        let err = apply_payload_relocation(&mut req, &bad_rule, "value");
        assert!(
            matches!(err, Err(AuditConfigError::ForbiddenHeader(_))),
            "expected ForbiddenHeader for '{forbidden}', got {err:?}"
        );
    }

    Ok(())
}

#[test]
fn issue_noise_reducer_suppresses_after_cap_and_summarizes_deterministically() {
    let mut reducer = IssueNoiseReducer::new(2);

    assert_eq!(
        reducer.record_alert("https://app.example.test/", "SQLI-001"),
        NoiseDecision::Emit
    );
    assert_eq!(
        reducer.record_alert("HTTPS://app.example.test", "sqli-001"),
        NoiseDecision::Emit
    );
    assert_eq!(
        reducer.record_alert("https://app.example.test", "sqli-001"),
        NoiseDecision::Suppress {
            suppressed_total: 1
        }
    );
    assert_eq!(
        reducer.record_alert("https://app.example.test", "sqli-001"),
        NoiseDecision::Suppress {
            suppressed_total: 2
        }
    );

    // Different rule or different origin emits independently.
    assert_eq!(
        reducer.record_alert("https://app.example.test", "xss-002"),
        NoiseDecision::Emit
    );
    assert_eq!(
        reducer.record_alert("https://api.example.test", "sqli-001"),
        NoiseDecision::Emit
    );

    assert_eq!(reducer.total_suppressed(), 2);
    let summary = reducer.suppressed_summary();
    assert_eq!(summary.len(), 1);
    assert_eq!(summary[0].origin, "https://app.example.test");
    assert_eq!(summary[0].rule_id, "sqli-001");
    assert_eq!(summary[0].emitted_count, 2);
    assert_eq!(summary[0].suppressed_count, 2);

    // Disabled noise reducer emits everything.
    let mut disabled = IssueNoiseReducer::new(1).with_enabled(false);
    assert_eq!(
        disabled.record_alert("https://app.example.test", "r1"),
        NoiseDecision::Emit
    );
    assert_eq!(
        disabled.record_alert("https://app.example.test", "r1"),
        NoiseDecision::Emit
    );
    assert_eq!(disabled.total_suppressed(), 0);

    // Bounded bucket map enforces MAX_NOISE_BUCKETS.
    let mut bounded = IssueNoiseReducer::new(1);
    for idx in 0..(MAX_NOISE_BUCKETS + 32) {
        assert_eq!(
            bounded.record_alert("https://app.example.test", &format!("rule-{idx}")),
            NoiseDecision::Emit
        );
    }
    assert_eq!(bounded.bucket_count(), MAX_NOISE_BUCKETS);
}

#[tokio::test]
async fn auth_macro_refreshes_on_401_injects_cookie_and_bearer_and_masks_debug() -> TestResult {
    let secret_hits = Arc::new(AtomicUsize::new(0));
    let login_hits = Arc::new(AtomicUsize::new(0));
    let secret_hits_srv = Arc::clone(&secret_hits);
    let login_hits_srv = Arc::clone(&login_hits);

    let (addr, shutdown_tx) = spawn_http_server(move |req| {
        let path = req.uri().path().to_string();
        match path.as_str() {
            "/api/secret" => {
                secret_hits_srv.fetch_add(1, Ordering::SeqCst);
                let auth_ok = req
                    .headers()
                    .get("authorization")
                    .and_then(|v| v.to_str().ok())
                    .is_some_and(|v| v == "Bearer fresh-tok-42");
                let cookie_ok = req
                    .headers()
                    .get("cookie")
                    .and_then(|v| v.to_str().ok())
                    .is_some_and(|v| v.split(';').any(|p| p.trim() == "sid=s99"));
                if auth_ok && cookie_ok {
                    json_response(StatusCode::OK, r#"{"secret":"authorized-data"}"#)
                } else {
                    json_response(StatusCode::UNAUTHORIZED, r#"{"error":"expired"}"#)
                }
            }
            "/auth/login" => {
                login_hits_srv.fetch_add(1, Ordering::SeqCst);
                Response::builder()
                    .status(StatusCode::OK)
                    .header("Content-Type", "application/json")
                    .header("Set-Cookie", "sid=s99; Path=/; HttpOnly")
                    .body(Full::new(Bytes::from_static(
                        br#"{"access_token":"fresh-tok-42"}"#,
                    )))
                    .unwrap_or_else(|_| Response::new(Full::new(Bytes::new())))
            }
            _ => json_response(StatusCode::NOT_FOUND, r#"{"error":"not_found"}"#),
        }
    })
    .await?;

    let scope = ScopePolicy::new(vec![addr.ip().to_string()], vec![], true);
    let engine = AuthMacroRefreshEngine::new()?;
    let jar = SessionJarStore::new();

    let macro_steps = vec![AuthMacroStep {
        method: "POST".to_string(),
        url: format!("http://{addr}/auth/login"),
        headers: vec![("Content-Type".to_string(), "application/json".to_string())],
        body: br#"{"user":"alice","pass":"secret"}"#.to_vec(),
        extractor: TokenExtractor::JsonPointer {
            pointer: "/access_token".to_string(),
            header_name: "Authorization".to_string(),
            value_prefix: "Bearer ".to_string(),
        },
    }];

    // Verify Debug masking on AuthMacroStep and RefreshedAuthMaterial directly.
    let direct_jar = SessionJarStore::new();
    let material = engine
        .run_macro(&macro_steps, &direct_jar, &scope, 3_000)
        .await?;
    assert_eq!(material.cookies_ingested, 1);
    assert_eq!(material.steps_executed, 1);
    let debug_material = format!("{material:?}");
    assert!(debug_material.contains("[REDACTED]"));
    assert!(!debug_material.contains("fresh-tok-42"));
    let debug_step = format!("{:?}", macro_steps[0]);
    assert!(!debug_step.contains("secret"));

    // Reset login counter before testing full 401 -> macro -> retry flow.
    login_hits.store(0, Ordering::SeqCst);
    let mut stale_headers = BTreeMap::new();
    stale_headers.insert(
        "Authorization".to_string(),
        "Bearer expired-tok".to_string(),
    );
    stale_headers.insert("Cookie".to_string(), "sid=expired".to_string());

    let target_req = RelocatableRequest {
        method: "GET".to_string(),
        url: format!("http://{addr}/api/secret"),
        headers: stale_headers,
        body: Vec::new(),
    };

    let resp = engine
        .execute_with_auth_refresh(&target_req, &macro_steps, &jar, &scope, 3_000)
        .await?;

    assert_eq!(resp.status, 200);
    assert!(resp.refreshed);
    assert_eq!(resp.refresh_attempts, 1);
    assert_eq!(MAX_REFRESH_RETRIES, 1);
    assert_eq!(
        std::str::from_utf8(&resp.body)?,
        r#"{"secret":"authorized-data"}"#
    );
    assert_eq!(secret_hits.load(Ordering::SeqCst), 2);
    assert_eq!(login_hits.load(Ordering::SeqCst), 1);

    let _ = shutdown_tx.send(());
    Ok(())
}

#[tokio::test]
async fn auth_macro_prefix_suffix_and_multistep_cookie_flow_works() -> TestResult {
    let (addr, shutdown_tx) = spawn_http_server(move |req| match req.uri().path() {
        "/csrf" => Response::builder()
            .status(StatusCode::OK)
            .header("Content-Type", "text/html")
            .header("Set-Cookie", "pre_sid=p1; Path=/")
            .body(Full::new(Bytes::from_static(
                br#"<html><meta name="csrf" content="csrf-999"></html>"#,
            )))
            .unwrap_or_else(|_| Response::new(Full::new(Bytes::new()))),
        "/login" => {
            let has_csrf = req
                .headers()
                .get("x-csrf-token")
                .and_then(|v| v.to_str().ok())
                .is_some_and(|v| v == "csrf-999");
            let has_pre_cookie = req
                .headers()
                .get("cookie")
                .and_then(|v| v.to_str().ok())
                .is_some_and(|v| v.contains("pre_sid=p1"));
            if has_csrf && has_pre_cookie {
                Response::builder()
                    .status(StatusCode::OK)
                    .header("Set-Cookie", "auth_sid=ok77; Path=/")
                    .body(Full::new(Bytes::from_static(b"logged in")))
                    .unwrap_or_else(|_| Response::new(Full::new(Bytes::new())))
            } else {
                json_response(StatusCode::FORBIDDEN, r#"{"error":"missing_csrf"}"#)
            }
        }
        "/protected" => {
            let ok = req
                .headers()
                .get("cookie")
                .and_then(|v| v.to_str().ok())
                .is_some_and(|v| v.contains("auth_sid=ok77"));
            if ok {
                json_response(StatusCode::OK, r#"{"ok":true}"#)
            } else {
                json_response(StatusCode::FORBIDDEN, r#"{"error":"forbidden"}"#)
            }
        }
        _ => json_response(StatusCode::NOT_FOUND, "{}"),
    })
    .await?;

    let scope = ScopePolicy::new(vec![addr.ip().to_string()], vec![], true);
    let engine = AuthMacroRefreshEngine::new()?;
    let jar = SessionJarStore::new();

    let steps = vec![
        AuthMacroStep {
            method: "GET".to_string(),
            url: format!("http://{addr}/csrf"),
            headers: Vec::new(),
            body: Vec::new(),
            extractor: TokenExtractor::PrefixSuffix {
                prefix: r#"name="csrf" content=""#.to_string(),
                suffix: r#"">"#.to_string(),
                header_name: "X-CSRF-Token".to_string(),
                value_prefix: String::new(),
            },
        },
        AuthMacroStep {
            method: "POST".to_string(),
            url: format!("http://{addr}/login"),
            headers: Vec::new(),
            body: Vec::new(),
            extractor: TokenExtractor::SetCookieOnly,
        },
    ];

    let req = RelocatableRequest {
        method: "GET".to_string(),
        url: format!("http://{addr}/protected"),
        headers: BTreeMap::new(),
        body: Vec::new(),
    };
    let resp = engine
        .execute_with_auth_refresh(&req, &steps, &jar, &scope, 3_000)
        .await?;
    assert_eq!(resp.status, 200);
    assert!(resp.refreshed);
    assert_eq!(resp.refresh_attempts, 1);

    // Reject macros exceeding MAX_AUTH_MACRO_STEPS.
    let too_many: Vec<AuthMacroStep> = (0..=MAX_AUTH_MACRO_STEPS)
        .map(|_| AuthMacroStep {
            method: "GET".to_string(),
            url: format!("http://{addr}/csrf"),
            headers: Vec::new(),
            body: Vec::new(),
            extractor: TokenExtractor::SetCookieOnly,
        })
        .collect();
    let err = engine.run_macro(&too_many, &jar, &scope, 3_000).await;
    assert_eq!(
        err,
        Err(AuditConfigError::TooManyMacroSteps {
            count: MAX_AUTH_MACRO_STEPS + 1,
            max: MAX_AUTH_MACRO_STEPS,
        })
    );

    let _ = shutdown_tx.send(());
    Ok(())
}

#[tokio::test]
async fn auth_macro_always_401_server_stops_after_single_refresh_attempt() -> TestResult {
    let secret_hits = Arc::new(AtomicUsize::new(0));
    let login_hits = Arc::new(AtomicUsize::new(0));
    let secret_hits_srv = Arc::clone(&secret_hits);
    let login_hits_srv = Arc::clone(&login_hits);

    let (addr, shutdown_tx) = spawn_http_server(move |req| match req.uri().path() {
        "/api/secret" => {
            secret_hits_srv.fetch_add(1, Ordering::SeqCst);
            json_response(StatusCode::UNAUTHORIZED, r#"{"error":"always_401"}"#)
        }
        "/auth/login" => {
            login_hits_srv.fetch_add(1, Ordering::SeqCst);
            Response::builder()
                .status(StatusCode::OK)
                .header("Content-Type", "application/json")
                .header("Set-Cookie", "sid=s99; Path=/")
                .body(Full::new(Bytes::from_static(
                    br#"{"access_token":"still-rejected"}"#,
                )))
                .unwrap_or_else(|_| Response::new(Full::new(Bytes::new())))
        }
        _ => json_response(StatusCode::NOT_FOUND, "{}"),
    })
    .await?;

    let scope = ScopePolicy::new(vec![addr.ip().to_string()], vec![], true);
    let engine = AuthMacroRefreshEngine::new()?;
    let jar = SessionJarStore::new();

    let macro_steps = vec![AuthMacroStep {
        method: "POST".to_string(),
        url: format!("http://{addr}/auth/login"),
        headers: Vec::new(),
        body: Vec::new(),
        extractor: TokenExtractor::JsonPointer {
            pointer: "/access_token".to_string(),
            header_name: "Authorization".to_string(),
            value_prefix: "Bearer ".to_string(),
        },
    }];

    let req = RelocatableRequest {
        method: "GET".to_string(),
        url: format!("http://{addr}/api/secret"),
        headers: BTreeMap::new(),
        body: Vec::new(),
    };

    let resp = engine
        .execute_with_auth_refresh(&req, &macro_steps, &jar, &scope, 3_000)
        .await?;

    assert_eq!(resp.status, 401);
    assert!(resp.refreshed);
    assert_eq!(resp.refresh_attempts, 1);
    assert_eq!(secret_hits.load(Ordering::SeqCst), 2);
    assert_eq!(login_hits.load(Ordering::SeqCst), 1);

    let _ = shutdown_tx.send(());
    Ok(())
}

#[tokio::test]
async fn auth_macro_passive_only_lock_blocks_post_login_before_dialing() -> TestResult {
    let login_hits = Arc::new(AtomicUsize::new(0));
    let login_hits_srv = Arc::clone(&login_hits);

    let (addr, shutdown_tx) = spawn_http_server(move |req| match req.uri().path() {
        "/api/secret" => json_response(StatusCode::UNAUTHORIZED, r#"{"error":"login_required"}"#),
        "/auth/login" => {
            login_hits_srv.fetch_add(1, Ordering::SeqCst);
            json_response(StatusCode::OK, r#"{"access_token":"should-never-dial"}"#)
        }
        _ => json_response(StatusCode::NOT_FOUND, "{}"),
    })
    .await?;

    let scope =
        ScopePolicy::new(vec![addr.ip().to_string()], vec![], true).with_passive_only_lock(true);
    let engine = AuthMacroRefreshEngine::new()?;
    let jar = SessionJarStore::new();

    let macro_steps = vec![AuthMacroStep {
        method: "POST".to_string(),
        url: format!("http://{addr}/auth/login"),
        headers: Vec::new(),
        body: br#"{"user":"alice"}"#.to_vec(),
        extractor: TokenExtractor::JsonPointer {
            pointer: "/access_token".to_string(),
            header_name: "Authorization".to_string(),
            value_prefix: "Bearer ".to_string(),
        },
    }];

    let req = RelocatableRequest {
        method: "GET".to_string(),
        url: format!("http://{addr}/api/secret"),
        headers: BTreeMap::new(),
        body: Vec::new(),
    };

    let err = engine
        .execute_with_auth_refresh(&req, &macro_steps, &jar, &scope, 3_000)
        .await;
    assert!(
        matches!(err, Err(AuditConfigError::ScopeDenied { .. })),
        "expected ScopeDenied under passive_only_lock, got {err:?}"
    );
    assert_eq!(login_hits.load(Ordering::SeqCst), 0);

    let _ = shutdown_tx.send(());
    Ok(())
}

#[tokio::test]
async fn auth_macro_blocks_cloud_metadata_ssrf_fail_closed() -> TestResult {
    let engine = AuthMacroRefreshEngine::new()?;
    let jar = SessionJarStore::new();
    let metadata_step = vec![AuthMacroStep {
        method: "GET".to_string(),
        url: "http://169.254.169.254/latest/meta-data".to_string(),
        headers: Vec::new(),
        body: Vec::new(),
        extractor: TokenExtractor::SetCookieOnly,
    }];

    // Blocked by ScopePolicy when metadata host is outside workspace scope.
    let scoped_policy = ScopePolicy::new(vec!["127.0.0.1".to_string()], vec![], true);
    let err_scope = engine
        .run_macro(&metadata_step, &jar, &scoped_policy, 2_000)
        .await;
    assert!(
        matches!(err_scope, Err(AuditConfigError::ScopeDenied { .. })),
        "expected ScopeDenied for out-of-scope metadata URL, got {err_scope:?}"
    );

    // Even if explicitly listed in allow_hosts, PinnedResolver blocks link-local metadata IP fail-closed.
    let permissive_scope = ScopePolicy::new(vec!["169.254.169.254".to_string()], vec![], true);
    let err_pin = engine
        .run_macro(&metadata_step, &jar, &permissive_scope, 2_000)
        .await;
    assert!(
        matches!(err_pin, Err(AuditConfigError::DnsPinFailed { .. })),
        "expected DnsPinFailed for link-local metadata IP, got {err_pin:?}"
    );

    Ok(())
}

#[tokio::test]
async fn auth_macro_caps_256kib_body_does_not_follow_redirects_and_rejects_crlf_tokens()
-> TestResult {
    let oversized_len = penta_proxy::MAX_AUTH_MACRO_RESPONSE_BYTES + 64 * 1024;
    let oversized_payload = vec![b'A'; oversized_len];
    let oversized_shared = Arc::new(oversized_payload);

    let (addr, shutdown_tx) = spawn_http_server(move |req| match req.uri().path() {
        "/big" => Response::builder()
            .status(StatusCode::OK)
            .header("Content-Type", "application/octet-stream")
            .body(Full::new(Bytes::from(oversized_shared.as_ref().clone())))
            .unwrap_or_else(|_| Response::new(Full::new(Bytes::new()))),
        "/redirect" => Response::builder()
            .status(StatusCode::FOUND)
            .header("Location", "http://169.254.169.254/latest/meta-data")
            .body(Full::new(Bytes::new()))
            .unwrap_or_else(|_| Response::new(Full::new(Bytes::new()))),
        "/crlf-token" => json_response(
            StatusCode::OK,
            r#"{"access_token":"bad\r\nX-Injected: evil"}"#,
        ),
        _ => json_response(StatusCode::NOT_FOUND, "{}"),
    })
    .await?;

    let scope = ScopePolicy::new(vec![addr.ip().to_string()], vec![], true);
    let engine = AuthMacroRefreshEngine::new()?;
    let jar = SessionJarStore::new();

    // 1. Response body is strictly capped at 256 KiB.
    let big_req = RelocatableRequest {
        method: "GET".to_string(),
        url: format!("http://{addr}/big"),
        headers: BTreeMap::new(),
        body: Vec::new(),
    };
    let big_resp = engine
        .execute_with_auth_refresh(&big_req, &[], &jar, &scope, 3_000)
        .await?;
    assert_eq!(big_resp.status, 200);
    assert_eq!(
        big_resp.body.len(),
        penta_proxy::MAX_AUTH_MACRO_RESPONSE_BYTES
    );

    // 2. 302 redirect to metadata is NOT followed (returns 302 directly).
    let redir_req = RelocatableRequest {
        method: "GET".to_string(),
        url: format!("http://{addr}/redirect"),
        headers: BTreeMap::new(),
        body: Vec::new(),
    };
    let redir_resp = engine
        .execute_with_auth_refresh(&redir_req, &[], &jar, &scope, 3_000)
        .await?;
    assert_eq!(redir_resp.status, 302);

    // 3. Token containing CRLF is rejected fail-closed.
    let crlf_step = vec![AuthMacroStep {
        method: "GET".to_string(),
        url: format!("http://{addr}/crlf-token"),
        headers: Vec::new(),
        body: Vec::new(),
        extractor: TokenExtractor::JsonPointer {
            pointer: "/access_token".to_string(),
            header_name: "Authorization".to_string(),
            value_prefix: "Bearer ".to_string(),
        },
    }];
    let crlf_err = engine.run_macro(&crlf_step, &jar, &scope, 3_000).await;
    assert_eq!(crlf_err, Err(AuditConfigError::ForbiddenControlChars));

    let _ = shutdown_tx.send(());
    Ok(())
}
