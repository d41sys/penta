use domain::HeaderList;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

use bytes::Bytes;
use http_body_util::Full;
use hyper::server::conn::http1;
use hyper::service::service_fn;
use hyper::{Request, Response, StatusCode};
use hyper_util::rt::TokioIo;
use policy::ScopePolicy;
use proxy::active::{InsertionKind, InsertionPoint};
use proxy::scan_report::UntestedReason;
use proxy::{
    AuditConfigError, AuditExecutionConfig, AuditRoute, AuditStrategy, AuthMacroRefreshEngine,
    AuthMacroStep, FrequentInsertionPointTracker, MAX_AUDIT_CONSECUTIVE_TIMEOUTS_PER_HOST,
    MAX_AUDIT_FREQUENT_PARAM_OCCURRENCES, MAX_AUDIT_INSERTION_POINTS_PER_REQUEST,
    MAX_AUDIT_PAYLOADS_PER_POINT, MAX_AUTH_MACRO_STEPS, MAX_REFRESH_RETRIES, MAX_TRACKED_KEYS,
    PayloadRelocationRule, PayloadRelocationTarget, RelocatableRequest, SessionJarStore,
    TokenExtractor, apply_payload_relocation,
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

    let unbounded = AuditExecutionConfig {
        strategy: AuditStrategy::Thorough,
        max_insertion_points_per_request: usize::MAX,
        max_payloads_per_point: usize::MAX,
        max_consecutive_timeouts_per_host: usize::MAX,
        max_frequent_param_occurrences: usize::MAX,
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

    let zeroed = AuditExecutionConfig {
        strategy: AuditStrategy::Fast,
        max_insertion_points_per_request: 0,
        max_payloads_per_point: 0,
        max_consecutive_timeouts_per_host: 0,
        max_frequent_param_occurrences: 0,
    }
    .clamped();
    assert_eq!(zeroed.max_insertion_points_per_request, 1);
    assert_eq!(zeroed.max_payloads_per_point, 1);
    assert_eq!(zeroed.max_consecutive_timeouts_per_host, 1);
    assert_eq!(zeroed.max_frequent_param_occurrences, 1);
}

fn point(kind: InsertionKind, name: &str) -> InsertionPoint {
    InsertionPoint {
        kind,
        name: name.to_string(),
        base_value: String::new(),
        position: 0,
    }
}

#[test]
fn the_tracker_counts_an_input_per_route_and_a_header_or_cookie_per_origin() -> TestResult {
    let route = |method: &str, url: &str| -> Result<AuditRoute, Box<dyn std::error::Error>> {
        Ok(AuditRoute::new(method, &url::Url::parse(url)?))
    };
    let mut tracker = FrequentInsertionPointTracker::new(2);
    let id = point(InsertionKind::Query, "id");
    let first = route("GET", "https://app.example.test/orders/1")?;
    let second = route("get", "https://app.example.test/orders/2")?;

    // Numbered paths are one route.
    assert_eq!(tracker.skip(&first, &id), None);
    assert_eq!(tracker.skip(&second, &id), None);
    assert_eq!(tracker.skip(&first, &id), Some(UntestedReason::Repeated));

    // Another method, path, kind, name or origin is another input.
    for (method, url, kind, name) in [
        (
            "POST",
            "https://app.example.test/orders/1",
            InsertionKind::Query,
            "id",
        ),
        (
            "GET",
            "https://app.example.test/users/1",
            InsertionKind::Query,
            "id",
        ),
        (
            "GET",
            "https://app.example.test/orders/1",
            InsertionKind::Form,
            "id",
        ),
        (
            "GET",
            "https://app.example.test/orders/1",
            InsertionKind::Query,
            "page",
        ),
        (
            "GET",
            "https://other.example.test/orders/1",
            InsertionKind::Query,
            "id",
        ),
    ] {
        assert_eq!(tracker.skip(&route(method, url)?, &point(kind, name)), None);
    }

    // A cookie or header is the same input on every route of an origin.
    let sid = point(InsertionKind::Cookie, "sid");
    for path in ["a", "b"] {
        let on = route("GET", &format!("https://app.example.test/{path}"))?;
        assert_eq!(tracker.skip(&on, &sid), None);
    }
    let third = route("POST", "https://app.example.test/c")?;
    assert_eq!(tracker.skip(&third, &sid), Some(UntestedReason::Repeated));

    // Anti-CSRF and analytics names are left out at once, whatever carries them.
    for (kind, name) in [
        (InsertionKind::Form, "csrf_token"),
        (InsertionKind::Query, "UTM_SOURCE"),
        (InsertionKind::Json, "/form/__RequestVerificationToken"),
        (InsertionKind::Cookie, "_ga"),
    ] {
        assert_eq!(
            tracker.skip(&third, &point(kind, name)),
            Some(UntestedReason::RarelyUseful),
            "{name}"
        );
    }

    // Past the keys it can hold, an input is tested rather than lost.
    let mut full = FrequentInsertionPointTracker::new(1);
    for idx in 0..MAX_TRACKED_KEYS {
        full.skip(&first, &point(InsertionKind::Query, &format!("p{idx}")));
    }
    for _ in 0..2 {
        assert_eq!(
            full.skip(&first, &point(InsertionKind::Query, "late")),
            None
        );
    }
    Ok(())
}

#[test]
fn payload_relocation_handles_query_form_json_header_and_blocks_crlf_and_hop_by_hop() -> TestResult
{
    let mut req = RelocatableRequest {
        method: "POST".to_string(),
        url: "https://target.example.test/search?keep=1&q=baseline".to_string(),
        headers: HeaderList::new(),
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
        req.headers.get("Content-Type"),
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
    assert_eq!(req.headers.get("Content-Type"), Some("application/json"));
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
    req.headers.push("x-audit-probe", "stale");
    let header_rule =
        PayloadRelocationRule::to(PayloadRelocationTarget::Header("X-Audit-Probe".to_string()));
    apply_payload_relocation(&mut req, &header_rule, "probe-123")?;
    assert_eq!(req.headers.get("X-Audit-Probe"), Some("probe-123"));
    assert_eq!(req.headers.get_all("x-audit-probe").count(), 1);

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
        .run_macro(
            &macro_steps,
            &direct_jar,
            &scope,
            &proxy::Upstream::direct(),
            3_000,
        )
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
    let mut stale_headers = HeaderList::new();
    stale_headers.push(
        "Authorization".to_string(),
        "Bearer expired-tok".to_string(),
    );
    stale_headers.push("Cookie".to_string(), "sid=expired".to_string());

    let target_req = RelocatableRequest {
        method: "GET".to_string(),
        url: format!("http://{addr}/api/secret"),
        headers: stale_headers,
        body: Vec::new(),
    };

    let resp = engine
        .execute_with_auth_refresh(
            &target_req,
            &macro_steps,
            &jar,
            &scope,
            &proxy::Upstream::direct(),
            3_000,
        )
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
        headers: HeaderList::new(),
        body: Vec::new(),
    };
    let resp = engine
        .execute_with_auth_refresh(
            &req,
            &steps,
            &jar,
            &scope,
            &proxy::Upstream::direct(),
            3_000,
        )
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
    let err = engine
        .run_macro(&too_many, &jar, &scope, &proxy::Upstream::direct(), 3_000)
        .await;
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
        headers: HeaderList::new(),
        body: Vec::new(),
    };

    let resp = engine
        .execute_with_auth_refresh(
            &req,
            &macro_steps,
            &jar,
            &scope,
            &proxy::Upstream::direct(),
            3_000,
        )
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
        headers: HeaderList::new(),
        body: Vec::new(),
    };

    let err = engine
        .execute_with_auth_refresh(
            &req,
            &macro_steps,
            &jar,
            &scope,
            &proxy::Upstream::direct(),
            3_000,
        )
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
        .run_macro(
            &metadata_step,
            &jar,
            &scoped_policy,
            &proxy::Upstream::direct(),
            2_000,
        )
        .await;
    assert!(
        matches!(err_scope, Err(AuditConfigError::ScopeDenied { .. })),
        "expected ScopeDenied for out-of-scope metadata URL, got {err_scope:?}"
    );

    // Even if explicitly listed in allow_hosts, PinnedResolver blocks link-local metadata IP fail-closed.
    let permissive_scope = ScopePolicy::new(vec!["169.254.169.254".to_string()], vec![], true);
    let err_pin = engine
        .run_macro(
            &metadata_step,
            &jar,
            &permissive_scope,
            &proxy::Upstream::direct(),
            2_000,
        )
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
    let oversized_len = proxy::MAX_AUTH_MACRO_RESPONSE_BYTES + 64 * 1024;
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
        headers: HeaderList::new(),
        body: Vec::new(),
    };
    let big_resp = engine
        .execute_with_auth_refresh(
            &big_req,
            &[],
            &jar,
            &scope,
            &proxy::Upstream::direct(),
            3_000,
        )
        .await?;
    assert_eq!(big_resp.status, 200);
    assert_eq!(big_resp.body.len(), proxy::MAX_AUTH_MACRO_RESPONSE_BYTES);

    // 2. 302 redirect to metadata is NOT followed (returns 302 directly).
    let redir_req = RelocatableRequest {
        method: "GET".to_string(),
        url: format!("http://{addr}/redirect"),
        headers: HeaderList::new(),
        body: Vec::new(),
    };
    let redir_resp = engine
        .execute_with_auth_refresh(
            &redir_req,
            &[],
            &jar,
            &scope,
            &proxy::Upstream::direct(),
            3_000,
        )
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
    let crlf_err = engine
        .run_macro(&crlf_step, &jar, &scope, &proxy::Upstream::direct(), 3_000)
        .await;
    assert_eq!(crlf_err, Err(AuditConfigError::ForbiddenControlChars));

    let _ = shutdown_tx.send(());
    Ok(())
}
