use domain::HeaderList;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::{Duration, Instant};

use bytes::Bytes;
use http_body_util::Full;
use hyper::server::conn::http1;
use hyper::service::service_fn;
use hyper::{Method, Request, Response, StatusCode};
use hyper_util::rt::TokioIo;
use policy::ScopePolicy;
use proxy::{
    API4_LARGE_RESPONSE_BYTES, ApiAuditError, ApiAuditSeverity, ApiExchange, ApiProbeConfig,
    DEFAULT_GRAPHQL_MAX_DOCUMENT_BYTES, GraphQlAuditLimits, MAX_API_AUDIT_BODY_BYTES,
    MAX_API_PROBE_RESPONSE_BYTES, OwaspApiCategory, UNTRUSTED_CORS_PROBE_ORIGIN,
    analyze_api_exchange_passive, analyze_graphql_document, run_api_active_probes,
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

fn headers(pairs: &[(&str, &str)]) -> HeaderList {
    pairs
        .iter()
        .map(|(k, v)| ((*k).to_string(), (*v).to_string()))
        .collect()
}

fn base_exchange(method: &str, url: &str) -> ApiExchange {
    ApiExchange {
        method: method.to_string(),
        url: url.to_string(),
        request_headers: HeaderList::new(),
        request_body: Vec::new(),
        response_status: 200,
        response_headers: HeaderList::new(),
        response_body: Vec::new(),
    }
}

// ============================================================================
// 1. Debug & Evidence Redaction Invariants
// ============================================================================

#[test]
fn api_exchange_debug_redacts_sensitive_headers_query_creds_and_bodies() {
    let exchange = ApiExchange {
        method: "POST".to_string(),
        url: "https://api.example.test/v2/login?access_token=top-secret-qs-token&lang=en"
            .to_string(),
        request_headers: headers(&[
            ("Authorization", "Bearer super-secret-bearer-token"),
            ("Cookie", "session=super-secret-cookie"),
            ("X-API-Key", "sk_live_secret_key"),
            ("Content-Type", "application/json"),
        ]),
        request_body: br#"{"password":"raw-body-password-123"}"#.to_vec(),
        response_status: 200,
        response_headers: headers(&[
            ("Set-Cookie", "sid=super-secret-set-cookie; HttpOnly"),
            ("X-Request-Id", "req-001"),
        ]),
        response_body: br#"{"passwordHash":"$2b$12$secret_bcrypt_hash"}"#.to_vec(),
    };

    let debug_str = format!("{exchange:?}");
    assert!(!debug_str.contains("super-secret-bearer-token"));
    assert!(!debug_str.contains("super-secret-cookie"));
    assert!(!debug_str.contains("sk_live_secret_key"));
    assert!(!debug_str.contains("super-secret-set-cookie"));
    assert!(!debug_str.contains("raw-body-password-123"));
    assert!(!debug_str.contains("secret_bcrypt_hash"));
    assert!(!debug_str.contains("top-secret-qs-token"));
    assert!(debug_str.contains("[REDACTED]"));
    assert!(debug_str.contains("application/json"));
    assert!(debug_str.contains("req-001"));
}

// ============================================================================
// 2. Passive OWASP API Top 10 (2023) Analyzer Tests
// ============================================================================

#[test]
fn passive_clean_exchange_produces_zero_findings() {
    let mut ex = base_exchange(
        "GET",
        "https://api.example.test/v2/users/550e8400-e29b-41d4-a716-446655440000",
    );
    ex.request_headers = headers(&[
        ("Authorization", "Bearer opaque-token"),
        ("Origin", "https://api.example.test"),
    ]);
    ex.response_headers = headers(&[
        ("Content-Type", "application/json"),
        ("X-RateLimit-Limit", "100"),
        ("Access-Control-Allow-Origin", "https://api.example.test"),
        ("Access-Control-Allow-Credentials", "true"),
    ]);
    ex.response_body = br#"{"id":"550e8400-e29b-41d4-a716-446655440000","name":"Alice"}"#.to_vec();

    let findings = analyze_api_exchange_passive(&ex);
    assert!(findings.is_empty(), "unexpected findings: {findings:?}");
}

#[test]
fn passive_detects_api1_bola_sequential_ids_in_path_and_query() {
    let cases = [
        ("GET", "https://api.example.test/api/v2/users/1042"),
        ("PATCH", "https://api.example.test/orders/55/invoice"),
        (
            "DELETE",
            "https://api.example.test/v2/profile?account_id=42",
        ),
        ("PUT", "https://api.example.test/v2/profile?orderId=7"),
    ];

    for (method, url) in cases {
        let mut ex = base_exchange(method, url);
        ex.response_body = br#"{"status":"ok","owner":"alice"}"#.to_vec();
        let findings = analyze_api_exchange_passive(&ex);
        let bola = findings
            .iter()
            .find(|f| f.owasp_category == OwaspApiCategory::Api1Bola);
        assert!(
            bola.is_some(),
            "expected API1 BOLA finding for {method} {url}"
        );
        if let Some(f) = bola {
            assert_eq!(f.cwe, "CWE-639");
            assert_eq!(f.owasp_category.code(), "API1:2023");
        }
    }

    // Non-200 or array response or POST should not trigger BOLA sequential ID rule.
    let mut post_ex = base_exchange("POST", "https://api.example.test/users/1042");
    post_ex.response_body = br#"{"id":1042}"#.to_vec();
    assert!(
        !analyze_api_exchange_passive(&post_ex)
            .iter()
            .any(|f| f.owasp_category == OwaspApiCategory::Api1Bola)
    );
}

#[test]
fn passive_detects_api2_query_credentials_without_leaking_value() {
    let mut ex = base_exchange(
        "GET",
        "https://api.example.test/v2/orders?api_key=RAW_SECRET_API_KEY_999",
    );
    ex.response_body = br#"{"ok":true}"#.to_vec();

    let findings = analyze_api_exchange_passive(&ex);
    let auth_finding = findings
        .iter()
        .find(|f| f.owasp_category == OwaspApiCategory::Api2BrokenAuth);
    assert!(auth_finding.is_some());
    if let Some(f) = auth_finding {
        assert_eq!(f.cwe, "CWE-598");
        assert!(f.evidence.contains("api_key"));
        assert!(!f.evidence.contains("RAW_SECRET_API_KEY_999"));
    }
}

#[test]
fn passive_detects_api3_bopla_response_and_mass_assignment_request_with_redaction() {
    let mut ex = base_exchange("PATCH", "https://api.example.test/v2/profile");
    ex.request_body = br#"{
        "displayName": "Bob",
        "nested": {
            "isAdmin": true,
            "accountBalance": 999999,
            "roles": ["superadmin"],
            "ownerId": "victim-uuid"
        }
    }"#
    .to_vec();
    ex.response_body = br#"{
        "user": {
            "name": "Bob",
            "credentials": {
                "passwordHash": "$argon2id$RAW_HASH_VALUE",
                "totpSecret": "JBSWY3DPEHPK3PXP_RAW_TOTP",
                "resetToken": "RAW_RESET_TOKEN_ABC"
            },
            "ssn": "123-45-6789",
            "isSuperAdmin": true
        }
    }"#
    .to_vec();

    let findings = analyze_api_exchange_passive(&ex);

    let bopla = findings.iter().find(|f| f.cwe == "CWE-213");
    assert!(bopla.is_some(), "expected BOPLA CWE-213 finding");
    if let Some(f) = bopla {
        assert_eq!(f.owasp_category, OwaspApiCategory::Api3BoplaMassAssignment);
        assert_eq!(f.severity, ApiAuditSeverity::High);
        assert!(f.evidence.contains("passwordHash"));
        assert!(f.evidence.contains("totpSecret"));
        assert!(f.evidence.contains("ssn"));
        assert!(f.evidence.contains("isSuperAdmin"));
        assert!(!f.evidence.contains("RAW_HASH_VALUE"));
        assert!(!f.evidence.contains("JBSWY3DPEHPK3PXP_RAW_TOTP"));
        assert!(!f.evidence.contains("123-45-6789"));
        assert!(!f.evidence.contains("RAW_RESET_TOKEN_ABC"));
    }

    let mass = findings.iter().find(|f| f.cwe == "CWE-915");
    assert!(mass.is_some(), "expected Mass Assignment CWE-915 finding");
    if let Some(f) = mass {
        assert_eq!(f.owasp_category, OwaspApiCategory::Api3BoplaMassAssignment);
        assert!(f.evidence.contains("isAdmin"));
        assert!(f.evidence.contains("accountBalance"));
        assert!(f.evidence.contains("roles"));
        assert!(f.evidence.contains("ownerId"));
        assert!(!f.evidence.contains("999999"));
        assert!(!f.evidence.contains("victim-uuid"));
    }
}

#[test]
fn passive_json_walker_enforces_depth_and_body_bounds_safely() {
    // Deeply nested JSON beyond depth 16 must not recurse or panic, and key past depth 16 is ignored.
    let mut deep_json = String::new();
    for _ in 0..24 {
        deep_json.push_str(r#"{"a":"#);
    }
    deep_json.push_str(r#"{"passwordHash":"secret_beyond_depth_cap"}"#);
    for _ in 0..24 {
        deep_json.push('}');
    }

    let mut ex = base_exchange("GET", "https://api.example.test/v2/nested");
    ex.response_body = deep_json.into_bytes();
    let findings = analyze_api_exchange_passive(&ex);
    assert!(
        !findings.iter().any(|f| f.cwe == "CWE-213"),
        "depth cap <= 16 should stop before depth 24"
    );

    // Oversized body (> 512 KiB) must be capped cleanly without panic.
    let mut huge = base_exchange("GET", "https://api.example.test/v2/dump");
    huge.response_body = vec![b'['; MAX_API_AUDIT_BODY_BYTES + 1024];
    let huge_findings = analyze_api_exchange_passive(&huge);
    assert!(
        huge_findings
            .iter()
            .any(|f| f.owasp_category == OwaspApiCategory::Api4UnrestrictedResourceConsumption)
    );
}

#[test]
fn passive_detects_api4_unrestricted_resource_consumption_and_respects_headers() {
    // 60-item array without rate-limit or pagination headers -> flagged.
    let items: Vec<String> = (0..60).map(|i| format!(r#"{{"n":{i}}}"#)).collect();
    let body = format!("[{}]", items.join(",")).into_bytes();

    let mut ex = base_exchange("GET", "https://api.example.test/v2/events");
    ex.response_body = body.clone();
    let findings = analyze_api_exchange_passive(&ex);
    assert!(findings.iter().any(|f| {
        f.owasp_category == OwaspApiCategory::Api4UnrestrictedResourceConsumption
            && f.cwe == "CWE-770"
    }));

    // With RateLimit-Limit header -> NOT flagged.
    let mut with_rl = base_exchange("GET", "https://api.example.test/v2/events");
    with_rl.response_headers = headers(&[("RateLimit-Limit", "100")]);
    with_rl.response_body = body.clone();
    assert!(
        !analyze_api_exchange_passive(&with_rl)
            .iter()
            .any(|f| f.owasp_category == OwaspApiCategory::Api4UnrestrictedResourceConsumption)
    );

    // With Link pagination header -> NOT flagged.
    let mut with_link = base_exchange("GET", "https://api.example.test/v2/events");
    with_link.response_headers = headers(&[(
        "Link",
        "<https://api.example.test/v2/events?page=2>; rel=\"next\"",
    )]);
    with_link.response_body = body;
    assert!(
        !analyze_api_exchange_passive(&with_link)
            .iter()
            .any(|f| f.owasp_category == OwaspApiCategory::Api4UnrestrictedResourceConsumption)
    );

    // Small item count (2 items) but > 128 KiB total JSON array -> flagged.
    let big_str = "x".repeat(API4_LARGE_RESPONSE_BYTES / 2 + 1024);
    let big_arr = format!(r#"["{big_str}","{big_str}"]"#);
    let mut ex_big = base_exchange("GET", "https://api.example.test/v2/blobs");
    ex_big.response_body = big_arr.into_bytes();
    assert!(
        analyze_api_exchange_passive(&ex_big)
            .iter()
            .any(|f| f.owasp_category == OwaspApiCategory::Api4UnrestrictedResourceConsumption)
    );
}

#[test]
fn passive_detects_api5_bfla_unauth_admin_and_override_headers() {
    for path in [
        "/admin/users",
        "/internal/metrics",
        "/actuator/env",
        "/manage/tenants",
        "/graphql/admin",
    ] {
        let ex = base_exchange("GET", &format!("https://api.example.test{path}"));
        let findings = analyze_api_exchange_passive(&ex);
        assert!(
            findings
                .iter()
                .any(|f| f.rule_id == "API5-BFLA-UNAUTHENTICATED-ADMIN-PATH" && f.cwe == "CWE-285"),
            "expected unauthenticated BFLA finding for {path}"
        );
    }

    // Authenticated admin call with method override header flags only override, not unauth.
    let mut ex_override = base_exchange("POST", "https://api.example.test/admin/users");
    ex_override.request_headers = headers(&[
        ("Authorization", "Bearer valid-admin-jwt"),
        ("X-HTTP-Method-Override", "DELETE"),
        ("X-Original-URL", "/internal/delete-all"),
    ]);
    let findings = analyze_api_exchange_passive(&ex_override);
    assert!(
        !findings
            .iter()
            .any(|f| f.rule_id == "API5-BFLA-UNAUTHENTICATED-ADMIN-PATH")
    );
    let ov = findings
        .iter()
        .find(|f| f.rule_id == "API5-BFLA-METHOD-OR-URL-OVERRIDE");
    assert!(ov.is_some());
    if let Some(f) = ov {
        assert_eq!(f.owasp_category, OwaspApiCategory::Api5Bfla);
        assert!(f.evidence.contains("X-HTTP-Method-Override"));
        assert!(f.evidence.contains("X-Original-URL"));
        assert!(!f.evidence.contains("valid-admin-jwt"));
    }
}

#[test]
fn passive_detects_api8_cors_stacktraces_and_graphql_suggestions() {
    // 1. Wildcard CORS + Credentials
    let mut cors_wild = base_exchange("GET", "https://api.example.test/v2/me");
    cors_wild.response_headers = headers(&[
        ("Access-Control-Allow-Origin", "*"),
        ("Access-Control-Allow-Credentials", "true"),
    ]);
    assert!(
        analyze_api_exchange_passive(&cors_wild)
            .iter()
            .any(|f| f.rule_id == "API8-CORS-WILDCARD-CREDENTIALS" && f.cwe == "CWE-942")
    );

    // 2. Reflected cross-origin + Credentials
    let mut cors_refl = base_exchange("GET", "https://api.example.test/v2/me");
    cors_refl.request_headers = headers(&[("Origin", "https://evil.example")]);
    cors_refl.response_headers = headers(&[
        ("Access-Control-Allow-Origin", "https://evil.example"),
        ("Access-Control-Allow-Credentials", "true"),
    ]);
    assert!(
        analyze_api_exchange_passive(&cors_refl)
            .iter()
            .any(|f| f.rule_id == "API8-CORS-REFLECTED-ORIGIN-CREDENTIALS" && f.cwe == "CWE-942")
    );

    // 3. Origin: null reflected
    let mut cors_null = base_exchange("GET", "https://api.example.test/v2/me");
    cors_null.request_headers = headers(&[("Origin", "null")]);
    cors_null.response_headers = headers(&[("Access-Control-Allow-Origin", "null")]);
    assert!(
        analyze_api_exchange_passive(&cors_null)
            .iter()
            .any(|f| f.rule_id == "API8-CORS-NULL-ORIGIN" && f.cwe == "CWE-942")
    );

    // 4. Verbose stack traces / SQLSTATE / goroutine
    for snippet in [
        r#"{"error":"boom","stackTrace":"at com.app.Main(Main.java:12)"}"#,
        "Traceback (most recent call last):\n  File \"app.py\", line 10",
        "SQLSTATE[42S02]: Base table or view not found",
        "NullPointerException\n\tat java.base/java.util.Objects.requireNonNull",
        "panic: runtime error\ngoroutine 1 [running]:",
    ] {
        let mut ex = base_exchange("GET", "https://api.example.test/v2/report");
        ex.response_status = 500;
        ex.response_body = snippet.as_bytes().to_vec();
        assert!(
            analyze_api_exchange_passive(&ex)
                .iter()
                .any(|f| f.rule_id == "API8-VERBOSE-ERROR-LEAKAGE" && f.cwe == "CWE-209"),
            "expected verbose error leakage for: {snippet}"
        );
    }

    // 5. GraphQL field suggestions
    let mut gql_err = base_exchange("POST", "https://api.example.test/graphql");
    gql_err.response_body = br#"{"errors":[{"message":"Cannot query field 'usrs' on type 'Query'. Did you mean 'users'?"}]}"#.to_vec();
    assert!(
        analyze_api_exchange_passive(&gql_err)
            .iter()
            .any(|f| f.rule_id == "API8-GRAPHQL-FIELD-SUGGESTIONS" && f.cwe == "CWE-209")
    );
}

#[test]
fn passive_detects_api9_improper_inventory_management() {
    for path in [
        "/v0/users",
        "/beta/checkout",
        "/alpha/search",
        "/dev/accounts",
        "/staging/orders",
        "/swagger.json",
        "/api/openapi.json",
        "/api-docs",
        "/graphiql",
        "/playground",
    ] {
        let ex = base_exchange("GET", &format!("https://api.example.test{path}"));
        assert!(
            analyze_api_exchange_passive(&ex).iter().any(|f| {
                f.owasp_category == OwaspApiCategory::Api9ImproperInventoryManagement
                    && f.cwe == "CWE-1059"
            }),
            "expected API9 finding for {path}"
        );
    }

    // /v1/ WITH Deprecation header -> flagged; WITHOUT Deprecation header -> clean.
    let mut v1_dep = base_exchange("GET", "https://api.example.test/v1/items");
    v1_dep.response_headers = headers(&[("Deprecation", "true")]);
    assert!(
        analyze_api_exchange_passive(&v1_dep)
            .iter()
            .any(|f| f.owasp_category == OwaspApiCategory::Api9ImproperInventoryManagement)
    );

    let v1_active = base_exchange("GET", "https://api.example.test/v1/items");
    assert!(
        !analyze_api_exchange_passive(&v1_active)
            .iter()
            .any(|f| f.owasp_category == OwaspApiCategory::Api9ImproperInventoryManagement)
    );
}

// ============================================================================
// 3. Linear O(N) Bounded GraphQL Query Security Inspector Tests
// ============================================================================

#[test]
fn graphql_clean_query_ignores_comments_strings_block_strings_utf8_and_input_args() -> TestResult {
    let query = r#"
        # __schema { types { name } } — comment must be ignored
        query GetProfile($filter: UserFilter = { nested: { deep: { level: 99 } } }) {
            user(
                note: "escaped quote \" __schema { a { b { c } } } 日本語 🚀",
                bio: """
                    block string with \""" escaped quotes
                    and fake aliases a1: x a2: y and __type(name: "Secret")
                    and braces { { { { { { { { { { } } } } } } } } } }
                """
                where: { a: { b: { c: { d: { e: 1 } } } } }
            ) {
                id
                profile {
                    displayName
                }
            }
        }
    "#;

    let analysis = analyze_graphql_document(query, &GraphQlAuditLimits::default())?;
    assert_eq!(analysis.operation_count, 1);
    assert_eq!(analysis.batch_size, 1);
    assert_eq!(analysis.max_depth, 3); // user (1) -> profile (2) -> displayName (3)
    assert_eq!(analysis.alias_count, 0);
    assert!(!analysis.has_fragment_cycle);
    assert!(!analysis.uses_introspection);
    assert!(
        analysis.findings.is_empty(),
        "unexpected findings: {:?}",
        analysis.findings
    );
    Ok(())
}

#[test]
fn graphql_detects_excessive_depth_across_fields_inline_and_named_fragments() -> TestResult {
    // 1. Direct nested fields: depth 10 > 8
    let deep_fields = "{ a { b { c { d { e { f { g { h { i { j } } } } } } } } } }";
    let res = analyze_graphql_document(deep_fields, &GraphQlAuditLimits::default())?;
    assert_eq!(res.max_depth, 10);
    assert!(
        res.findings
            .iter()
            .any(|f| f.rule_id == "API4-GRAPHQL-EXCESSIVE-DEPTH")
    );

    // 2. Depth amplified across named fragment spreads + inline fragment:
    // root -> user (1) -> ...F1 -> posts (2) -> comments (3) -> ...F2 -> author (4)
    // -> ... on Admin (5) -> auditLog (6) -> actor (7) -> org (8) -> id (9)
    let frag_deep = r#"
        query DeepViaFrags {
            user {
                ...F1
            }
        }
        fragment F1 on User {
            posts {
                comments {
                    ...F2
                }
            }
        }
        fragment F2 on Comment {
            author {
                ... on Admin {
                    auditLog {
                        actor {
                            org {
                                id
                            }
                        }
                    }
                }
            }
        }
    "#;
    let frag_res = analyze_graphql_document(frag_deep, &GraphQlAuditLimits::default())?;
    assert_eq!(frag_res.max_depth, 9);
    assert_eq!(frag_res.fragment_count, 2);
    assert!(!frag_res.has_fragment_cycle);
    assert!(
        frag_res
            .findings
            .iter()
            .any(|f| f.rule_id == "API4-GRAPHQL-EXCESSIVE-DEPTH")
    );
    Ok(())
}

#[test]
fn graphql_detects_fragment_cycles_iteratively_without_stack_overflow() -> TestResult {
    let cyclic = r#"
        query CycleAttack {
            node { ...A }
        }
        fragment A on Node {
            id
            ...B
        }
        fragment B on Node {
            name
            ...A
        }
    "#;
    let res = analyze_graphql_document(cyclic, &GraphQlAuditLimits::default())?;
    assert!(res.has_fragment_cycle);
    assert!(
        res.findings
            .iter()
            .any(|f| f.rule_id == "API4-GRAPHQL-FRAGMENT-CYCLE")
    );

    // Self-referential fragment cycle
    let self_cycle = "fragment SelfLoop on User { id ...SelfLoop } query { me { ...SelfLoop } }";
    let res2 = analyze_graphql_document(self_cycle, &GraphQlAuditLimits::default())?;
    assert!(res2.has_fragment_cycle);
    Ok(())
}

#[test]
fn graphql_handles_adversarial_diamond_dag_and_deep_nesting_in_linear_time() -> TestResult {
    // 28-level diamond DAG: naive recursive traversal would visit 2^28 (~268M) paths!
    let mut diamond = String::from("query Diamond { root { ...F0 } }\n");
    for i in 0..28 {
        diamond.push_str(&format!(
            "fragment F{i} on Node {{ a: n {{ ...F{} }} b: n {{ ...F{} }} }}\n",
            i + 1,
            i + 1
        ));
    }
    diamond.push_str("fragment F28 on Node { leaf }\n");

    let start = Instant::now();
    let res = analyze_graphql_document(&diamond, &GraphQlAuditLimits::default())?;
    let elapsed = start.elapsed();

    assert!(
        elapsed < Duration::from_secs(1),
        "diamond DAG took too long ({elapsed:?}), expected linear O(V+E)"
    );
    assert!(!res.has_fragment_cycle);
    assert!(res.max_depth > 28);
    assert!(
        res.findings
            .iter()
            .any(|f| f.rule_id == "API4-GRAPHQL-EXCESSIVE-DEPTH")
    );
    assert!(
        res.findings
            .iter()
            .any(|f| f.rule_id == "API4-GRAPHQL-ALIAS-BATCHING")
    );

    // Adversarial deeply nested braces (1_000 nested fields, well inside 64 KiB & 8192 tokens)
    // must complete iteratively in linear time with zero stack overflow.
    let mut nested = String::with_capacity(6_000);
    for _ in 0..1_000 {
        nested.push_str("{a");
    }
    nested.push_str("{z}");
    for _ in 0..1_000 {
        nested.push('}');
    }
    let start_nest = Instant::now();
    let nest_res = analyze_graphql_document(&nested, &GraphQlAuditLimits::default())?;
    assert!(start_nest.elapsed() < Duration::from_secs(1));
    assert!(nest_res.max_depth >= 1_000);
    Ok(())
}

#[test]
fn graphql_detects_alias_batching_json_batching_introspection_and_hard_caps() -> TestResult {
    // 1. Alias batching (20 aliases > default 15) + aliased introspection
    let mut aliases = String::from("query AliasFlood { ");
    for i in 0..20 {
        aliases.push_str(&format!("a{i}: user(id: {i}) {{ id }} "));
    }
    aliases.push_str("s: __schema { types { name } } }");

    let alias_res = analyze_graphql_document(&aliases, &GraphQlAuditLimits::default())?;
    assert_eq!(alias_res.alias_count, 21);
    assert!(alias_res.uses_introspection);
    assert!(
        alias_res
            .findings
            .iter()
            .any(|f| f.rule_id == "API4-GRAPHQL-ALIAS-BATCHING")
    );
    assert!(
        alias_res
            .findings
            .iter()
            .any(|f| f.rule_id == "API8-GRAPHQL-INTROSPECTION")
    );

    // 2. JSON envelope single query with __type introspection
    let json_env = r#"{"query":"query { __type(name: \"User\") { fields { name } } }"}"#;
    let env_res = analyze_graphql_document(json_env, &GraphQlAuditLimits::default())?;
    assert_eq!(env_res.batch_size, 1);
    assert!(env_res.uses_introspection);
    assert!(
        env_res
            .findings
            .iter()
            .any(|f| f.rule_id == "API8-GRAPHQL-INTROSPECTION")
    );

    // 3. JSON batch array exceeding max_batch_size (12 > 10)
    let entries: Vec<&str> = vec![r#"{"query":"{ ping }"}"#; 12];
    let batch_json = format!("[{}]", entries.join(","));
    let batch_res = analyze_graphql_document(&batch_json, &GraphQlAuditLimits::default())?;
    assert_eq!(batch_res.batch_size, 12);
    assert_eq!(batch_res.operation_count, 12);
    assert!(
        batch_res
            .findings
            .iter()
            .any(|f| f.rule_id == "API4-GRAPHQL-JSON-BATCHING")
    );

    // 4. Document byte cap (> 64 KiB) rejected fail-closed
    let oversized = " ".repeat(DEFAULT_GRAPHQL_MAX_DOCUMENT_BYTES + 1);
    let err_bytes = analyze_graphql_document(&oversized, &GraphQlAuditLimits::default());
    assert!(matches!(
        err_bytes,
        Err(ApiAuditError::DocumentTooLarge { .. })
    ));

    // 5. Token budget exceeded rejected fail-closed
    let tight_limits = GraphQlAuditLimits {
        max_tokens: 10,
        ..GraphQlAuditLimits::default()
    };
    let err_tokens = analyze_graphql_document(
        "query { f1 f2 f3 f4 f5 f6 f7 f8 f9 f10 f11 }",
        &tight_limits,
    );
    assert!(matches!(
        err_tokens,
        Err(ApiAuditError::TokenLimitExceeded { .. })
    ));

    Ok(())
}

// ============================================================================
// 4. Scope-Gated Live Active Probes (Loopback + SSRF / Policy Enforcement)
// ============================================================================

#[tokio::test]
async fn active_probes_detect_cors_reflection_and_graphql_introspection_on_loopback() -> TestResult
{
    let get_hits = Arc::new(AtomicUsize::new(0));
    let post_hits = Arc::new(AtomicUsize::new(0));
    let get_hits_srv = Arc::clone(&get_hits);
    let post_hits_srv = Arc::clone(&post_hits);

    let (addr, shutdown) = spawn_http_server(move |req| match *req.method() {
        Method::GET => {
            get_hits_srv.fetch_add(1, Ordering::SeqCst);
            let origin = req
                .headers()
                .get("origin")
                .and_then(|v| v.to_str().ok())
                .unwrap_or("")
                .to_string();
            Response::builder()
                .status(StatusCode::OK)
                .header("Access-Control-Allow-Origin", origin)
                .header("Access-Control-Allow-Credentials", "true")
                .header("Content-Type", "application/json")
                .body(Full::new(Bytes::from_static(br#"{"ok":true}"#)))
                .unwrap_or_else(|_| Response::new(Full::new(Bytes::new())))
        }
        Method::POST => {
            post_hits_srv.fetch_add(1, Ordering::SeqCst);
            Response::builder()
                .status(StatusCode::OK)
                .header("Content-Type", "application/json")
                .body(Full::new(Bytes::from_static(
                    br#"{"data":{"__schema":{"queryType":{"name":"Query"},"types":[{"name":"Query"},{"name":"User"}]}}}"#,
                )))
                .unwrap_or_else(|_| Response::new(Full::new(Bytes::new())))
        }
        _ => Response::builder()
            .status(StatusCode::METHOD_NOT_ALLOWED)
            .body(Full::new(Bytes::new()))
            .unwrap_or_else(|_| Response::new(Full::new(Bytes::new()))),
    })
    .await?;

    let target_url = format!("http://{addr}/graphql");
    let scope = ScopePolicy::new(vec![addr.to_string()], vec![], true);
    let report = run_api_active_probes(
        &target_url,
        &scope,
        &proxy::Upstream::direct(),
        &ApiProbeConfig::default(),
    )
    .await?;

    let _ = shutdown.send(());

    assert!(report.cors_probed);
    assert!(report.graphql_introspection_probed);
    assert_eq!(get_hits.load(Ordering::SeqCst), 1);
    assert_eq!(post_hits.load(Ordering::SeqCst), 1);

    let cors = report
        .findings
        .iter()
        .find(|f| f.rule_id == "API8-ACTIVE-CORS-ORIGIN-REFLECTION");
    assert!(cors.is_some());
    if let Some(f) = cors {
        assert_eq!(f.severity, ApiAuditSeverity::High);
        assert_eq!(f.cwe, "CWE-942");
        assert!(f.evidence.contains(UNTRUSTED_CORS_PROBE_ORIGIN));
    }

    let gql = report
        .findings
        .iter()
        .find(|f| f.rule_id == "API8-ACTIVE-GRAPHQL-INTROSPECTION");
    assert!(gql.is_some());
    if let Some(f) = gql {
        assert_eq!(f.severity, ApiAuditSeverity::Medium);
        assert_eq!(f.cwe, "CWE-200");
        assert!(f.evidence.contains("Query"));
        assert!(f.evidence.contains("2 exposed type(s)"));
    }

    Ok(())
}

#[tokio::test]
async fn active_probes_block_mutating_graphql_post_when_passive_only_lock_enabled() -> TestResult {
    let hits = Arc::new(AtomicUsize::new(0));
    let hits_srv = Arc::clone(&hits);

    let (addr, shutdown) = spawn_http_server(move |_req| {
        hits_srv.fetch_add(1, Ordering::SeqCst);
        Response::builder()
            .status(StatusCode::OK)
            .header("Content-Type", "application/json")
            .body(Full::new(Bytes::from_static(br#"{"ok":true}"#)))
            .unwrap_or_else(|_| Response::new(Full::new(Bytes::new())))
    })
    .await?;

    let target_url = format!("http://{addr}/graphql");
    let locked_scope =
        ScopePolicy::new(vec![addr.to_string()], vec![], true).with_passive_only_lock(true);

    // 1. GraphQL POST introspection probe MUST be denied BEFORE any network dial.
    let err = run_api_active_probes(
        &target_url,
        &locked_scope,
        &proxy::Upstream::direct(),
        &ApiProbeConfig::default(),
    )
    .await;
    assert!(matches!(err, Err(ApiAuditError::ScopeDenied { .. })));
    assert_eq!(
        hits.load(Ordering::SeqCst),
        0,
        "server must receive ZERO requests when passive_only_lock blocks POST probe"
    );

    // 2. Read-only GET CORS probe alone IS allowed under passive_only_lock.
    let cors_only = ApiProbeConfig {
        probe_cors_reflection: true,
        probe_graphql_introspection: false,
        ..ApiProbeConfig::default()
    };
    let report = run_api_active_probes(
        &target_url,
        &locked_scope,
        &proxy::Upstream::direct(),
        &cors_only,
    )
    .await?;
    assert!(report.cors_probed);
    assert!(!report.graphql_introspection_probed);
    assert!(report.findings.is_empty());
    assert_eq!(hits.load(Ordering::SeqCst), 1);

    let _ = shutdown.send(());
    Ok(())
}

#[tokio::test]
async fn active_probes_never_follow_redirects_and_cap_streamed_response_body() -> TestResult {
    let (addr, shutdown) = spawn_http_server(move |req| match *req.method() {
        Method::GET => Response::builder()
            .status(StatusCode::FOUND)
            .header("Location", "http://169.254.169.254/latest/meta-data/")
            .body(Full::new(Bytes::new()))
            .unwrap_or_else(|_| Response::new(Full::new(Bytes::new()))),
        Method::POST => {
            // Send 512 KiB (> 256 KiB cap) to confirm streaming truncation works cleanly.
            let oversized = vec![b'a'; MAX_API_PROBE_RESPONSE_BYTES * 2];
            Response::builder()
                .status(StatusCode::OK)
                .header("Content-Type", "application/json")
                .body(Full::new(Bytes::from(oversized)))
                .unwrap_or_else(|_| Response::new(Full::new(Bytes::new())))
        }
        _ => Response::new(Full::new(Bytes::new())),
    })
    .await?;

    let target_url = format!("http://{addr}/graphql");
    let scope = ScopePolicy::new(vec![addr.to_string()], vec![], true);
    let config = ApiProbeConfig {
        max_response_bytes: usize::MAX, // must still be clamped to 256 KiB internally
        ..ApiProbeConfig::default()
    };
    let report =
        run_api_active_probes(&target_url, &scope, &proxy::Upstream::direct(), &config).await?;
    assert!(report.cors_probed);
    assert!(report.graphql_introspection_probed);
    assert!(report.findings.is_empty());

    let _ = shutdown.send(());
    Ok(())
}

#[tokio::test]
async fn active_probes_reject_ssrf_metadata_private_ips_bad_schemes_and_out_of_scope_fail_closed()
-> TestResult {
    // Even if an attacker tries to add metadata / RFC 1918 IPs to allow_hosts, PinnedResolver blocks them.
    let permissive_scope = ScopePolicy::new(
        vec![
            "169.254.169.254".to_string(),
            "10.0.0.1".to_string(),
            "192.168.1.10".to_string(),
            "127.0.0.1".to_string(),
        ],
        vec![],
        false, // loopback lab disabled!
    );

    let cfg = ApiProbeConfig {
        timeout: Duration::from_millis(500),
        ..ApiProbeConfig::default()
    };

    // 1. AWS IMDS metadata IP blocked fail-closed
    let imds = run_api_active_probes(
        "http://169.254.169.254/latest/meta-data/",
        &permissive_scope,
        &proxy::Upstream::direct(),
        &cfg,
    )
    .await;
    assert!(matches!(imds, Err(ApiAuditError::DnsPinFailed { .. })));

    // 2. Private RFC 1918 IPs blocked fail-closed
    let rfc1918_10 = run_api_active_probes(
        "http://10.0.0.1/api",
        &permissive_scope,
        &proxy::Upstream::direct(),
        &cfg,
    )
    .await;
    assert!(matches!(
        rfc1918_10,
        Err(ApiAuditError::DnsPinFailed { .. })
    ));

    let rfc1918_192 = run_api_active_probes(
        "http://192.168.1.10/api",
        &permissive_scope,
        &proxy::Upstream::direct(),
        &cfg,
    )
    .await;
    assert!(matches!(
        rfc1918_192,
        Err(ApiAuditError::DnsPinFailed { .. })
    ));

    // 3. Loopback blocked when allow_loopback_lab == false (zero dials)
    let hits = Arc::new(AtomicUsize::new(0));
    let hits_srv = Arc::clone(&hits);
    let (addr, shutdown) = spawn_http_server(move |_req| {
        hits_srv.fetch_add(1, Ordering::SeqCst);
        Response::new(Full::new(Bytes::new()))
    })
    .await?;
    let loopback_res = run_api_active_probes(
        &format!("http://{addr}/api"),
        &permissive_scope,
        &proxy::Upstream::direct(),
        &cfg,
    )
    .await;
    assert!(matches!(
        loopback_res,
        Err(ApiAuditError::DnsPinFailed { .. })
    ));
    assert_eq!(hits.load(Ordering::SeqCst), 0);
    let _ = shutdown.send(());

    // 4. Non-http(s) schemes rejected fail-closed
    let file_err = run_api_active_probes(
        "file:///etc/passwd",
        &permissive_scope,
        &proxy::Upstream::direct(),
        &cfg,
    )
    .await;
    assert!(matches!(file_err, Err(ApiAuditError::InvalidUrl { .. })));

    let ftp_err = run_api_active_probes(
        "ftp://127.0.0.1/api",
        &permissive_scope,
        &proxy::Upstream::direct(),
        &cfg,
    )
    .await;
    assert!(matches!(ftp_err, Err(ApiAuditError::InvalidUrl { .. })));

    // 5. Out-of-scope target rejected fail-closed before DNS/dial
    let out_of_scope = run_api_active_probes(
        "https://out-of-scope.example/api",
        &permissive_scope,
        &proxy::Upstream::direct(),
        &cfg,
    )
    .await;
    assert!(matches!(
        out_of_scope,
        Err(ApiAuditError::ScopeDenied { .. })
    ));

    Ok(())
}
