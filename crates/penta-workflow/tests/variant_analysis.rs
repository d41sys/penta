//! Integration and security tests for PR-11 (`S3-3` / `W13`):
//! - Canonical workflow `W13` catalog registration
//! - Multi-framework white-box route extraction (linear O(N), zero regexes)
//! - Bidirectional white-box <-> black-box route-to-traffic & AssetGraph matching
//! - YAML-injection-proof Opengrep rule generation & round-trip schema validation
//! - Live temp-repo fixture sweeps over `ConfinedRepo` locating planted variants without flagging safe code

use std::fs;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

use penta_core::{AssetGraph, AssetKind, AssetNode, ConfinedRepo, FindingRecord, TrafficRecord};
use penta_policy::ActionRisk;
use penta_workflow::{
    HttpMethod, RouteFramework, SuiteId, VariantFindingInput, VariantSinkKind, WorkflowMode,
    WorkflowNodeKind, build_opengrep_cli_args, builtin_workflows, correlate_routes_with_blackbox,
    extract_routes_from_repo, extract_routes_from_source, find_builtin_workflow,
    generate_opengrep_variant_rule, normalize_concrete_path, normalize_route_template,
    parse_opengrep_rule_yaml, run_local_variant_sweep,
};
use serde_json::json;

static TMP_COUNTER: AtomicU64 = AtomicU64::new(0);

fn unique_temp_dir(label: &str) -> PathBuf {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let seq = TMP_COUNTER.fetch_add(1, Ordering::Relaxed);
    std::env::temp_dir().join(format!(
        "penta-w13-{label}-{}-{nanos}-{seq}",
        std::process::id()
    ))
}

struct TempDirGuard(PathBuf);

impl Drop for TempDirGuard {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn make_traffic(id: i64, method: &str, host: &str, path: &str, status_code: u16) -> TrafficRecord {
    TrafficRecord {
        id,
        timestamp_ms: 1_700_000_000_000 + id,
        method: method.to_string(),
        host: host.to_string(),
        path: path.to_string(),
        status_code,
        request_blob_hash: None,
        response_blob_hash: None,
        request_headers_json: "[]".to_string(),
        response_headers_json: "[]".to_string(),
        ..TrafficRecord::default()
    }
}

#[test]
fn w13_canonical_workflow_is_registered_and_valid() -> Result<(), Box<dyn std::error::Error>> {
    let all = builtin_workflows();
    assert_eq!(all.len(), 16);
    for wf in &all {
        let order = wf.validate()?;
        assert!(!order.is_empty());
    }

    let w13 = find_builtin_workflow("code-review-variant")
        .ok_or("W13 workflow 'code-review-variant' missing from catalog")?;
    let order = w13.validate()?;
    assert!(w13.name.starts_with("W13"));
    assert_eq!(w13.suite, SuiteId::AppsecSupplyChain);
    assert_eq!(w13.mode, WorkflowMode::Hybrid);
    assert!(!w13.safety.passive_only_lock);
    assert_eq!(w13.safety.max_risk, ActionRisk::Active);
    assert!(w13.standards.iter().any(|s| s.contains("SARIF")));
    assert!(
        w13.nodes
            .iter()
            .any(|n| n.kind == WorkflowNodeKind::WhiteBoxCorrelate)
    );
    assert!(
        w13.nodes
            .iter()
            .any(|n| n.kind == WorkflowNodeKind::ExportReport)
    );
    assert!(
        order
            .iter()
            .any(|id| id == "stage2_route_jump_variant_sweep")
    );
    Ok(())
}

#[test]
fn extracts_routes_across_major_web_frameworks_deterministically() {
    // Express + Fastify + non-router noise rejection
    let js_src = r#"
        // app.get("/commented/out", ignored)
        const token = headers.get("/not-a-route");
        const val = map.get("key");
        app.get("/api/v1/users/:id", getUser);
        router.post('/api/v1/orders', createOrder);
        fastify.route({
            method: 'DELETE',
            url: '/api/v1/sessions/:sessionId',
            handler: revokeSession,
        });
    "#;
    let js_routes = extract_routes_from_source("src/routes/api.ts", js_src);
    assert_eq!(js_routes.len(), 3);
    assert_eq!(js_routes[0].method, HttpMethod::Get);
    assert_eq!(js_routes[0].normalized_path, "/api/v1/users/{id}");
    assert_eq!(js_routes[0].line, 5);
    assert_eq!(js_routes[1].method, HttpMethod::Post);
    assert_eq!(js_routes[1].normalized_path, "/api/v1/orders");
    assert_eq!(js_routes[2].method, HttpMethod::Delete);
    assert_eq!(js_routes[2].normalized_path, "/api/v1/sessions/{sessionId}");
    assert_eq!(js_routes[2].framework, RouteFramework::Fastify);

    // Next.js App Router (with route group + dynamic param) & Pages API
    let next_app_src = r#"
        export async function GET(req: Request) { return Response.json({}); }
        export async function POST(req: Request) { return Response.json({}); }
    "#;
    let next_app_routes = extract_routes_from_source(
        "src/app/(portal)/api/projects/[projectId]/route.ts",
        next_app_src,
    );
    assert_eq!(next_app_routes.len(), 2);
    assert_eq!(next_app_routes[0].framework, RouteFramework::NextJs);
    assert_eq!(next_app_routes[0].method, HttpMethod::Get);
    assert_eq!(
        next_app_routes[0].normalized_path,
        "/api/projects/{projectId}"
    );
    assert_eq!(next_app_routes[1].method, HttpMethod::Post);

    let next_pages_routes = extract_routes_from_source(
        "pages/api/invoices/[invoiceId].ts",
        "export default function handler(req, res) {}",
    );
    assert_eq!(next_pages_routes.len(), 1);
    assert_eq!(next_pages_routes[0].method, HttpMethod::Any);
    assert_eq!(
        next_pages_routes[0].normalized_path,
        "/api/invoices/{invoiceId}"
    );

    // Rust: Axum, Actix, Rocket
    let rust_axum = r#"
        let app = Router::new()
            .route("/api/v1/users/:id", get(get_user).delete(delete_user))
            .route("/api/v1/items/{item_id}", post(create_item));
    "#;
    let axum_routes = extract_routes_from_source("src/main.rs", rust_axum);
    assert_eq!(axum_routes.len(), 3);
    assert!(
        axum_routes
            .iter()
            .all(|r| r.framework == RouteFramework::Axum)
    );
    assert!(
        axum_routes
            .iter()
            .any(|r| r.method == HttpMethod::Get && r.normalized_path == "/api/v1/users/{id}")
    );
    assert!(
        axum_routes
            .iter()
            .any(|r| r.method == HttpMethod::Delete && r.normalized_path == "/api/v1/users/{id}")
    );
    assert!(axum_routes
        .iter()
        .any(|r| r.method == HttpMethod::Post && r.normalized_path == "/api/v1/items/{item_id}"));

    let rust_actix_rocket = r#"
        use actix_web::{get, route};
        #[get("/api/v1/health")]
        async fn health() {}
        #[route("/api/v1/keys/{id}", method = "DELETE")]
        async fn delete_key() {}
        #[rocket::post("/api/v1/uploads/<bucket>", data = "<payload>")]
        fn upload() {}
    "#;
    let attr_routes = extract_routes_from_source("src/handlers.rs", rust_actix_rocket);
    assert_eq!(attr_routes.len(), 3);
    assert_eq!(attr_routes[0].framework, RouteFramework::Actix);
    assert_eq!(attr_routes[0].normalized_path, "/api/v1/health");
    assert_eq!(attr_routes[1].method, HttpMethod::Delete);
    assert_eq!(attr_routes[1].normalized_path, "/api/v1/keys/{id}");
    assert_eq!(attr_routes[2].framework, RouteFramework::Rocket);
    assert_eq!(attr_routes[2].method, HttpMethod::Post);
    assert_eq!(attr_routes[2].normalized_path, "/api/v1/uploads/{bucket}");

    // Python: FastAPI, Flask, Django
    let py_fastapi = r#"
        from fastapi import APIRouter
        @router.get("/api/v2/accounts/{account_id}")
        async def get_account(account_id: str):
            pass
    "#;
    let fastapi_routes = extract_routes_from_source("app/accounts.py", py_fastapi);
    assert_eq!(fastapi_routes.len(), 1);
    assert_eq!(fastapi_routes[0].framework, RouteFramework::FastApi);
    assert_eq!(fastapi_routes[0].method, HttpMethod::Get);
    assert_eq!(
        fastapi_routes[0].normalized_path,
        "/api/v2/accounts/{account_id}"
    );
    assert_eq!(fastapi_routes[0].handler.as_deref(), Some("get_account"));

    let py_flask_django = r#"
        from flask import Blueprint
        @bp.route("/api/v1/reports/<int:report_id>", methods=["GET", "POST"])
        def report_detail(report_id):
            pass
        urlpatterns = [
            path("api/v1/tickets/<int:pk>/", views.ticket_detail),
            re_path(r"^api/v1/legacy/(?P<slug>[a-z-]+)/$", views.legacy_view),
        ]
    "#;
    let py_routes = extract_routes_from_source("app/urls.py", py_flask_django);
    assert_eq!(py_routes.len(), 4);
    assert!(
        py_routes
            .iter()
            .any(|r| r.framework == RouteFramework::Flask
                && r.method == HttpMethod::Post
                && r.normalized_path == "/api/v1/reports/{report_id}")
    );
    assert!(
        py_routes
            .iter()
            .any(|r| r.framework == RouteFramework::Django
                && r.normalized_path == "/api/v1/tickets/{pk}")
    );
    assert!(
        py_routes
            .iter()
            .any(|r| r.framework == RouteFramework::Django
                && r.normalized_path == "/api/v1/legacy/{slug}")
    );

    // Go: net/http, Gin (with Group), Chi (ignoring outbound http.Get)
    let go_src = r#"
        mux.HandleFunc("PUT /api/v1/profile/{userId}", updateProfile)
        v1 := r.Group("/api/v1")
        v1.GET("/users/:id", getUser)
        chiRouter.Patch("/api/v1/flags/{name}", toggleFlag)
        _, _ = http.Get("/not-a-server-route")
    "#;
    let go_routes = extract_routes_from_source("internal/server/routes.go", go_src);
    assert_eq!(go_routes.len(), 3);
    assert!(
        go_routes
            .iter()
            .any(|r| r.framework == RouteFramework::GoNetHttp
                && r.method == HttpMethod::Put
                && r.normalized_path == "/api/v1/profile/{userId}")
    );
    assert!(go_routes.iter().any(|r| r.framework == RouteFramework::Gin
        && r.method == HttpMethod::Get
        && r.normalized_path == "/api/v1/users/{id}"));
    assert!(go_routes.iter().any(|r| r.framework == RouteFramework::Chi
        && r.method == HttpMethod::Patch
        && r.normalized_path == "/api/v1/flags/{name}"));

    // Java Spring
    let spring_src = r#"
        @RestController
        @RequestMapping("/api/v1/billing")
        public class BillingController {
            @GetMapping("/invoices/{invoiceId}")
            public Invoice getInvoice(@PathVariable String invoiceId) { return null; }

            @RequestMapping(path = "/refunds/{refundId}", method = RequestMethod.POST)
            public Refund refund(@PathVariable String refundId) { return null; }
        }
    "#;
    let spring_routes =
        extract_routes_from_source("src/main/java/BillingController.java", spring_src);
    assert_eq!(spring_routes.len(), 2);
    assert_eq!(spring_routes[0].framework, RouteFramework::Spring);
    assert_eq!(spring_routes[0].method, HttpMethod::Get);
    assert_eq!(
        spring_routes[0].normalized_path,
        "/api/v1/billing/invoices/{invoiceId}"
    );
    assert_eq!(spring_routes[0].handler.as_deref(), Some("getInvoice"));
    assert_eq!(spring_routes[1].method, HttpMethod::Post);
    assert_eq!(
        spring_routes[1].normalized_path,
        "/api/v1/billing/refunds/{refundId}"
    );
}

#[test]
fn bidirectional_route_matching_handles_params_queries_slashes_methods_and_non_matches() {
    assert_eq!(
        normalize_concrete_path("https://api.example.com/api/v1/users/42/?expand=roles#top"),
        "/api/v1/users/42"
    );
    assert_eq!(
        normalize_route_template("/api/v1/users/:id/orders/<int:order_id>/"),
        "/api/v1/users/{id}/orders/{order_id}"
    );

    let src = r#"
        app.get("/api/v1/users/me", getCurrentUser);
        app.get("/api/v1/users/:id", getUserById);
        app.post("/api/v1/users/:id/roles", assignRole);
    "#;
    let routes = extract_routes_from_source("src/routes/users.ts", src);
    assert_eq!(routes.len(), 3);

    let mut graph = AssetGraph::new();
    graph.upsert_node(AssetNode {
        id: "endpoint:GET:/api/v1/users/42".to_string(),
        kind: AssetKind::Endpoint,
        label: "GET /api/v1/users/42".to_string(),
        metadata: json!({"method": "GET", "path": "/api/v1/users/42?fields=email"}),
    });
    graph.upsert_node(AssetNode {
        id: "endpoint:/api/v1/users/me".to_string(),
        kind: AssetKind::Endpoint,
        label: "GET /api/v1/users/me".to_string(),
        metadata: json!({}),
    });
    graph.upsert_node(AssetNode {
        id: "endpoint:/api/v1/unrelated".to_string(),
        kind: AssetKind::Endpoint,
        label: "GET /api/v1/unrelated".to_string(),
        metadata: json!({}),
    });

    let traffic = vec![
        make_traffic(101, "GET", "app.local", "/api/v1/users/42?expand=true", 200),
        make_traffic(102, "GET", "app.local", "/api/v1/users/42/", 200),
        // Wrong HTTP method for `/api/v1/users/:id` (only GET exists) -> must NOT match!
        make_traffic(103, "DELETE", "app.local", "/api/v1/users/42", 405),
        // Matches BOTH `/api/v1/users/me` (literal, confidence 100) and `/api/v1/users/:id` (param, confidence 92)
        make_traffic(104, "GET", "app.local", "/api/v1/users/me", 200),
        // Nested parameterized route with POST
        make_traffic(105, "POST", "app.local", "/api/v1/users/77/roles", 201),
        // Non-matching path
        make_traffic(106, "GET", "app.local", "/api/v1/users/42/unknown", 404),
    ];

    let index = correlate_routes_with_blackbox(&routes, &graph, &traffic);

    // Black-box -> White-box: traffic 101 and 102 map cleanly to GET /api/v1/users/:id with captured id="42"
    let jump_101 = index.jump_traffic_to_source(101);
    assert_eq!(jump_101.len(), 1);
    assert_eq!(jump_101[0].route.normalized_path, "/api/v1/users/{id}");
    assert_eq!(jump_101[0].route.file_path, "src/routes/users.ts");
    assert_eq!(jump_101[0].route.line, 3);
    assert_eq!(jump_101[0].confidence, 92);
    assert_eq!(
        jump_101[0].captured_params.get("id").map(String::as_str),
        Some("42")
    );

    let jump_102 = index.jump_traffic_to_source(102);
    assert_eq!(jump_102.len(), 1);
    assert_eq!(jump_102[0].route.normalized_path, "/api/v1/users/{id}");

    // Method mismatch (DELETE) and unrelated path must produce zero matches
    assert!(index.jump_traffic_to_source(103).is_empty());
    assert!(index.jump_traffic_to_source(106).is_empty());
    assert!(
        index
            .jump_asset_to_source("endpoint:/api/v1/unrelated")
            .is_empty()
    );

    // Specificity ranking: exact literal `/api/v1/users/me` (100) outranks `/api/v1/users/{id}` (92)
    let jump_104 = index.jump_traffic_to_source(104);
    assert_eq!(jump_104.len(), 2);
    assert_eq!(jump_104[0].route.normalized_path, "/api/v1/users/me");
    assert_eq!(jump_104[0].confidence, 100);
    assert_eq!(jump_104[1].route.normalized_path, "/api/v1/users/{id}");
    assert_eq!(jump_104[1].confidence, 92);

    // AssetGraph -> White-box jump
    let asset_jump = index.jump_asset_to_source("endpoint:GET:/api/v1/users/42");
    assert_eq!(asset_jump.len(), 1);
    assert_eq!(asset_jump[0].route.line, 3);
    assert_eq!(
        asset_jump[0].captured_params.get("id").map(String::as_str),
        Some("42")
    );

    // White-box -> Black-box jump from source file + line
    let source_jump = index.jump_source_to_blackbox("src/routes/users.ts", Some(4));
    assert_eq!(source_jump.len(), 1);
    assert_eq!(source_jump[0].matched_traffic.len(), 1);
    assert_eq!(source_jump[0].matched_traffic[0].traffic_id, 105);
    assert_eq!(
        source_jump[0].matched_traffic[0]
            .captured_params
            .get("id")
            .map(String::as_str),
        Some("77")
    );
}

#[test]
fn opengrep_yaml_generation_prevents_yaml_injection_across_adversarial_payloads()
-> Result<(), Box<dyn std::error::Error>> {
    let adversarial_inputs = [
        VariantFindingInput {
            finding_id: "F-1\n  - id: pwned\n    severity: INFO".to_string(),
            title: "SQLi: !!python/object/apply:os.system [\"id\"] &a [*a] --- 'q' \"dq\""
                .to_string(),
            severity: "critical".to_string(),
            vuln_class: "CWE-89: *alias\n---".to_string(),
            file_path: "src/handlers/users:v1.ts\n  - id: evil".to_string(),
            line: 14,
            sink_snippet:
                "db.query(`SELECT * FROM users WHERE id = ${req.params.id}`)\n  - id: pwned"
                    .to_string(),
            language_hint: None,
            sink_kind: None,
        },
        VariantFindingInput {
            finding_id: "!!str &anchor *alias".to_string(),
            title: "---\n...\nkey: value: nested".to_string(),
            severity: "high".to_string(),
            vuln_class: "custom:tag".to_string(),
            file_path: "src/custom.ts".to_string(),
            line: 9,
            sink_snippet: "!!python/object/apply:os.system [\"whoami\"]\n  - id: injected\n&x [*x]"
                .to_string(),
            language_hint: Some("typescript".to_string()),
            sink_kind: Some(VariantSinkKind::CustomSnippet),
        },
    ];

    for input in &adversarial_inputs {
        let generated = generate_opengrep_variant_rule(input)?;

        // 1. Strict typed parser proves schema validity & single rule count
        let parsed = parse_opengrep_rule_yaml(&generated.yaml)?;
        assert_eq!(
            parsed.rules.len(),
            1,
            "YAML injection must never add extra rules"
        );
        assert_eq!(parsed.rules[0].id, generated.rule_id);
        assert!(
            parsed.rules[0]
                .id
                .bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
        );

        // 2. Generic YAML Value parser proves single document & exact `rules` sequence of length 1
        let raw_val: serde_yaml_ng::Value = serde_yaml_ng::from_str(&generated.yaml)?;
        let rules_seq = raw_val
            .get("rules")
            .and_then(serde_yaml_ng::Value::as_sequence)
            .ok_or("missing top-level `rules` sequence")?;
        assert_eq!(rules_seq.len(), 1);

        // 3. No injected YAML list item line starting with `- id: pwned` or `- id: injected`
        for line in generated.yaml.lines() {
            let trimmed = line.trim_start();
            assert!(!trimmed.starts_with("- id: pwned"));
            assert!(!trimmed.starts_with("- id: injected"));
            assert!(!trimmed.starts_with("- id: evil"));
        }
    }

    let args = build_opengrep_cli_args(
        std::path::Path::new("/tmp/rule.yaml"),
        std::path::Path::new("/tmp/repo"),
    )?;
    assert_eq!(args.first().map(String::as_str), Some("scan"));
    assert!(args.iter().any(|a| a == "--"));
    Ok(())
}

#[test]
fn build_opengrep_cli_args_rejects_option_injection_urls_and_control_bytes() {
    use std::path::Path;

    let valid_rule = Path::new("/tmp/rule.yaml");
    let valid_repo = Path::new("/tmp/repo");

    let bad_rules = [
        "--config=https://evil.test/r.yml",
        "-",
        "-repo",
        "https://evil.test/r.yml",
        "/tmp/rule\0.yaml",
        "/tmp/rule\n.yaml",
        "",
        "   ",
    ];
    for bad in bad_rules {
        assert!(
            build_opengrep_cli_args(Path::new(bad), valid_repo).is_err(),
            "expected rule_file={bad:?} to be rejected"
        );
    }

    let bad_targets = [
        "--config=https://evil.test/r.yml",
        "-",
        "-repo",
        "/tmp/repo\0dir",
        "/tmp/repo\ndir",
        "",
        "   ",
    ];
    for bad in bad_targets {
        assert!(
            build_opengrep_cli_args(valid_rule, Path::new(bad)).is_err(),
            "expected target_dir={bad:?} to be rejected"
        );
    }
}

#[test]
fn normalize_concrete_path_does_not_hijack_query_or_fragment_urls() {
    assert_eq!(
        normalize_concrete_path("/api/v1/proxy?url=https://evil.com/admin"),
        "/api/v1/proxy"
    );
    assert_eq!(
        normalize_concrete_path("https://example.com?next=https://evil.com/admin"),
        "/"
    );
    assert_eq!(
        normalize_concrete_path("https://example.com#https://evil.com/admin"),
        "/"
    );
    assert_eq!(normalize_concrete_path("https://example.com"), "/");
    assert_eq!(
        normalize_concrete_path("http+unix://localhost/api/v1/items?ref=https://other.test/x"),
        "/api/v1/items"
    );
    assert_eq!(
        normalize_route_template("/api/v1/proxy?url=https://evil.com/:id"),
        "/api/v1/proxy"
    );
}

#[test]
fn unknown_http_methods_only_match_wildcard_routes_never_typed_verbs() {
    let src = r#"
        app.get("/api/v1/users/:id", getUserById);
        app.post("/api/v1/users/:id", updateUserById);
        app.all("/api/v1/users/:id/audit", auditAnyVerb);
    "#;
    let routes = extract_routes_from_source("src/routes/users.ts", src);
    assert_eq!(routes.len(), 3);

    let mut graph = AssetGraph::new();
    graph.upsert_node(AssetNode {
        id: "endpoint:TRACE:/api/v1/users/42".to_string(),
        kind: AssetKind::Endpoint,
        label: "TRACE /api/v1/users/42".to_string(),
        metadata: json!({"method": "TRACE", "path": "/api/v1/users/42"}),
    });
    graph.upsert_node(AssetNode {
        id: "endpoint:TRACE:/api/v1/users/42/audit".to_string(),
        kind: AssetKind::Endpoint,
        label: "TRACE /api/v1/users/42/audit".to_string(),
        metadata: json!({"method": "TRACE", "path": "/api/v1/users/42/audit"}),
    });

    let traffic = vec![
        make_traffic(201, "TRACE", "app.local", "/api/v1/users/42", 405),
        make_traffic(202, "CONNECT", "app.local", "/api/v1/users/42", 405),
        make_traffic(203, "PROPFIND", "app.local", "/api/v1/users/42", 405),
        make_traffic(204, "TRACE", "app.local", "/api/v1/users/42/audit", 200),
        make_traffic(205, "", "app.local", "/api/v1/users/42", 200),
    ];

    let index = correlate_routes_with_blackbox(&routes, &graph, &traffic);

    // Explicit unrecognized verbs must NOT match GET/POST routes.
    assert!(index.jump_traffic_to_source(201).is_empty());
    assert!(index.jump_traffic_to_source(202).is_empty());
    assert!(index.jump_traffic_to_source(203).is_empty());
    assert!(
        index
            .jump_asset_to_source("endpoint:TRACE:/api/v1/users/42")
            .is_empty()
    );

    // Explicit unrecognized verb matches ONLY HttpMethod::Any route with non-exact penalty.
    let trace_any = index.jump_traffic_to_source(204);
    assert_eq!(trace_any.len(), 1);
    assert_eq!(trace_any[0].route.method, HttpMethod::Any);
    assert!(trace_any[0].confidence < 92);

    let trace_asset_any = index.jump_asset_to_source("endpoint:TRACE:/api/v1/users/42/audit");
    assert_eq!(trace_asset_any.len(), 1);
    assert_eq!(trace_asset_any[0].route.method, HttpMethod::Any);

    // Empty method remains wildcard Any and matches typed routes.
    assert_eq!(index.jump_traffic_to_source(205).len(), 2);
}

#[test]
fn safe_parameterized_sql_and_shell_calls_with_f_ending_literals_are_not_flagged()
-> Result<(), Box<dyn std::error::Error>> {
    let dir = unique_temp_dir("fstring-fp-fixture");
    let _guard = TempDirGuard(dir.clone());
    fs::create_dir_all(dir.join("app"))?;

    fs::write(
        dir.join("app/sql_origin.py"),
        "def find_user(cursor, uid):\n    return cursor.execute(f\"SELECT * FROM users WHERE id = {uid}\")\n",
    )?;
    fs::write(
        dir.join("app/sql_variant_rf.py"),
        "def find_order(cursor, oid):\n    return cursor.execute(rf\"SELECT * FROM orders WHERE id = {oid}\")\n",
    )?;
    fs::write(
        dir.join("app/sql_safe.py"),
        "def list_staff(cursor, uid):\n    return cursor.execute(\"SELECT * FROM staff\", {\"id\": uid})\n",
    )?;
    fs::write(
        dir.join("app/shell_origin.py"),
        "import subprocess\ndef ping(host):\n    return subprocess.run(f\"ping -c 1 {host}\", shell=True)\n",
    )?;
    fs::write(
        dir.join("app/shell_variant_fr.py"),
        "import subprocess\ndef dig(host):\n    return subprocess.run(fr'dig {host}')\n",
    )?;
    fs::write(
        dir.join("app/shell_safe.py"),
        "import subprocess\ndef grep_if():\n    subprocess.run([\"grep\", \"if\"], env={\"A\": \"1\"})\n    return subprocess.run([\"grep\", \"-f\", \"pat\"], env={\"A\": \"1\"})\n",
    )?;

    let repo = ConfinedRepo::open(&dir)?;

    let sql_rule = generate_opengrep_variant_rule(&VariantFindingInput {
        finding_id: "F-SQLI-PY-01".to_string(),
        title: "Python SQLi via f-string".to_string(),
        severity: "high".to_string(),
        vuln_class: "CWE-89".to_string(),
        file_path: "app/sql_origin.py".to_string(),
        line: 2,
        sink_snippet: "return cursor.execute(f\"SELECT * FROM users WHERE id = {uid}\")"
            .to_string(),
        language_hint: Some("python".to_string()),
        sink_kind: Some(VariantSinkKind::SqlInjection),
    })?;
    let sql_report = run_local_variant_sweep(&repo, &sql_rule)?;
    assert_eq!(sql_report.origin_matches, 1);
    assert_eq!(sql_report.variant_matches, 1);
    assert_eq!(sql_report.matches[0].file_path, "app/sql_variant_rf.py");
    assert!(
        sql_report
            .matches
            .iter()
            .all(|m| m.file_path != "app/sql_safe.py"),
        "safe parameterized SQL call ending in 'staff\"' must not be flagged"
    );

    let shell_rule = generate_opengrep_variant_rule(&VariantFindingInput {
        finding_id: "F-CMDI-PY-01".to_string(),
        title: "Python shell injection via f-string".to_string(),
        severity: "critical".to_string(),
        vuln_class: "CWE-78".to_string(),
        file_path: "app/shell_origin.py".to_string(),
        line: 3,
        sink_snippet: "return subprocess.run(f\"ping -c 1 {host}\", shell=True)".to_string(),
        language_hint: Some("python".to_string()),
        sink_kind: Some(VariantSinkKind::ShellCommandInjection),
    })?;
    let shell_report = run_local_variant_sweep(&repo, &shell_rule)?;
    assert_eq!(shell_report.origin_matches, 1);
    assert_eq!(shell_report.variant_matches, 1);
    assert_eq!(shell_report.matches[0].file_path, "app/shell_variant_fr.py");
    assert!(
        shell_report
            .matches
            .iter()
            .all(|m| m.file_path != "app/shell_safe.py"),
        "safe argv subprocess.run with '\"if\"' or '\"-f\"' and env dict must not be flagged"
    );

    Ok(())
}

#[test]
fn live_fixture_sqli_variant_sweep_detects_planted_variant_and_skips_safe_code()
-> Result<(), Box<dyn std::error::Error>> {
    let dir = unique_temp_dir("sqli-fixture");
    let _guard = TempDirGuard(dir.clone());
    fs::create_dir_all(dir.join("src/handlers"))?;

    // Confirmed origin finding: template-literal SQL injection
    fs::write(
        dir.join("src/handlers/users.ts"),
        r#"import { Router } from "express";
const router = Router();
router.get("/api/v1/users/:id", async (req, res) => {
  const rows = await db.query(`SELECT * FROM users WHERE id = ${req.params.id}`);
  res.json(rows);
});
"#,
    )?;

    // Planted second variant in a sibling handler: string-concatenation SQL injection
    fs::write(
        dir.join("src/handlers/orders.ts"),
        r#"import { Router } from "express";
const router = Router();
router.get("/api/v1/orders/:orderId", async (req, res) => {
  const rows = await db.query("SELECT * FROM orders WHERE id = " + req.params.orderId);
  res.json(rows);
});
"#,
    )?;

    // Safe handler: parameterized query + static query + harmless template string
    fs::write(
        dir.join("src/handlers/safe.ts"),
        r#"import { Router } from "express";
const router = Router();
router.get("/api/v1/products/:sku", async (req, res) => {
  const label = `Loading SKU ${req.params.sku}`;
  const rows = await db.query("SELECT * FROM products WHERE sku = $1", [req.params.sku]);
  const health = await db.query(`SELECT count(*) FROM products`);
  res.json({ label, rows, health });
});
"#,
    )?;

    let repo = ConfinedRepo::open(&dir)?;

    // 1. White-box route extraction across the confined repo + black-box correlation
    let routes = extract_routes_from_repo(&repo)?;
    assert_eq!(routes.len(), 3);
    let mut graph = AssetGraph::new();
    graph.upsert_node(AssetNode {
        id: "endpoint:GET:/api/v1/orders/9001".to_string(),
        kind: AssetKind::Endpoint,
        label: "GET /api/v1/orders/9001".to_string(),
        metadata: json!({"method": "GET", "path": "/api/v1/orders/9001"}),
    });
    let traffic = vec![make_traffic(
        501,
        "GET",
        "shop.local",
        "/api/v1/orders/9001?include=items",
        200,
    )];
    let jump_idx = correlate_routes_with_blackbox(&routes, &graph, &traffic);
    let order_jump = jump_idx.jump_traffic_to_source(501);
    assert_eq!(order_jump.len(), 1);
    assert_eq!(order_jump[0].route.file_path, "src/handlers/orders.ts");
    assert_eq!(
        order_jump[0]
            .captured_params
            .get("orderId")
            .map(String::as_str),
        Some("9001")
    );

    // 2. Generate Opengrep YAML rule from confirmed FindingRecord in `src/handlers/users.ts`
    let confirmed = FindingRecord {
        id: "F-SQLI-001".to_string(),
        title: "SQL Injection in user lookup".to_string(),
        severity: "high".to_string(),
        vuln_class: "CWE-89".to_string(),
        status: "verified".to_string(),
        asset_id: Some("endpoint:GET:/api/v1/users/42".to_string()),
        traffic_id: Some(500),
        summary: "Unsanitized route param interpolated into SQL query.".to_string(),
        poc_script: None,
        created_at_ms: 1_700_000_000_000,
    };
    let input = VariantFindingInput::from_finding_record(
        &confirmed,
        "src/handlers/users.ts",
        4,
        "const rows = await db.query(`SELECT * FROM users WHERE id = ${req.params.id}`);",
    );
    let rule = generate_opengrep_variant_rule(&input)?;
    assert_eq!(rule.sink_kind, VariantSinkKind::SqlInjection);
    assert_eq!(rule.languages, vec!["typescript", "javascript"]);
    let validated = parse_opengrep_rule_yaml(&rule.yaml)?;
    assert_eq!(validated.rules[0].severity, "ERROR");
    assert_eq!(validated.rules[0].metadata.cwe, "CWE-89");

    // 3. Sweep the temp repo via ConfinedRepo and verify planted variant match & safe exclusion
    let report = run_local_variant_sweep(&repo, &rule)?;
    assert_eq!(report.files_scanned, 3);
    assert_eq!(report.origin_matches, 1);
    assert_eq!(report.variant_matches, 1);
    assert_eq!(report.matches.len(), 2);

    // Newly discovered variant is sorted first (`is_origin == false`)
    let variant_hit = &report.matches[0];
    assert!(!variant_hit.is_origin);
    assert_eq!(variant_hit.file_path, "src/handlers/orders.ts");
    assert_eq!(variant_hit.line, 4);
    assert!(variant_hit.snippet.contains("SELECT * FROM orders"));

    let origin_hit = &report.matches[1];
    assert!(origin_hit.is_origin);
    assert_eq!(origin_hit.file_path, "src/handlers/users.ts");
    assert_eq!(origin_hit.line, 4);

    assert!(
        report
            .matches
            .iter()
            .all(|m| m.file_path != "src/handlers/safe.ts"),
        "safe parameterized query file must not be flagged"
    );
    Ok(())
}

#[test]
fn live_fixture_python_shell_variant_sweep_detects_planted_variant_only()
-> Result<(), Box<dyn std::error::Error>> {
    let dir = unique_temp_dir("cmdi-fixture");
    let _guard = TempDirGuard(dir.clone());
    fs::create_dir_all(dir.join("app"))?;

    fs::write(
        dir.join("app/ping.py"),
        "import subprocess\ndef ping(host):\n    return subprocess.run(f\"ping -c 1 {host}\", shell=True)\n",
    )?;
    fs::write(
        dir.join("app/backup.py"),
        "import os\ndef backup(name):\n    return os.system(\"tar -czf /tmp/\" + name)\n",
    )?;
    fs::write(
        dir.join("app/safe_exec.py"),
        "import subprocess\ndef list_files():\n    return subprocess.run([\"ls\", \"-la\"], check=True)\n",
    )?;

    let repo = ConfinedRepo::open(&dir)?;
    let input = VariantFindingInput {
        finding_id: "F-CMDI-01".to_string(),
        title: "OS Command Injection in ping endpoint".to_string(),
        severity: "critical".to_string(),
        vuln_class: "CWE-78".to_string(),
        file_path: "app/ping.py".to_string(),
        line: 3,
        sink_snippet: "return subprocess.run(f\"ping -c 1 {host}\", shell=True)".to_string(),
        language_hint: None,
        sink_kind: None,
    };

    let rule = generate_opengrep_variant_rule(&input)?;
    assert_eq!(rule.sink_kind, VariantSinkKind::ShellCommandInjection);
    assert_eq!(rule.languages, vec!["python"]);

    let report = run_local_variant_sweep(&repo, &rule)?;
    assert_eq!(report.files_scanned, 3);
    assert_eq!(report.origin_matches, 1);
    assert_eq!(report.variant_matches, 1);
    assert_eq!(report.matches[0].file_path, "app/backup.py");
    assert!(!report.matches[0].is_origin);
    assert!(
        report
            .matches
            .iter()
            .all(|m| m.file_path != "app/safe_exec.py")
    );
    Ok(())
}
