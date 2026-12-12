use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use penta_core::{AlertChannelConfig, AlertChannelKind, AlertSnapshot, EventBus, WorkspaceStore};
use penta_policy::ScopePolicy;
use penta_proxy::alerts::{AlertRetryPolicy, deliver_alert_with_retry, retry_alert_delivery};
use penta_proxy::api_import::{
    MAX_REPEATER_SEEDS, build_repeater_seeds_from_spec, import_api_schema,
};
use penta_proxy::enrich::{AutoEnricher, AutoEnricherConfig};
use serde_json::{Value, json};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;

fn sample_alert() -> AlertSnapshot {
    AlertSnapshot {
        title: "Confirmed SSRF".to_string(),
        severity: "critical".to_string(),
        vuln_class: "CWE-918".to_string(),
        asset: "api.lab.local".to_string(),
        summary: "Verified outbound metadata request blocked.".to_string(),
    }
}

async fn spawn_sequence_http_server(
    statuses: Vec<(u16, &'static str)>,
) -> Result<(std::net::SocketAddr, Arc<AtomicUsize>), Box<dyn std::error::Error>> {
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let addr = listener.local_addr()?;
    let hits = Arc::new(AtomicUsize::new(0));
    let hits_clone = Arc::clone(&hits);

    tokio::spawn(async move {
        for (status, reason) in statuses {
            let Ok((mut sock, _)) = listener.accept().await else {
                break;
            };
            hits_clone.fetch_add(1, Ordering::SeqCst);
            let mut buf = vec![0_u8; 4096];
            let _ = sock.read(&mut buf).await;
            let resp = format!(
                "HTTP/1.1 {status} {reason}\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok"
            );
            let _ = sock.write_all(resp.as_bytes()).await;
        }
    });

    Ok((addr, hits))
}

#[tokio::test]
async fn alert_retry_succeeds_on_transient_503_and_429_and_never_retries_400_or_ssrf()
-> Result<(), Box<dyn std::error::Error>> {
    let store = WorkspaceStore::open_in_memory()?;
    let alert = sample_alert();
    let fast_policy = AlertRetryPolicy {
        max_attempts: 3,
        initial_backoff_ms: 10,
        max_backoff_ms: 50,
    };

    // 1. Flaky receiver returning 503 twice then 200 -> succeeds on attempt 3
    let (flaky_addr, flaky_hits) = spawn_sequence_http_server(vec![
        (503, "Service Unavailable"),
        (503, "Service Unavailable"),
        (200, "OK"),
    ])
    .await?;
    let flaky_channel = AlertChannelConfig {
        id: "flaky-1".to_string(),
        name: "Flaky Webhook".to_string(),
        kind: AlertChannelKind::Webhook,
        endpoint_url: format!("http://{flaky_addr}/hook"),
        min_severity: "low".to_string(),
        enabled: true,
        vulnclass_include: Vec::new(),
        vulnclass_exclude: Vec::new(),
    };
    let report =
        deliver_alert_with_retry(&flaky_channel, &alert, true, &fast_policy, Some(&store)).await;
    assert!(report.delivered);
    assert_eq!(report.attempts, 3);
    assert_eq!(report.final_status, Some(200));
    assert_eq!(report.last_error, None);
    assert_eq!(flaky_hits.load(Ordering::SeqCst), 3);

    // 2. Receiver returning 429 then 204 -> retries and succeeds on attempt 2 via retry_alert_delivery
    let (rl_addr, rl_hits) =
        spawn_sequence_http_server(vec![(429, "Too Many Requests"), (204, "No Content")]).await?;
    let rl_report = retry_alert_delivery(
        &format!("http://{rl_addr}/hook"),
        &json!({ "text": "rate-limited alert" }),
        true,
        &fast_policy,
    )
    .await;
    assert!(rl_report.delivered);
    assert_eq!(rl_report.attempts, 2);
    assert_eq!(rl_report.final_status, Some(204));
    assert_eq!(rl_hits.load(Ordering::SeqCst), 2);

    // 3. Receiver returning 400 -> fails immediately on attempt 1 without retrying
    let (bad_req_addr, bad_req_hits) =
        spawn_sequence_http_server(vec![(400, "Bad Request"), (200, "OK")]).await?;
    let bad_req_channel = AlertChannelConfig {
        id: "bad-req-1".to_string(),
        name: "Bad Request Webhook".to_string(),
        kind: AlertChannelKind::Slack,
        endpoint_url: format!("http://{bad_req_addr}/hook"),
        min_severity: "low".to_string(),
        enabled: true,
        vulnclass_include: Vec::new(),
        vulnclass_exclude: Vec::new(),
    };
    let bad_req_report =
        deliver_alert_with_retry(&bad_req_channel, &alert, true, &fast_policy, Some(&store)).await;
    assert!(!bad_req_report.delivered);
    assert_eq!(bad_req_report.attempts, 1);
    assert_eq!(bad_req_report.final_status, Some(400));
    assert!(
        bad_req_report
            .last_error
            .as_deref()
            .is_some_and(|e| e.contains("400"))
    );
    assert_eq!(bad_req_hits.load(Ordering::SeqCst), 1);

    // 4. Disallowed metadata/private SSRF URL -> blocked on attempt 1 without retrying
    let ssrf_channel = AlertChannelConfig {
        id: "ssrf-1".to_string(),
        name: "Metadata SSRF".to_string(),
        kind: AlertChannelKind::Webhook,
        endpoint_url: "http://169.254.169.254/latest/meta-data/".to_string(),
        min_severity: "low".to_string(),
        enabled: true,
        vulnclass_include: Vec::new(),
        vulnclass_exclude: Vec::new(),
    };
    let ssrf_report =
        deliver_alert_with_retry(&ssrf_channel, &alert, false, &fast_policy, Some(&store)).await;
    assert!(!ssrf_report.delivered);
    assert_eq!(ssrf_report.attempts, 1);
    assert_eq!(ssrf_report.final_status, None);
    assert!(
        ssrf_report
            .last_error
            .as_deref()
            .is_some_and(|e| e.contains("SSRF"))
    );

    // 5. Loopback blocked when allow_local_webhook = false -> blocked on attempt 1 without retrying
    let local_blocked = retry_alert_delivery(
        &format!("http://{bad_req_addr}/hook"),
        &json!({ "text": "blocked" }),
        false,
        &fast_policy,
    )
    .await;
    assert!(!local_blocked.delivered);
    assert_eq!(local_blocked.attempts, 1);
    assert!(
        local_blocked
            .last_error
            .as_deref()
            .is_some_and(|e| e.contains("SSRF"))
    );

    // 6. Clamping prevents unbounded attempts or hang-inducing backoffs
    let extreme = AlertRetryPolicy {
        max_attempts: 99,
        initial_backoff_ms: 60_000,
        max_backoff_ms: 120_000,
    }
    .clamped();
    assert_eq!(extreme.max_attempts, 4);
    assert_eq!(extreme.max_backoff_ms, 5_000);
    assert_eq!(extreme.initial_backoff_ms, 5_000);

    let zero_attempts = AlertRetryPolicy {
        max_attempts: 0,
        initial_backoff_ms: 0,
        max_backoff_ms: 0,
    }
    .clamped();
    assert_eq!(zero_attempts.max_attempts, 1);

    // Recorded deliveries exist in store
    assert_eq!(store.list_alert_deliveries(10)?.len(), 3);
    Ok(())
}

#[test]
fn openapi_yaml_nested_and_cyclic_refs_and_graphql_repeater_seeds()
-> Result<(), Box<dyn std::error::Error>> {
    let openapi_yaml = r##"
openapi: "3.0.3"
info:
  title: Penta Lab API
  version: "1.0.0"
servers:
  - url: https://api.lab.local/v1
paths:
  /users:
    post:
      summary: Create user with nested and cyclic refs
      requestBody:
        required: true
        content:
          application/json:
            schema:
              $ref: "#/components/schemas/CreateUser"
      responses:
        201:
          description: Created
  /health:
    get:
      summary: Service health
      responses:
        200:
          description: OK
components:
  schemas:
    CreateUser:
      type: object
      properties:
        email:
          type: string
          format: email
        role:
          type: string
          enum: ["analyst", "admin"]
        profile:
          $ref: "#/components/schemas/Profile"
        parent:
          $ref: "#/components/schemas/CreateUser"
    Profile:
      type: object
      properties:
        display_name:
          type: string
        active:
          type: boolean
        score:
          type: integer
        tags:
          type: array
          items:
            type: string
        owner:
          $ref: "#/components/schemas/CreateUser"
"##;

    // 1. import_api_schema parses OpenAPI 3.x YAML with numeric response keys + cyclic $ref
    let imported = import_api_schema(openapi_yaml, "https://fallback.lab.local", None)?;
    assert_eq!(imported.schema_kind, "openapi");
    assert_eq!(imported.base_url, "https://api.lab.local/v1");
    assert_eq!(imported.endpoints.len(), 2);

    let post_ep = imported
        .endpoints
        .iter()
        .find(|e| e.method == "POST" && e.path == "/users")
        .ok_or("missing POST /users endpoint")?;
    let parsed_body: Value = serde_json::from_str(&post_ep.sample_body)?;
    assert_eq!(parsed_body["email"], "user@example.com");
    assert_eq!(parsed_body["role"], "analyst");
    assert_eq!(parsed_body["profile"]["display_name"], "sample");
    assert_eq!(parsed_body["profile"]["active"], true);
    assert_eq!(parsed_body["profile"]["score"], 1);
    assert_eq!(parsed_body["profile"]["tags"], json!(["sample"]));
    // Cyclic self-reference terminates safely with null instead of recursing infinitely
    assert!(parsed_body["parent"].is_null());
    assert!(parsed_body["profile"]["owner"].is_null());

    // 2. build_repeater_seeds_from_spec emits structured Repeater seeds with base_url_override
    let seeds = build_repeater_seeds_from_spec(openapi_yaml, Some("https://staging.lab.local"))?;
    assert_eq!(seeds.len(), 2);
    let post_seed = seeds
        .iter()
        .find(|s| s.method == "POST")
        .ok_or("missing POST seed")?;
    assert_eq!(post_seed.url, "https://staging.lab.local/users");
    assert!(
        post_seed
            .headers
            .iter()
            .any(|(k, v)| k.eq_ignore_ascii_case("content-type") && v == "application/json")
    );
    let seed_json: Value = serde_json::from_str(&post_seed.body)?;
    assert_eq!(seed_json["email"], "user@example.com");

    // 3. Swagger 2.0 YAML with `in: body` + `#/definitions/...`
    let swagger_yaml = r##"
swagger: "2.0"
host: legacy.lab.local
basePath: /api
schemes:
  - https
paths:
  /tokens:
    post:
      operationId: issueToken
      parameters:
        - in: body
          name: payload
          schema:
            $ref: "#/definitions/TokenRequest"
definitions:
  TokenRequest:
    type: object
    properties:
      scope:
        type: string
      ttl:
        type: integer
"##;
    let swagger_seeds = build_repeater_seeds_from_spec(swagger_yaml, None)?;
    assert_eq!(swagger_seeds.len(), 1);
    assert_eq!(swagger_seeds[0].url, "https://legacy.lab.local/api/tokens");
    let sw_body: Value = serde_json::from_str(&swagger_seeds[0].body)?;
    assert_eq!(sw_body["scope"], "sample");
    assert_eq!(sw_body["ttl"], 1);

    // 4. GraphQL introspection JSON -> parameterized query & mutation Repeater seeds
    let graphql_introspection = r#"{
        "data": {
            "__schema": {
                "queryType": { "name": "Query" },
                "mutationType": { "name": "Mutation" },
                "types": [
                    {
                        "kind": "OBJECT",
                        "name": "Query",
                        "fields": [
                            {
                                "name": "user",
                                "description": "Look up a user by ID",
                                "args": [
                                    {
                                        "name": "id",
                                        "type": {
                                            "kind": "NON_NULL",
                                            "name": null,
                                            "ofType": { "kind": "SCALAR", "name": "ID", "ofType": null }
                                        }
                                    }
                                ],
                                "type": { "kind": "OBJECT", "name": "User", "ofType": null }
                            }
                        ]
                    },
                    {
                        "kind": "OBJECT",
                        "name": "Mutation",
                        "fields": [
                            {
                                "name": "createProject",
                                "description": "Create project",
                                "args": [
                                    {
                                        "name": "input",
                                        "type": {
                                            "kind": "NON_NULL",
                                            "name": null,
                                            "ofType": { "kind": "INPUT_OBJECT", "name": "CreateProjectInput", "ofType": null }
                                        }
                                    }
                                ],
                                "type": { "kind": "OBJECT", "name": "Project", "ofType": null }
                            }
                        ]
                    },
                    {
                        "kind": "OBJECT",
                        "name": "User",
                        "fields": [
                            { "name": "id", "type": { "kind": "NON_NULL", "ofType": { "kind": "SCALAR", "name": "ID" } } },
                            { "name": "email", "type": { "kind": "SCALAR", "name": "String" } }
                        ]
                    },
                    {
                        "kind": "OBJECT",
                        "name": "Project",
                        "fields": [
                            { "name": "id", "type": { "kind": "NON_NULL", "ofType": { "kind": "SCALAR", "name": "ID" } } }
                        ]
                    },
                    {
                        "kind": "INPUT_OBJECT",
                        "name": "CreateProjectInput",
                        "inputFields": [
                            {
                                "name": "name",
                                "type": { "kind": "NON_NULL", "ofType": { "kind": "SCALAR", "name": "String" } }
                            },
                            {
                                "name": "priority",
                                "type": { "kind": "NON_NULL", "ofType": { "kind": "SCALAR", "name": "Int" } }
                            }
                        ]
                    }
                ]
            }
        }
    }"#;

    let gql_seeds =
        build_repeater_seeds_from_spec(graphql_introspection, Some("https://gql.lab.local"))?;
    assert_eq!(gql_seeds.len(), 2);

    let user_seed = gql_seeds
        .iter()
        .find(|s| s.body.contains("user("))
        .ok_or("missing parameterized GraphQL user query seed")?;
    assert_eq!(user_seed.method, "POST");
    assert_eq!(user_seed.url, "https://gql.lab.local/graphql");
    let user_payload: Value = serde_json::from_str(&user_seed.body)?;
    assert_eq!(
        user_payload["query"],
        r#"query { user(id: "sample") { id email } }"#
    );

    let mut_seed = gql_seeds
        .iter()
        .find(|s| s.body.contains("createProject("))
        .ok_or("missing parameterized GraphQL mutation seed")?;
    let mut_payload: Value = serde_json::from_str(&mut_seed.body)?;
    assert_eq!(
        mut_payload["query"],
        r#"mutation { createProject(input: { name: "sample", priority: 1 }) { id } }"#
    );

    // 5. Seed count is strictly bounded to <= MAX_REPEATER_SEEDS (256)
    let mut large_paths = serde_json::Map::new();
    for i in 0..300 {
        large_paths.insert(format!("/item/{i}"), json!({ "get": {} }));
    }
    let large_spec = json!({
        "openapi": "3.0.0",
        "servers": [{ "url": "https://api.lab.local" }],
        "paths": large_paths
    })
    .to_string();
    let bounded_seeds = build_repeater_seeds_from_spec(&large_spec, None)?;
    assert_eq!(bounded_seeds.len(), MAX_REPEATER_SEEDS);

    // 6. YAML alias-bomb expansion DoS is rejected
    let mut yaml_bomb = String::from("openapi: '3.0.0'\na: &a ['x', 'x']\nb: [");
    for i in 0..80 {
        if i > 0 {
            yaml_bomb.push_str(", ");
        }
        yaml_bomb.push_str("*a");
    }
    yaml_bomb.push_str("]\npaths: {}\n");
    assert!(build_repeater_seeds_from_spec(&yaml_bomb, None).is_err());

    Ok(())
}

#[tokio::test]
async fn auto_enricher_deduplicates_within_ttl_blocks_out_of_scope_and_re_enriches_after_ttl()
-> Result<(), Box<dyn std::error::Error>> {
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let addr = listener.local_addr()?;
    let request_hits = Arc::new(AtomicUsize::new(0));
    let hits_clone = Arc::clone(&request_hits);

    tokio::spawn(async move {
        loop {
            let Ok((mut sock, _)) = listener.accept().await else {
                break;
            };
            hits_clone.fetch_add(1, Ordering::SeqCst);
            tokio::spawn(async move {
                let mut buf = vec![0_u8; 4096];
                let _ = sock.read(&mut buf).await;
                let body = "<html><head><title>AutoEnrich Lab</title></head><body>ok</body></html>";
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nServer: penta-lab/1.0\r\nContent-Type: text/html\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                );
                let _ = sock.write_all(resp.as_bytes()).await;
            });
        }
    });

    let host_port = addr.to_string();
    let target_url = format!("http://{host_port}/dashboard");
    let scope = ScopePolicy::new(
        vec![host_port.clone(), "denied.lab.local".to_string()],
        vec!["denied.lab.local".to_string()],
        true,
    );
    let store = WorkspaceStore::open_in_memory()?;
    let bus = EventBus::new();

    let enricher = AutoEnricher::new(
        AutoEnricherConfig {
            ttl_secs: 1,
            max_cache_entries: 16,
            max_concurrency: 2,
        },
        store.clone(),
        Some(bus),
    );

    // 1. In-scope host is eligible; out-of-scope and denied hosts are rejected
    assert!(enricher.should_enrich(&host_port, &scope));
    assert!(!enricher.should_enrich("outside.example.com", &scope));
    assert!(!enricher.should_enrich("denied.lab.local", &scope));
    assert!(!enricher.should_enrich("169.254.169.254", &scope));

    // Out-of-scope and denied URLs return None without making requests
    assert!(
        enricher
            .enrich_if_needed("http://outside.example.com/", &scope)
            .await
            .is_none()
    );
    assert!(
        enricher
            .enrich_if_needed("http://denied.lab.local/", &scope)
            .await
            .is_none()
    );
    assert_eq!(request_hits.load(Ordering::SeqCst), 0);

    // 2. First enrichment of allowed loopback host succeeds
    let first = enricher
        .enrich_if_needed(&target_url, &scope)
        .await
        .ok_or("expected first enrichment to execute")??;
    assert_eq!(first.status_code, Some(200));
    assert_eq!(first.title.as_deref(), Some("AutoEnrich Lab"));
    assert_eq!(first.server_header.as_deref(), Some("penta-lab/1.0"));
    assert_eq!(request_hits.load(Ordering::SeqCst), 1);
    assert_eq!(enricher.cached_host_count(), 1);

    // 3. Duplicate call within TTL is skipped
    assert!(!enricher.should_enrich(&host_port, &scope));
    let duplicate = enricher
        .enrich_if_needed(&format!("http://{host_port}/other-path"), &scope)
        .await;
    assert!(duplicate.is_none());
    assert_eq!(request_hits.load(Ordering::SeqCst), 1);

    // 4. After TTL expires, host is eligible again and re-enriches cleanly
    tokio::time::sleep(Duration::from_millis(1_100)).await;
    assert!(enricher.should_enrich(&host_port, &scope));
    let second = enricher
        .enrich_if_needed(&target_url, &scope)
        .await
        .ok_or("expected enrichment after TTL expiry")??;
    assert_eq!(second.status_code, Some(200));
    assert_eq!(request_hits.load(Ordering::SeqCst), 2);

    // 5. Loopback host is blocked when allow_loopback_lab = false
    let non_lab_scope = ScopePolicy::new(vec![host_port.clone()], vec![], false);
    assert!(!enricher.should_enrich(&host_port, &non_lab_scope));
    assert!(
        enricher
            .enrich_if_needed(&target_url, &non_lab_scope)
            .await
            .is_none()
    );

    Ok(())
}
