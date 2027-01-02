use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use domain::{
    AlertChannelKind, AlertOutcome, AssetInterceptRuleRecord, AssetKind, AssetNode, EventBus,
    FindingRecord, VerdictSource, WorkspaceStore,
};
use policy::{ScopePolicy, ScopeProtocol, ScopeRule, ScopeRuleKind, ScopeRuleSpec};
use proxy::ProxyPipelineControls;
use proxy::alerts::{
    AlertRetryPolicy, NewAlertChannel, add_alert_channel, alert_channels, deliver_new_findings,
    reset_alert_channels, send_test_alert, sync_alert_channels,
};
use proxy::api_import::{MAX_REPEATER_SEEDS, build_repeater_seeds_from_spec, import_api_schema};
use proxy::enrich::{AutoEnricher, AutoEnricherConfig, enrich_asset_target};
use proxy::secret_folder;
use serde_json::{Value, json};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;

/// A webhook that answers each request with the next of `statuses`, then 200, and keeps the
/// bodies it was sent. It takes a message whose status is [`NO_ANSWER`] and says nothing.
async fn webhook(
    statuses: &[u16],
) -> Result<(String, Arc<Mutex<Vec<String>>>), Box<dyn std::error::Error>> {
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let address = format!("http://{}/hook/S3CRET", listener.local_addr()?);
    let got = Arc::new(Mutex::new(Vec::new()));
    let (kept, statuses) = (Arc::clone(&got), statuses.to_vec());
    tokio::spawn(async move {
        let mut statuses = statuses.into_iter();
        let mut silent = Vec::new();
        while let Ok((mut sock, _)) = listener.accept().await {
            let mut request = Vec::new();
            let mut buf = vec![0_u8; 4096];
            // Headers and body may come apart; the body is one JSON object.
            while !String::from_utf8_lossy(&request).trim_end().ends_with('}') {
                match sock.read(&mut buf).await {
                    Ok(n) if n > 0 => request.extend_from_slice(&buf[..n]),
                    _ => break,
                }
            }
            let request = String::from_utf8_lossy(&request).into_owned();
            let body = request.split_once("\r\n\r\n").map(|(_, body)| body);
            if let Ok(mut kept) = kept.lock() {
                kept.push(body.unwrap_or_default().to_string());
            }
            let status = statuses.next().unwrap_or(200);
            if status == NO_ANSWER {
                silent.push(sock);
                continue;
            }
            let wait = if status == 429 {
                "Retry-After: 1\r\n"
            } else {
                ""
            };
            let answer = format!(
                "HTTP/1.1 {status} X\r\nLocation: /elsewhere\r\n{wait}Content-Length: 2\r\n\
                 Connection: close\r\n\r\nok"
            );
            let _ = sock.write_all(answer.as_bytes()).await;
        }
    });
    Ok((address, got))
}

fn hits(got: &Mutex<Vec<String>>) -> Vec<String> {
    got.lock().map(|got| got.clone()).unwrap_or_default()
}

fn channel(address: &str) -> NewAlertChannel {
    NewAlertChannel {
        name: "team".to_string(),
        kind: AlertChannelKind::Webhook,
        address: address.to_string().into(),
        min_severity: "high".to_string(),
        only: Vec::new(),
        except: Vec::new(),
    }
}

fn record(store: &WorkspaceStore, id: &str, severity: &str) -> Result<(), domain::StoreError> {
    let finding = FindingRecord {
        id: id.to_string(),
        title: format!("Finding {id}"),
        severity: severity.to_string(),
        vuln_class: "CWE-918".to_string(),
        status: "candidate".to_string(),
        asset_id: Some("origin:shop.test".to_string()),
        traffic_id: None,
        summary: "the answer said hunter2".to_string(),
        poc_script: None,
        created_at_ms: 1,
    };
    store.upsert_finding(&finding, VerdictSource::Scan)?;
    Ok(())
}

fn lab() -> ScopePolicy {
    ScopePolicy::new(vec![], vec![], true)
}

const FAST: AlertRetryPolicy = AlertRetryPolicy {
    max_attempts: 3,
    initial_backoff_ms: 5,
    max_backoff_ms: 20,
    answer_within_ms: 5_000,
};
const NO_ANSWER: u16 = 0;

#[tokio::test]
async fn a_finding_is_told_of_once_at_each_severity_from_the_chosen_one()
-> Result<(), Box<dyn std::error::Error>> {
    let folder = tempfile::tempdir()?;
    let store = WorkspaceStore::open(folder.path().join("workspace.sqlite"))?;
    // Recorded while nobody asked to be told.
    record(&store, "before", "critical")?;
    // It fails twice before it takes the message.
    let (address, got) = webhook(&[503, 429]).await?;
    add_alert_channel(&store, &lab(), channel(&address))?;
    record(&store, "first", "high")?;
    record(&store, "minor", "medium")?;
    let started = std::time::Instant::now();
    let sent = deliver_new_findings(&store, &lab(), &FAST).await?;
    assert!(
        started.elapsed() >= Duration::from_secs(1),
        "the wait the service asked for was not kept"
    );
    assert_eq!(sent.len(), 1);
    assert_eq!(sent[0].status, AlertOutcome::Sent, "{}", sent[0].error_text);
    let bodies = hits(&got);
    assert_eq!(bodies.len(), 3, "two refusals and the one taken");
    assert!(bodies[2].contains("Finding first") && bodies[2].contains("shop.test"));
    assert!(!bodies[2].contains("hunter2"), "{}", bodies[2]);

    // A second scan finds both again.
    record(&store, "first", "high")?;
    record(&store, "minor", "medium")?;
    assert!(
        deliver_new_findings(&store, &lab(), &FAST)
            .await?
            .is_empty()
    );
    // One turns out worse, and is found so again, also after a scan that thought less of it.
    for severity in ["critical", "critical", "low", "critical"] {
        record(&store, "minor", severity)?;
        deliver_new_findings(&store, &lab(), &FAST).await?;
    }
    let bodies = hits(&got);
    assert_eq!(bodies.len(), 4, "{bodies:?}");
    assert!(bodies[3].contains("Finding minor") && bodies[3].contains("critical"));

    // The address is in no file of the workspace, and no record of a delivery shows it.
    for file in std::fs::read_dir(folder.path())? {
        let file = file?.path();
        if file.is_file() {
            let held = std::fs::read(&file)?;
            let held = held.windows(6).any(|part| part == b"S3CRET");
            assert!(!held, "{}", file.display());
        }
    }
    Ok(())
}

#[tokio::test]
async fn a_new_workspace_at_an_old_path_tells_nobody() -> Result<(), Box<dyn std::error::Error>> {
    let folder = tempfile::tempdir()?;
    let path = folder.path().join("ws");
    std::fs::create_dir(&path)?;
    let (address, got) = webhook(&[]).await?;
    let store = WorkspaceStore::open(path.join("workspace.sqlite"))?;
    add_alert_channel(&store, &lab(), channel(&address))?;
    drop(store);
    std::fs::remove_dir_all(&path)?;
    std::fs::create_dir(&path)?;

    let store = WorkspaceStore::open(path.join("workspace.sqlite"))?;
    assert!(alert_channels(&store)?.is_empty());
    sync_alert_channels(&store)?;
    record(&store, "other-client", "critical")?;
    assert!(
        deliver_new_findings(&store, &lab(), &FAST)
            .await?
            .is_empty()
    );
    assert!(hits(&got).is_empty());
    Ok(())
}

#[tokio::test]
async fn a_message_that_may_have_arrived_or_was_redirected_is_not_sent_again()
-> Result<(), Box<dyn std::error::Error>> {
    let folder = tempfile::tempdir()?;
    let store = WorkspaceStore::open(folder.path().join("workspace.sqlite"))?;
    let (address, got) = webhook(&[NO_ANSWER, 302]).await?;
    add_alert_channel(&store, &lab(), channel(&address))?;
    record(&store, "slow", "high")?;
    let impatient = AlertRetryPolicy {
        answer_within_ms: 500,
        ..FAST
    };
    let sent = deliver_new_findings(&store, &lab(), &impatient).await?;
    assert_eq!(sent[0].status, AlertOutcome::Unsure);
    assert_eq!(hits(&got).len(), 1);

    record(&store, "redirected", "high")?;
    let sent = deliver_new_findings(&store, &lab(), &FAST).await?;
    assert_eq!(sent[0].status, AlertOutcome::Failed);
    assert_eq!(sent[0].http_status, Some(302));
    assert_eq!(hits(&got).len(), 2, "the redirect was followed");

    // DingTalk says in the body whether it took the message, and this body says nothing.
    let ding = NewAlertChannel {
        name: "ding".to_string(),
        kind: AlertChannelKind::DingTalk,
        ..channel(&address)
    };
    let channels = add_alert_channel(&store, &lab(), ding)?;
    let test = send_test_alert(&store, &lab(), &channels[1].id).await?;
    assert_eq!(test.status, AlertOutcome::Unsure);
    Ok(())
}

#[tokio::test]
async fn messages_cut_off_are_listed_as_that_at_once() -> Result<(), Box<dyn std::error::Error>> {
    let folder = tempfile::tempdir()?;
    let store = WorkspaceStore::open(folder.path().join("workspace.sqlite"))?;
    let (address, got) = webhook(&[NO_ANSWER]).await?;
    add_alert_channel(&store, &lab(), channel(&address))?;
    record(&store, "first", "high")?;
    record(&store, "second", "high")?;
    let sending = store.clone();
    let sending = tokio::spawn(async move { deliver_new_findings(&sending, &lab(), &FAST).await });
    until("the first message", || hits(&got).len() == 1).await?;
    sending.abort();
    assert!(sending.await.is_err());
    let listed = store.list_alert_deliveries(5)?;
    assert_eq!(listed.len(), 2);
    assert!(listed.iter().all(|one| one.status == AlertOutcome::Unsure));
    Ok(())
}

#[test]
fn a_damaged_channel_file_is_told_of_and_can_be_set_aside() -> Result<(), Box<dyn std::error::Error>>
{
    let folder = tempfile::tempdir()?;
    let store = WorkspaceStore::open(folder.path().join("workspace.sqlite"))?;
    let new = || channel("https://hooks.slack.com/services/S3CRET");
    add_alert_channel(&store, &lab(), new())?;
    assert!(reset_alert_channels(&store).is_err(), "nothing is damaged");
    let kept = secret_folder(folder.path())
        .ok_or("no secrets folder")?
        .join(".penta-vault-alert-channels.json");
    std::fs::write(&kept, "[{\"endpoint_url\": \"S3CRET")?;

    let said = alert_channels(&store).err().ok_or("it was read")?;
    assert!(
        said.contains("damaged") && !said.contains("S3CRET"),
        "{said}"
    );
    assert!(add_alert_channel(&store, &lab(), new()).is_err());
    let aside = reset_alert_channels(&store)?;
    assert!(std::fs::read_to_string(aside)?.contains("S3CRET"));
    assert!(alert_channels(&store)?.is_empty());
    assert_eq!(add_alert_channel(&store, &lab(), new())?.len(), 1);
    Ok(())
}

#[tokio::test]
async fn a_workspace_kept_local_sends_no_alert() -> Result<(), Box<dyn std::error::Error>> {
    let folder = tempfile::tempdir()?;
    let store = WorkspaceStore::open(folder.path().join("workspace.sqlite"))?;
    let (address, got) = webhook(&[]).await?;
    let channels = add_alert_channel(&store, &lab(), channel(&address))?;
    store.set_local_only(true)?;
    record(&store, "first", "high")?;
    let held = deliver_new_findings(&store, &lab(), &FAST).await?;
    assert_eq!(held[0].status, AlertOutcome::Held);
    let test = send_test_alert(&store, &lab(), &channels[0].id).await?;
    assert_eq!(test.status, AlertOutcome::Held);
    assert!(hits(&got).is_empty());
    Ok(())
}

#[tokio::test]
async fn an_alert_goes_to_no_private_or_metadata_address() -> Result<(), Box<dyn std::error::Error>>
{
    let folder = tempfile::tempdir()?;
    let store = WorkspaceStore::open(folder.path().join("workspace.sqlite"))?;
    let (address, got) = webhook(&[]).await?;
    let outside = ScopePolicy::new(vec![], vec![], false);
    for refused in [
        "http://169.254.169.254/latest/meta-data/",
        "http://10.0.0.5/hook",
        "http://[::ffff:192.168.1.1]/hook",
        "file:///etc/passwd",
        "http://hooks.example.com/hook",
        &address,
    ] {
        let added = add_alert_channel(&store, &outside, channel(refused));
        assert!(added.is_err(), "{refused}");
    }
    // A name tells only when it is looked up, at the send.
    let named = address.replace("127.0.0.1", "localhost");
    let channels = add_alert_channel(&store, &outside, channel(&named))?;
    let test = send_test_alert(&store, &outside, &channels[0].id).await?;
    assert_eq!(test.status, AlertOutcome::Failed);
    assert!(!test.error_text.contains("S3CRET"), "{}", test.error_text);
    // Nor one the workspace excludes or denies.
    let exclude = ScopeRule::try_from(ScopeRuleSpec {
        kind: ScopeRuleKind::Exclude,
        enabled: true,
        protocol: ScopeProtocol::Any,
        host: "localhost".to_string(),
        host_regex: false,
        port: None,
        path: "/hook".to_string(),
    })?;
    let excluding = lab().with_rules(vec![exclude]);
    assert!(add_alert_channel(&store, &excluding, channel(&named)).is_err());
    let test = send_test_alert(&store, &excluding, &channels[0].id).await?;
    assert_eq!(test.status, AlertOutcome::Failed);
    let denied = ScopePolicy::new(vec![], vec!["localhost".to_string()], true);
    let test = send_test_alert(&store, &denied, &channels[0].id).await?;
    assert_eq!(test.status, AlertOutcome::Failed);
    assert!(hits(&got).is_empty());
    Ok(())
}

#[tokio::test]
async fn stop_all_drops_the_retries_and_not_the_next_finding()
-> Result<(), Box<dyn std::error::Error>> {
    let folder = tempfile::tempdir()?;
    let store = WorkspaceStore::open(folder.path().join("workspace.sqlite"))?;
    let (address, got) = webhook(&[503]).await?;
    add_alert_channel(&store, &lab(), channel(&address))?;
    record(&store, "first", "high")?;
    record(&store, "second", "high")?;
    let (sending, slow) = (
        store.clone(),
        AlertRetryPolicy {
            initial_backoff_ms: 5_000,
            max_backoff_ms: 5_000,
            ..FAST
        },
    );
    let sending = tokio::spawn(async move { deliver_new_findings(&sending, &lab(), &slow).await });
    until("the first try", || hits(&got).len() == 1).await?;
    policy::stop::stop_all(Duration::from_secs(3)).await;
    let stopped = tokio::time::timeout(Duration::from_secs(3), sending).await???;
    assert!(
        stopped
            .iter()
            .all(|sent| sent.status == AlertOutcome::Stopped)
    );
    assert_eq!((stopped.len(), hits(&got).len()), (2, 1));

    record(&store, "third", "high")?;
    let sent = deliver_new_findings(&store, &lab(), &FAST).await?;
    assert_eq!(sent[0].status, AlertOutcome::Sent);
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
    let seeds =
        build_repeater_seeds_from_spec(openapi_yaml, Some("https://staging.lab.local"))?.seeds;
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
    let swagger_seeds = build_repeater_seeds_from_spec(swagger_yaml, None)?.seeds;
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
        build_repeater_seeds_from_spec(graphql_introspection, Some("https://gql.lab.local"))?.seeds;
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
    let bounded_seeds = build_repeater_seeds_from_spec(&large_spec, None)?.seeds;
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

    // 1. Out-of-scope and denied URLs return None without making requests
    assert!(
        enricher
            .enrich_if_needed("http://outside.example.com/", &scope, None)
            .await
            .is_none()
    );
    assert!(
        enricher
            .enrich_if_needed("http://denied.lab.local/", &scope, None)
            .await
            .is_none()
    );
    assert_eq!(request_hits.load(Ordering::SeqCst), 0);

    // 2. First enrichment of allowed loopback host succeeds
    let first = enricher
        .enrich_if_needed(&target_url, &scope, None)
        .await
        .ok_or("expected first enrichment to execute")??;
    assert_eq!(first.status_code, Some(200));
    assert_eq!(first.title.as_deref(), Some("AutoEnrich Lab"));
    assert_eq!(first.server_header.as_deref(), Some("penta-lab/1.0"));
    assert_eq!(request_hits.load(Ordering::SeqCst), 1);
    assert_eq!(enricher.cached_host_count(), 1);

    // 3. Duplicate call within TTL is skipped
    let duplicate = enricher
        .enrich_if_needed(&format!("http://{host_port}/other-path"), &scope, None)
        .await;
    assert!(duplicate.is_none());
    assert_eq!(request_hits.load(Ordering::SeqCst), 1);

    // 4. After TTL expires, host is eligible again and re-enriches cleanly
    tokio::time::sleep(Duration::from_millis(1_100)).await;
    let second = enricher
        .enrich_if_needed(&target_url, &scope, None)
        .await
        .ok_or("expected enrichment after TTL expiry")??;
    assert_eq!(second.status_code, Some(200));
    assert_eq!(request_hits.load(Ordering::SeqCst), 2);

    // 5. Loopback host is blocked when allow_loopback_lab = false
    let non_lab_scope = ScopePolicy::new(vec![host_port.clone()], vec![], false);
    assert!(
        enricher
            .enrich_if_needed(&target_url, &non_lab_scope, None)
            .await
            .is_none()
    );

    Ok(())
}

/// A loopback page that counts the requests it was sent; with `answer` off it never replies.
async fn counted_server(
    answer: bool,
) -> Result<(u16, Arc<AtomicUsize>), Box<dyn std::error::Error>> {
    counted_server_on("127.0.0.1:0", answer).await
}

async fn counted_server_on(
    at: &str,
    answer: bool,
) -> Result<(u16, Arc<AtomicUsize>), Box<dyn std::error::Error>> {
    let listener = TcpListener::bind(at).await?;
    let port = listener.local_addr()?.port();
    let hits = Arc::new(AtomicUsize::new(0));
    let counted = Arc::clone(&hits);
    tokio::spawn(async move {
        while let Ok((mut sock, _)) = listener.accept().await {
            let counted = Arc::clone(&counted);
            tokio::spawn(async move {
                let mut buf = vec![0_u8; 4096];
                let _ = sock.read(&mut buf).await;
                counted.fetch_add(1, Ordering::SeqCst);
                if answer {
                    let _ = sock
                        .write_all(
                            b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok",
                        )
                        .await;
                } else {
                    std::future::pending::<()>().await;
                }
            });
        }
    });
    Ok((port, hits))
}

fn origin(url: String) -> AssetNode {
    AssetNode {
        id: url.clone(),
        kind: AssetKind::Origin,
        label: url,
        metadata: json!({}),
    }
}

/// Watches `store` one host at a time, so hosts are done in the order they were written.
fn watch(store: &WorkspaceStore, scope: ScopePolicy) -> tokio::task::JoinHandle<()> {
    let enricher = AutoEnricher::new(
        AutoEnricherConfig {
            max_concurrency: 1,
            ..AutoEnricherConfig::default()
        },
        store.clone(),
        None,
    );
    tokio::spawn(enricher.watch(store.watch_assets(), move || {
        std::future::ready(Some((scope.clone(), ProxyPipelineControls::default())))
    }))
}

async fn until(what: &str, done: impl Fn() -> bool) -> Result<(), String> {
    tokio::time::timeout(Duration::from_secs(10), async {
        while !done() {
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    })
    .await
    .map_err(|_| format!("{what}: not within 10 s"))
}

#[tokio::test]
async fn new_assets_are_enriched_once_and_only_where_scope_and_rules_allow()
-> Result<(), Box<dyn std::error::Error>> {
    let (new, new_hits) = counted_server(true).await?;
    // A host the scope does not name, on the other loopback address.
    let (other, other_hits) = counted_server_on("[::1]:0", true).await?;
    let (blocked, blocked_hits) = counted_server(true).await?;
    let (last, last_hits) = counted_server(true).await?;
    let store = WorkspaceStore::open_in_memory()?;
    store.upsert_asset_intercept_rule(&AssetInterceptRuleRecord {
        id: "r".to_string(),
        name: "r".to_string(),
        enabled: true,
        match_kind: "host".to_string(),
        pattern: "localhost".to_string(),
        action: "block".to_string(),
        created_at_ms: 1,
    })?;
    let allow = vec!["127.0.0.1".to_string(), "localhost".to_string()];
    let watching = watch(&store, ScopePolicy::new(allow, vec![], true));

    for url in [
        format!("http://127.0.0.1:{new}/a"),
        format!("http://127.0.0.1:{new}/b"),
        format!("http://[::1]:{other}/"),
        format!("http://localhost:{blocked}/"),
        format!("http://127.0.0.1:{last}/"),
    ] {
        store.upsert_asset(&origin(url), 1)?;
    }
    until("the last host", || last_hits.load(Ordering::SeqCst) == 1).await?;
    // The same host again, behind everything the enricher wrote itself.
    let (end, end_hits) = counted_server(true).await?;
    store.upsert_asset(&origin(format!("http://127.0.0.1:{new}/c")), 1)?;
    store.upsert_asset(&origin(format!("http://127.0.0.1:{end}/")), 1)?;
    until("the end marker", || end_hits.load(Ordering::SeqCst) == 1).await?;

    assert_eq!(new_hits.load(Ordering::SeqCst), 1);
    assert_eq!(other_hits.load(Ordering::SeqCst), 0, "out of scope");
    assert_eq!(blocked_hits.load(Ordering::SeqCst), 0, "blocked host");
    assert_eq!(last_hits.load(Ordering::SeqCst), 1);
    watching.abort();
    Ok(())
}

#[tokio::test]
async fn the_passive_only_lock_holds_back_the_unasked_send()
-> Result<(), Box<dyn std::error::Error>> {
    let (port, hits) = counted_server(true).await?;
    let enricher = AutoEnricher::new(
        AutoEnricherConfig::default(),
        WorkspaceStore::open_in_memory()?,
        None,
    );
    let locked =
        ScopePolicy::new(vec!["127.0.0.1".to_string()], vec![], true).with_passive_only_lock(true);
    let url = format!("http://127.0.0.1:{port}/");
    assert!(
        enricher
            .enrich_if_needed(&url, &locked, None)
            .await
            .is_none()
    );
    assert_eq!(hits.load(Ordering::SeqCst), 0);
    Ok(())
}

#[tokio::test]
async fn stop_all_ends_the_send_under_way_and_what_waits_behind_it()
-> Result<(), Box<dyn std::error::Error>> {
    let (hung, hung_hits) = counted_server(false).await?;
    let (waiting, waiting_hits) = counted_server(true).await?;
    let store = WorkspaceStore::open_in_memory()?;
    let watching = watch(
        &store,
        ScopePolicy::new(vec!["127.0.0.1".to_string()], vec![], true),
    );
    store.upsert_asset(&origin(format!("http://127.0.0.1:{hung}/")), 1)?;
    store.upsert_asset(&origin(format!("http://127.0.0.1:{waiting}/")), 1)?;
    until("the first send", || hung_hits.load(Ordering::SeqCst) == 1).await?;

    policy::stop::stop_all(Duration::from_secs(3)).await;
    tokio::time::timeout(Duration::from_secs(5), watching).await??;
    assert_eq!(waiting_hits.load(Ordering::SeqCst), 0);
    Ok(())
}

#[tokio::test]
async fn an_unanswered_probe_keeps_what_an_earlier_one_found()
-> Result<(), Box<dyn std::error::Error>> {
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let port = listener.local_addr()?.port();
    drop(listener);
    let store = WorkspaceStore::open_in_memory()?;
    let id = format!("origin:127.0.0.1:{port}");
    let mut known = origin(id.clone());
    known.metadata = json!({ "title": "Shop", "missing_security_headers": ["x-frame-options"] });
    store.upsert_asset(&known, 1)?;
    let policy = ScopePolicy::new(vec!["127.0.0.1".into()], vec![], true);
    enrich_asset_target(
        &format!("http://127.0.0.1:{port}"),
        &policy,
        &store,
        None,
        None,
    )
    .await?;
    let kept = store.asset(&id)?.ok_or("the asset")?.metadata;
    assert_eq!(kept["title"], "Shop");
    assert_eq!(kept["missing_security_headers"], json!(["x-frame-options"]));
    assert!(kept.get("status_code").is_none(), "{kept}");
    assert_eq!(kept["resolved_ips"], json!(["127.0.0.1"]));
    Ok(())
}
