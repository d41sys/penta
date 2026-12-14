//! Repeater group sends: the requests of a tab group in order over one HTTP/1.1 connection, in
//! order over a connection each, or together through the last-byte race engine.
//!
//! Every request is scope-checked, DNS-pinned and recorded in history, as a single send is.

use std::time::{Duration, Instant};

use penta_core::WorkspaceStore;
use penta_policy::{ActionRisk, PolicyDecision, ScopePolicy};
use serde::{Deserialize, Serialize};
use url::Url;

use crate::egress::{HookHttpRequest, validate_request_target_path};
use crate::race::run_last_byte_race;
use crate::raw_http::{RawReadError, RawTarget, record_exchange, serialize_request};
use crate::replay::{ReplayOptions, ReplayRequest, replay_with_options};

/// How a group's requests go out.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum GroupSendMode {
    /// One after another on one kept-alive HTTP/1.1 connection; every request must go to the
    /// same origin.
    SingleConnection,
    /// One after another, each on its own connection.
    SeparateConnections,
    /// All at once, their last bytes released together (the race engine).
    Parallel,
}

/// What became of one request of a group, in the group's order.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GroupSendOutcome {
    pub index: usize,
    pub status_code: Option<u16>,
    /// The history row of the exchange.
    pub traffic_id: Option<i64>,
    pub duration_ms: u64,
    pub error: Option<String>,
}

impl GroupSendOutcome {
    fn failed(index: usize, error: String) -> Self {
        Self {
            index,
            status_code: None,
            traffic_id: None,
            duration_ms: 0,
            error: Some(error),
        }
    }
}

/// How long one response of a group may take.
const GROUP_RESPONSE_TIMEOUT: Duration = Duration::from_secs(60);

/// Whether `text` holds a `{{vault:…}}` placeholder.
#[must_use]
pub fn text_has_vault_placeholders(text: &str) -> bool {
    !penta_protect::extract_vault_handles(text).is_empty()
}

/// Whether the request's URL, headers or body hold a `{{vault:…}}` placeholder.
#[must_use]
pub fn has_vault_placeholders(req: &ReplayRequest) -> bool {
    text_has_vault_placeholders(&req.url)
        || req
            .headers
            .iter()
            .any(|(_, v)| text_has_vault_placeholders(v))
        || text_has_vault_placeholders(&String::from_utf8_lossy(&req.body))
}

fn risk_of(req: &ReplayRequest) -> ActionRisk {
    match req.method.to_ascii_uppercase().as_str() {
        "GET" | "HEAD" | "OPTIONS" => ActionRisk::Passive,
        _ => ActionRisk::Active,
    }
}

/// Send `requests` as `mode` says. A request that fails does not stop the ones after it, except
/// on a single connection the server closed, where the rest are reported as not sent.
pub async fn send_group(
    requests: &[ReplayRequest],
    mode: GroupSendMode,
    policy: &ScopePolicy,
    store: &WorkspaceStore,
    options: ReplayOptions<'_>,
) -> Vec<GroupSendOutcome> {
    if mode != GroupSendMode::SingleConnection
        && options.vault_broker.is_some()
        && requests.iter().any(has_vault_placeholders)
    {
        // Each of these sends is redacted with its own secrets only, so a secret echoed in
        // another request's response would be recorded.
        return (0..requests.len())
            .map(|i| {
                GroupSendOutcome::failed(
                    i,
                    "vault placeholders are filled in a group sent over one connection only".into(),
                )
            })
            .collect();
    }
    match mode {
        GroupSendMode::SeparateConnections => {
            let mut out = Vec::with_capacity(requests.len());
            for (index, req) in requests.iter().enumerate() {
                out.push(
                    match replay_with_options(req, policy, store, options.clone()).await {
                        Ok(resp) => GroupSendOutcome {
                            index,
                            status_code: Some(resp.status_code),
                            traffic_id: Some(resp.traffic_id),
                            duration_ms: resp.duration_ms,
                            error: None,
                        },
                        Err(e) => GroupSendOutcome::failed(index, e.to_string()),
                    },
                );
            }
            out
        }
        GroupSendMode::Parallel => {
            if requests.len() == 1 {
                return Box::pin(send_group(
                    requests,
                    GroupSendMode::SeparateConnections,
                    policy,
                    store,
                    options,
                ))
                .await;
            }
            match run_last_byte_race(
                requests,
                policy,
                store,
                options.blobs,
                options.bus,
                options.routing,
                GROUP_RESPONSE_TIMEOUT,
            )
            .await
            {
                Ok(report) => {
                    let mut out: Vec<GroupSendOutcome> = report
                        .outcomes
                        .into_iter()
                        .map(|o| GroupSendOutcome {
                            index: o.index,
                            status_code: o.status_code,
                            traffic_id: o.traffic_id,
                            duration_ms: o.response_ms,
                            error: o.error,
                        })
                        .collect();
                    out.sort_by_key(|o| o.index);
                    out
                }
                Err(e) => (0..requests.len())
                    .map(|i| GroupSendOutcome::failed(i, e.to_string()))
                    .collect(),
            }
        }
        GroupSendMode::SingleConnection => {
            single_connection(requests, policy, store, &options).await
        }
    }
}

async fn single_connection(
    requests: &[ReplayRequest],
    policy: &ScopePolicy,
    store: &WorkspaceStore,
    options: &ReplayOptions<'_>,
) -> Vec<GroupSendOutcome> {
    let all_failed = |why: String| -> Vec<GroupSendOutcome> {
        (0..requests.len())
            .map(|i| GroupSendOutcome::failed(i, why.clone()))
            .collect()
    };
    let Some(first) = requests.first() else {
        return Vec::new();
    };
    let origin = |req: &ReplayRequest| Url::parse(&req.url).ok().map(|u| u.origin());
    let Some(first_origin) = origin(first) else {
        return all_failed(format!("'{}' is not a URL", first.url));
    };
    if requests
        .iter()
        .any(|r| origin(r).as_ref() != Some(&first_origin))
    {
        return all_failed(
            "a single connection carries requests to one origin; these go to several".into(),
        );
    }
    // Every request is scope-checked before anything is sent.
    for req in requests {
        if let PolicyDecision::Deny { reason } | PolicyDecision::RequireApproval { reason } =
            policy.evaluate_url(&req.url, risk_of(req))
        {
            return all_failed(reason);
        }
    }
    let risk = if requests.iter().any(|r| risk_of(r) == ActionRisk::Active) {
        ActionRisk::Active
    } else {
        ActionRisk::Passive
    };
    let target = match RawTarget::resolve(&first.url, policy, risk).await {
        Ok(t) => t.routed(options.routing),
        Err(e) => return all_failed(e.to_string()),
    };
    if let Some(pipeline) = options.pipeline
        && let Err(reason) =
            pipeline.check_asset_intercept(&target.host_port, Some(target.addr.ip()))
    {
        return all_failed(reason);
    }
    // One lease for the connection's life, as a single send holds one for its request.
    let _lease = match options.pipeline {
        Some(pipeline) => match pipeline.acquire_lease(&target.host_port, options.actor_label) {
            Ok(guard) => guard,
            Err(reason) => return all_failed(reason),
        },
        None => None,
    };
    let mut conn = match target.connect().await {
        Ok(c) => c,
        Err(e) => return all_failed(e.to_string()),
    };
    // Every request is prepared first, so each response can be scrubbed of the secrets of
    // the whole group: a server may echo request 1's secret in response 3.
    let prepared: Vec<Result<Prepared, String>> = requests
        .iter()
        .map(|r| prepare(r, policy, options))
        .collect();
    let redactors: Vec<&penta_protect::ResponseRedactor> = prepared
        .iter()
        .filter_map(|p| p.as_ref().ok()?.injected.as_ref())
        .map(|i| &i.redactor)
        .collect();
    let mut out = Vec::with_capacity(requests.len());
    let mut closed_after: Option<usize> = None;
    for (index, prepared) in prepared.iter().enumerate() {
        if let Some(n) = closed_after {
            out.push(GroupSendOutcome::failed(
                index,
                format!("not sent: the server closed the connection after request {n}"),
            ));
            continue;
        }
        let Prepared {
            record: req, wire, ..
        } = match prepared {
            Ok(prepared) => prepared,
            Err(e) => {
                out.push(GroupSendOutcome::failed(index, e.clone()));
                continue;
            }
        };
        let bytes = match serialize_request(wire, &target) {
            Ok(b) => b,
            Err(e) => {
                out.push(GroupSendOutcome::failed(index, e.to_string()));
                continue;
            }
        };
        if let Some(pipeline) = options.pipeline {
            pipeline.pace_egress(&target.host_port).await;
        }
        let started = Instant::now();
        if let Err(e) = conn.write(&bytes).await {
            out.push(GroupSendOutcome::failed(index, e.to_string()));
            closed_after = Some(index);
            continue;
        }
        let head_only = req.method.eq_ignore_ascii_case("HEAD");
        let resp = match conn.read_response(GROUP_RESPONSE_TIMEOUT, head_only).await {
            Ok(resp) => resp,
            Err(e) => {
                out.push(GroupSendOutcome::failed(
                    index,
                    match e {
                        RawReadError::Timeout => "the response timed out".to_string(),
                        RawReadError::Closed => {
                            "the server closed the connection before a complete response"
                                .to_string()
                        }
                        RawReadError::Invalid(why) => format!("invalid response: {why}"),
                    },
                ));
                closed_after = Some(index + 1);
                continue;
            }
        };
        let duration_ms = u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX);
        let mut resp = resp;
        for redactor in &redactors {
            crate::redact_response_with_vault(redactor, &mut resp.headers, &mut resp.body);
        }
        if let Some(pipeline) = options.pipeline {
            pipeline.record_egress_status(&target.host_port, resp.status);
        }
        if resp
            .headers
            .get("connection")
            .is_some_and(|v| v.eq_ignore_ascii_case("close"))
        {
            closed_after = Some(index + 1);
        }
        out.push(
            match record_exchange(
                store,
                options.blobs,
                options.bus,
                options.tool_source.clone(),
                &target,
                req,
                &resp,
                duration_ms,
            ) {
                Ok(id) => GroupSendOutcome {
                    index,
                    status_code: Some(resp.status),
                    traffic_id: Some(id),
                    duration_ms,
                    error: None,
                },
                Err(e) => GroupSendOutcome::failed(index, e.to_string()),
            },
        );
    }
    out
}

/// `req` as a single send would put it on the wire: through the pipeline's scope, identity,
/// session and request hooks, scope-checked again with the method the hooks left, its
/// origin-form target checked, then its vault placeholders filled in. Gives the request to
/// record (placeholders kept, as a single send records it) and the one to send, which must
/// stay on the connection's origin.
fn prepare(
    req: &ReplayRequest,
    policy: &ScopePolicy,
    options: &ReplayOptions<'_>,
) -> Result<Prepared, String> {
    let url = Url::parse(&req.url).map_err(|e| format!("'{}' is not a URL: {e}", req.url))?;
    let origin = url.origin();
    let path = match url.query() {
        Some(q) => format!("{}?{q}", url.path()),
        None => url.path().to_string(),
    };
    let mut out = req.clone();
    out.headers.remove("connection");
    if let Some(pipeline) = options.pipeline {
        let mut hook = HookHttpRequest {
            method: req.method.clone(),
            host: url.host_str().map_or_else(String::new, |h| {
                url.port_or_known_default()
                    .map_or_else(|| h.to_string(), |p| format!("{h}:{p}"))
            }),
            path: path.clone(),
            headers: req.headers.clone(),
            body: req.body.clone(),
        };
        pipeline
            .prepare_outgoing_request(&req.url, &mut hook)
            .map_err(|e| format!("request hook error: {e}"))?;
        validate_request_target_path(&hook.path)?;
        if hook.path != path {
            out.url = format!("{}{}", origin.ascii_serialization(), hook.path);
        }
        out.method = hook.method;
        out.headers = hook.headers;
        out.headers.remove("connection");
        out.body = hook.body;
    } else {
        validate_request_target_path(&path)?;
    }
    if let PolicyDecision::Deny { reason } | PolicyDecision::RequireApproval { reason } =
        policy.evaluate_url(&out.url, risk_of(&out))
    {
        return Err(reason);
    }
    let Some(broker) = options.vault_broker else {
        return Ok(Prepared {
            wire: out.clone(),
            record: out,
            injected: None,
        });
    };
    let mut injected = broker
        .inject_http_request(
            options.actor_label,
            &out.method,
            &out.url,
            &out.headers,
            &out.body,
            policy,
            options.bus,
        )
        .map_err(|e| e.to_string())?;
    let wire_origin = Url::parse(&injected.url).ok().map(|u| u.origin());
    if wire_origin.as_ref() != Some(&origin) {
        return Err(
            "a vault secret moved the request to another origin than the connection's".into(),
        );
    }
    let mut wire = ReplayRequest {
        method: out.method.clone(),
        url: std::mem::take(&mut injected.url),
        headers: std::mem::take(&mut injected.headers),
        body: std::mem::take(&mut injected.body),
    };
    wire.headers.remove("connection");
    Ok(Prepared {
        record: out,
        wire,
        injected: Some(injected),
    })
}

/// One request of a single-connection group, ready to go.
struct Prepared {
    /// As History records it: vault placeholders, not secrets.
    record: ReplayRequest,
    /// As it goes on the wire.
    wire: ReplayRequest,
    /// What the vault filled in; its redactor scrubs secrets the response echoes before it is
    /// recorded.
    injected: Option<penta_protect::InjectedHttpRequest>,
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;
    use std::sync::atomic::{AtomicUsize, Ordering};

    use penta_core::HeaderList;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;

    use super::*;

    /// Answers every request on a connection with `<connection number>:<path>`, keeping the
    /// connection open, and counts connections.
    async fn keep_alive_server() -> std::io::Result<(std::net::SocketAddr, Arc<AtomicUsize>)> {
        let listener = TcpListener::bind("127.0.0.1:0").await?;
        let addr = listener.local_addr()?;
        let connections = Arc::new(AtomicUsize::new(0));
        let counter = Arc::clone(&connections);
        tokio::spawn(async move {
            while let Ok((mut sock, _)) = listener.accept().await {
                let n = counter.fetch_add(1, Ordering::SeqCst) + 1;
                tokio::spawn(async move {
                    let mut pending = Vec::new();
                    let mut buf = [0_u8; 4096];
                    loop {
                        let Ok(read) = sock.read(&mut buf).await else {
                            return;
                        };
                        if read == 0 {
                            return;
                        }
                        pending.extend_from_slice(&buf[..read]);
                        while let Some(end) = pending.windows(4).position(|w| w == b"\r\n\r\n") {
                            let head = String::from_utf8_lossy(&pending[..end]).to_string();
                            pending.drain(..end + 4);
                            let path = head.split_whitespace().nth(1).unwrap_or("/").to_string();
                            let body = format!("{n}:{path}");
                            let close = if path == "/close" {
                                "Connection: close\r\n"
                            } else {
                                ""
                            };
                            let resp = format!(
                                "HTTP/1.1 200 OK\r\n{close}Content-Length: {}\r\n\r\n{body}",
                                body.len()
                            );
                            if sock.write_all(resp.as_bytes()).await.is_err() || !close.is_empty() {
                                return;
                            }
                        }
                    }
                });
            }
        });
        Ok((addr, connections))
    }

    fn get(addr: std::net::SocketAddr, path: &str) -> ReplayRequest {
        ReplayRequest {
            method: "GET".into(),
            url: format!("http://{addr}{path}"),
            headers: HeaderList::new(),
            body: Vec::new(),
        }
    }

    fn bodies(store: &WorkspaceStore, out: &[GroupSendOutcome]) -> Vec<String> {
        out.iter()
            .map(|o| {
                o.traffic_id
                    .and_then(|id| store.get_traffic_by_id(id).ok().flatten())
                    .map(|t| t.path)
                    .unwrap_or_default()
            })
            .collect()
    }

    #[tokio::test]
    async fn single_connection_reuses_one_connection_and_records_each_exchange()
    -> Result<(), Box<dyn std::error::Error>> {
        let (addr, connections) = keep_alive_server().await?;
        let store = WorkspaceStore::open_in_memory()?;
        let policy = ScopePolicy::new(vec![addr.to_string()], vec![], true);
        let reqs = [get(addr, "/a"), get(addr, "/b"), get(addr, "/c")];
        let out = send_group(
            &reqs,
            GroupSendMode::SingleConnection,
            &policy,
            &store,
            ReplayOptions::default(),
        )
        .await;
        assert!(out.iter().all(|o| o.status_code == Some(200)), "{out:?}");
        assert_eq!(connections.load(Ordering::SeqCst), 1);
        assert_eq!(bodies(&store, &out), ["/a", "/b", "/c"]);

        let separate = send_group(
            &reqs,
            GroupSendMode::SeparateConnections,
            &policy,
            &store,
            ReplayOptions::default(),
        )
        .await;
        assert!(separate.iter().all(|o| o.status_code == Some(200)));
        assert_eq!(connections.load(Ordering::SeqCst), 4);
        Ok(())
    }

    #[tokio::test]
    async fn single_connection_stops_after_close_and_refuses_mixed_or_out_of_scope_groups()
    -> Result<(), Box<dyn std::error::Error>> {
        let (addr, _) = keep_alive_server().await?;
        let store = WorkspaceStore::open_in_memory()?;
        let policy = ScopePolicy::new(vec![addr.to_string()], vec![], true);
        let out = send_group(
            &[get(addr, "/close"), get(addr, "/after")],
            GroupSendMode::SingleConnection,
            &policy,
            &store,
            ReplayOptions::default(),
        )
        .await;
        assert_eq!(out[0].status_code, Some(200));
        assert!(
            out[1]
                .error
                .as_deref()
                .is_some_and(|e| e.contains("closed"))
        );

        let mut elsewhere = get(addr, "/x");
        elsewhere.url = format!("http://localhost:{}/x", addr.port());
        let mixed = send_group(
            &[get(addr, "/a"), elsewhere],
            GroupSendMode::SingleConnection,
            &policy,
            &store,
            ReplayOptions::default(),
        )
        .await;
        assert!(
            mixed
                .iter()
                .all(|o| o.error.is_some() && o.traffic_id.is_none())
        );

        let narrow = ScopePolicy::new(vec!["example.invalid".to_string()], vec![], true);
        let denied = send_group(
            &[get(addr, "/a")],
            GroupSendMode::SingleConnection,
            &narrow,
            &store,
            ReplayOptions::default(),
        )
        .await;
        assert!(denied[0].error.is_some());
        Ok(())
    }

    #[derive(Debug)]
    struct BadPath;

    impl crate::egress::RequestResponseHook for BadPath {
        fn on_request(&self, req: &mut HookHttpRequest) -> Result<(), String> {
            req.path = "/bad path".to_string();
            Ok(())
        }
        fn on_response(&self, _: &mut crate::egress::HookHttpResponse) -> Result<(), String> {
            Ok(())
        }
    }

    #[tokio::test]
    async fn single_connection_is_paced_and_checks_each_target()
    -> Result<(), Box<dyn std::error::Error>> {
        let (addr, _) = keep_alive_server().await?;
        let store = WorkspaceStore::open_in_memory()?;
        let policy = ScopePolicy::new(vec![addr.to_string()], vec![], true);
        let pacer = penta_policy::EgressPacer::new(penta_policy::PaceConfig {
            requests_per_second: 4.0,
            burst: 1.0,
        });
        let paced = crate::ProxyPipelineControls::default().with_pacer(Arc::new(pacer));
        let started = Instant::now();
        let out = send_group(
            &[get(addr, "/a"), get(addr, "/b"), get(addr, "/c")],
            GroupSendMode::SingleConnection,
            &policy,
            &store,
            ReplayOptions {
                pipeline: Some(&paced),
                ..ReplayOptions::default()
            },
        )
        .await;
        assert!(out.iter().all(|o| o.status_code == Some(200)), "{out:?}");
        assert!(
            started.elapsed() >= Duration::from_millis(400),
            "three sends at 4 a second with a burst of 1 wait twice: {:?}",
            started.elapsed()
        );

        let hooked = crate::ProxyPipelineControls::default().with_hooks(Arc::new(BadPath));
        let out = send_group(
            &[get(addr, "/a")],
            GroupSendMode::SingleConnection,
            &policy,
            &store,
            ReplayOptions {
                pipeline: Some(&hooked),
                ..ReplayOptions::default()
            },
        )
        .await;
        assert!(out[0].traffic_id.is_none(), "{out:?}");
        assert!(out[0].error.is_some());
        Ok(())
    }

    #[derive(Debug)]
    struct ToPost;

    impl crate::egress::RequestResponseHook for ToPost {
        fn on_request(&self, req: &mut HookHttpRequest) -> Result<(), String> {
            req.method = "POST".to_string();
            Ok(())
        }
        fn on_response(&self, _: &mut crate::egress::HookHttpResponse) -> Result<(), String> {
            Ok(())
        }
    }

    #[tokio::test]
    async fn the_scope_sees_the_method_the_hooks_leave() -> Result<(), Box<dyn std::error::Error>> {
        let (addr, _) = keep_alive_server().await?;
        let store = WorkspaceStore::open_in_memory()?;
        // Passive requests only: the hook's POST is active and must be refused.
        let passive_only =
            ScopePolicy::new(vec![addr.to_string()], vec![], true).with_passive_only_lock(true);
        let hooked = crate::ProxyPipelineControls::default().with_hooks(Arc::new(ToPost));
        let out = send_group(
            &[get(addr, "/a")],
            GroupSendMode::SingleConnection,
            &passive_only,
            &store,
            ReplayOptions {
                pipeline: Some(&hooked),
                ..ReplayOptions::default()
            },
        )
        .await;
        assert!(out[0].traffic_id.is_none(), "{out:?}");
        assert!(out[0].error.is_some());
        Ok(())
    }

    #[tokio::test]
    async fn vault_placeholders_are_filled_on_the_wire_and_kept_in_history()
    -> Result<(), Box<dyn std::error::Error>> {
        use penta_protect::{AccessBundle, AgentVaultBroker, SecretVault};
        let (addr, seen) = header_echo_server().await?;
        let mut vault = SecretVault::generate_ephemeral();
        vault.put_secret(
            "engagement",
            "api",
            "key",
            "s3cr3t-token",
            AccessBundle::for_http(
                vec!["127.0.0.1".to_string(), addr.to_string()],
                vec!["GET".to_string()],
                vec!["/api".to_string()],
            ),
        )?;
        let broker = AgentVaultBroker::new(vault);
        let store = WorkspaceStore::open_in_memory()?;
        let policy = ScopePolicy::new(vec![addr.to_string()], vec![], true);
        let mut req = get(addr, "/api/me");
        req.headers
            .push("Authorization", "Bearer {{vault:engagement/api/key}}");
        let out = send_group(
            &[req],
            GroupSendMode::SingleConnection,
            &policy,
            &store,
            ReplayOptions {
                vault_broker: Some(&broker),
                ..ReplayOptions::default()
            },
        )
        .await;
        assert_eq!(out[0].status_code, Some(200), "{out:?}");
        let wire = seen.lock().map(|s| s.clone()).unwrap_or_default();
        assert!(wire.contains("Bearer s3cr3t-token"), "{wire}");
        let id = out[0].traffic_id.ok_or("recorded")?;
        let row = store.get_traffic_by_id(id)?.ok_or("row")?;
        let recorded = format!("{row:?}");
        assert!(
            !recorded.contains("s3cr3t-token"),
            "the secret stays out of History"
        );
        Ok(())
    }

    #[tokio::test]
    async fn every_response_is_scrubbed_of_every_secret_of_the_group()
    -> Result<(), Box<dyn std::error::Error>> {
        use penta_protect::{AccessBundle, AgentVaultBroker, SecretVault};
        let addr = previous_auth_server().await?;
        let mut vault = SecretVault::generate_ephemeral();
        vault.put_secret(
            "engagement",
            "api",
            "key",
            "s3cr3t-token",
            AccessBundle::for_http(
                vec!["127.0.0.1".to_string(), addr.to_string()],
                vec!["GET".to_string()],
                vec!["/api".to_string()],
            ),
        )?;
        let broker = AgentVaultBroker::new(vault);
        let store = WorkspaceStore::open_in_memory()?;
        let policy = ScopePolicy::new(vec![addr.to_string()], vec![], true);
        let mut first = get(addr, "/api/one");
        first
            .headers
            .push("Authorization", "Bearer {{vault:engagement/api/key}}");
        let group = [first, get(addr, "/api/two")];
        let options = || ReplayOptions {
            vault_broker: Some(&broker),
            ..ReplayOptions::default()
        };
        let out = send_group(
            &group,
            GroupSendMode::SingleConnection,
            &policy,
            &store,
            options(),
        )
        .await;
        assert!(out.iter().all(|o| o.status_code == Some(200)), "{out:?}");
        // Response 2 echoes request 1's Authorization in X-Echo.
        let id = out[1].traffic_id.ok_or("recorded")?;
        let row = format!("{:?}", store.get_traffic_by_id(id)?.ok_or("row")?);
        assert!(row.contains("X-Echo") || row.contains("x-echo"), "{row}");
        assert!(!row.contains("s3cr3t-token"), "{row}");

        for mode in [GroupSendMode::SeparateConnections, GroupSendMode::Parallel] {
            let refused = send_group(&group, mode, &policy, &store, options()).await;
            assert!(
                refused
                    .iter()
                    .all(|o| o.error.as_deref().is_some_and(|e| e.contains("vault"))),
                "{mode:?}: {refused:?}"
            );
        }
        Ok(())
    }

    /// Keeps connections open; each response's `X-Echo` holds the previous request's
    /// Authorization on that connection.
    async fn previous_auth_server() -> std::io::Result<std::net::SocketAddr> {
        let listener = TcpListener::bind("127.0.0.1:0").await?;
        let addr = listener.local_addr()?;
        tokio::spawn(async move {
            while let Ok((mut sock, _)) = listener.accept().await {
                tokio::spawn(async move {
                    let mut pending = Vec::new();
                    let mut previous = String::new();
                    let mut buf = [0_u8; 4096];
                    loop {
                        let Ok(read) = sock.read(&mut buf).await else {
                            return;
                        };
                        if read == 0 {
                            return;
                        }
                        pending.extend_from_slice(&buf[..read]);
                        while let Some(end) = pending.windows(4).position(|w| w == b"\r\n\r\n") {
                            let head = String::from_utf8_lossy(&pending[..end]).to_string();
                            pending.drain(..end + 4);
                            let resp = format!(
                                "HTTP/1.1 200 OK\r\nX-Echo: {previous}\r\nContent-Length: 2\r\n\r\nok"
                            );
                            previous = head
                                .lines()
                                .find_map(|l| {
                                    l.split_once(':')
                                        .filter(|(k, _)| k.eq_ignore_ascii_case("authorization"))
                                        .map(|(_, v)| v.trim().to_string())
                                })
                                .unwrap_or_default();
                            if sock.write_all(resp.as_bytes()).await.is_err() {
                                return;
                            }
                        }
                    }
                });
            }
        });
        Ok(addr)
    }

    /// Answers once with 200, keeping what the request's head said.
    async fn header_echo_server()
    -> std::io::Result<(std::net::SocketAddr, Arc<std::sync::Mutex<String>>)> {
        let listener = TcpListener::bind("127.0.0.1:0").await?;
        let addr = listener.local_addr()?;
        let seen = Arc::new(std::sync::Mutex::new(String::new()));
        let keep = Arc::clone(&seen);
        tokio::spawn(async move {
            while let Ok((mut sock, _)) = listener.accept().await {
                let mut buf = [0_u8; 4096];
                let n = sock.read(&mut buf).await.unwrap_or(0);
                if let Ok(mut s) = keep.lock() {
                    *s = String::from_utf8_lossy(&buf[..n]).to_string();
                }
                let _ = sock
                    .write_all(
                        b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok",
                    )
                    .await;
            }
        });
        Ok((addr, seen))
    }

    #[tokio::test]
    async fn parallel_sends_every_request_through_the_race_engine()
    -> Result<(), Box<dyn std::error::Error>> {
        let (addr, connections) = keep_alive_server().await?;
        let store = WorkspaceStore::open_in_memory()?;
        let policy = ScopePolicy::new(vec![addr.to_string()], vec![], true);
        let out = send_group(
            &[get(addr, "/p1"), get(addr, "/p2"), get(addr, "/p3")],
            GroupSendMode::Parallel,
            &policy,
            &store,
            ReplayOptions::default(),
        )
        .await;
        assert_eq!(out.iter().map(|o| o.index).collect::<Vec<_>>(), [0, 1, 2]);
        assert!(out.iter().all(|o| o.status_code == Some(200)), "{out:?}");
        assert_eq!(connections.load(Ordering::SeqCst), 3);
        Ok(())
    }
}
