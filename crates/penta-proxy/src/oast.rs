//! HTTP callback catcher for out-of-band checks (blind SSRF, webhooks, injected URLs) and live
//! honeytoken canary detection. Loopback by default; other bind addresses need an explicit opt-in.

use std::hash::{BuildHasher, Hasher, RandomState};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, UdpSocket};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use bytes::Bytes;
use http_body_util::Full;
use hyper::server::conn::http1;
use hyper::service::service_fn;
use hyper::{Request, Response, StatusCode};
use hyper_util::rt::TokioIo;
use penta_core::{Actor, EventBus, EventKind, OastCallbackRecord, WorkspaceStore};
use penta_protect::{HoneytokenRegistry, ProtectionAuditLog};
use serde_json::json;
use tokio::net::TcpListener;
use tokio::sync::{Semaphore, oneshot};

/// Maximum OAST callback request body size buffered in memory (64 KiB).
pub const MAX_OAST_CALLBACK_BODY_BYTES: usize = 64 * 1024;
/// Maximum number of concurrent accepted OAST callback connections.
pub const MAX_CONCURRENT_OAST_CONNECTIONS: usize = 64;
const OAST_CONNECTION_TIMEOUT: Duration = Duration::from_secs(5);

/// Length of identifiers from [`generate_oast_identifier`].
pub const OAST_IDENTIFIER_LEN: usize = 20;

#[derive(Debug)]
pub struct RunningOastCatcher {
    pub listen_addr: SocketAddr,
    /// Address other hosts use to reach the catcher: `listen_addr`, or this machine's outbound
    /// interface address when bound to all interfaces.
    pub reachable_addr: SocketAddr,
    pub hits_total: Arc<AtomicU64>,
    shutdown_tx: Option<oneshot::Sender<()>>,
}

impl RunningOastCatcher {
    pub fn shutdown(&mut self) {
        if let Some(tx) = self.shutdown_tx.take() {
            let _ = tx.send(());
        }
    }

    /// `http://<reachable addr>/cb`; append `/<identifier>` to build a payload.
    #[must_use]
    pub fn callback_base(&self) -> String {
        format!("http://{}/cb", self.reachable_addr)
    }

    #[must_use]
    pub fn callback_url(&self, token: &str) -> String {
        format!("{}/{token}", self.callback_base())
    }
}

impl Drop for RunningOastCatcher {
    fn drop(&mut self) {
        self.shutdown();
    }
}

/// Start a loopback-only HTTP callback catcher on `127.0.0.1:<port>` (pass `127.0.0.1:0` for ephemeral).
pub async fn start_loopback_oast_catcher(
    bind_addr: &str,
    store: WorkspaceStore,
    bus: EventBus,
) -> Result<RunningOastCatcher, String> {
    start_oast_catcher(bind_addr, false, store, bus, None, None).await
}

/// Start a loopback-only HTTP callback catcher wired to an optional [`HoneytokenRegistry`] and
/// [`ProtectionAuditLog`]. See [`start_oast_catcher`].
pub async fn start_loopback_oast_catcher_with_honeytokens(
    bind_addr: &str,
    store: WorkspaceStore,
    bus: EventBus,
    honeytokens: Option<Arc<HoneytokenRegistry>>,
    audit: Option<Arc<ProtectionAuditLog>>,
) -> Result<RunningOastCatcher, String> {
    start_oast_catcher(bind_addr, false, store, bus, honeytokens, audit).await
}

/// Start the HTTP callback catcher. Every request is stored as an [`OastCallbackRecord`]; the
/// token is the first path segment after `/cb/`.
///
/// A non-loopback `bind_addr` is refused unless `allow_non_loopback` is set, because it lets any
/// host that can reach this machine write callback records.
///
/// Any incoming callback matching a registered canary token (raw URL, `canary-<suffix>` path
/// component, URL-encoded, or Base64-encoded form in path, headers, or body) increments the
/// canary's `trigger_count`, tags the persisted `OastCallbackRecord.label`, emits
/// `EventKind::HoneytokenTriggered` onto `bus`, and appends a hash-chained audit entry.
pub async fn start_oast_catcher(
    bind_addr: &str,
    allow_non_loopback: bool,
    store: WorkspaceStore,
    bus: EventBus,
    honeytokens: Option<Arc<HoneytokenRegistry>>,
    audit: Option<Arc<ProtectionAuditLog>>,
) -> Result<RunningOastCatcher, String> {
    let parsed: SocketAddr = bind_addr
        .parse()
        .map_err(|e| format!("Invalid OAST bind address '{bind_addr}': {e}"))?;
    if !parsed.ip().is_loopback() && !allow_non_loopback {
        return Err(format!(
            "Binding the callback catcher to {} exposes it to the network; confirm network access to allow it",
            parsed.ip()
        ));
    }
    let listener = TcpListener::bind(parsed)
        .await
        .map_err(|e| format!("Failed to bind OAST listener: {e}"))?;
    let actual_addr = listener
        .local_addr()
        .map_err(|e| format!("Failed to read OAST local addr: {e}"))?;
    let reachable_addr = reachable_callback_addr(actual_addr);
    let hits_total = Arc::new(AtomicU64::new(0));
    let hits_clone = Arc::clone(&hits_total);
    let conn_semaphore = Arc::new(Semaphore::new(MAX_CONCURRENT_OAST_CONNECTIONS));
    let (tx, mut rx) = oneshot::channel::<()>();

    tokio::spawn(async move {
        loop {
            tokio::select! {
                _ = &mut rx => break,
                accepted = listener.accept() => {
                    let Ok((stream, remote)) = accepted else { break };
                    let Ok(permit) = Arc::clone(&conn_semaphore).try_acquire_owned() else {
                        drop(stream);
                        continue;
                    };
                    let st = store.clone();
                    let ev_bus = bus.clone();
                    let hits = Arc::clone(&hits_clone);
                    let ht_reg = honeytokens.clone();
                    let audit_log = audit.clone();
                    tokio::spawn(async move {
                        let _permit = permit;
                        let io = TokioIo::new(stream);
                        let svc = service_fn(move |req: Request<hyper::body::Incoming>| {
                            let st = st.clone();
                            let ev_bus = ev_bus.clone();
                            let hits = Arc::clone(&hits);
                            let ht_reg = ht_reg.clone();
                            let audit_log = audit_log.clone();
                            async move {
                                let method = req.method().to_string();
                                let path = req
                                    .uri()
                                    .path_and_query()
                                    .map_or_else(|| "/".to_string(), ToString::to_string);
                                let token = path
                                    .strip_prefix("/cb/")
                                    .and_then(|rest| rest.split(['/', '?']).next())
                                    .unwrap_or("root")
                                    .to_string();
                                let mut hdrs = serde_json::Map::new();
                                for (k, v) in req.headers() {
                                    if let Ok(vs) = v.to_str() {
                                        hdrs.insert(k.to_string(), json!(vs));
                                    }
                                }
                                let headers_json = serde_json::Value::Object(hdrs).to_string();
                                let (parts, body) = req.into_parts();
                                let body_bytes = match crate::read_incoming_body_bounded(
                                    &parts.headers,
                                    body,
                                    MAX_OAST_CALLBACK_BODY_BYTES,
                                )
                                .await
                                {
                                    Ok(bytes) => bytes,
                                    Err(crate::BoundedBodyError::TooLarge { limit }) => {
                                        return Ok::<_, hyper::Error>(
                                            Response::builder()
                                                .status(StatusCode::PAYLOAD_TOO_LARGE)
                                                .body(Full::new(Bytes::from(format!(
                                                    "OAST callback body exceeded maximum allowed size of {limit} bytes"
                                                ))))
                                                .unwrap_or_else(|_| {
                                                    Response::new(Full::new(Bytes::new()))
                                                }),
                                        );
                                    }
                                    Err(crate::BoundedBodyError::ReadFailed(_)) => {
                                        return Ok::<_, hyper::Error>(
                                            Response::builder()
                                                .status(StatusCode::BAD_REQUEST)
                                                .body(Full::new(Bytes::from_static(
                                                    b"failed to read OAST callback body",
                                                )))
                                                .unwrap_or_else(|_| {
                                                    Response::new(Full::new(Bytes::new()))
                                                }),
                                        );
                                    }
                                };
                                let body_text = String::from_utf8_lossy(&body_bytes);
                                let preview: String = body_text.chars().take(240).collect();

                                let callback_label = if let Some(ref reg) = ht_reg {
                                    let inspect_surface =
                                        format!("{path}\n{headers_json}\n{body_text}");
                                    let triggers = reg.inspect_text(
                                        &inspect_surface,
                                        "oast_callback",
                                        Some(&ev_bus),
                                        audit_log.as_deref(),
                                    );
                                    triggers
                                        .first()
                                        .map(|t| t.label.clone())
                                        .unwrap_or_default()
                                } else {
                                    String::new()
                                };

                                let ts = SystemTime::now()
                                    .duration_since(UNIX_EPOCH)
                                    .map(|d| i64::try_from(d.as_millis()).unwrap_or(0))
                                    .unwrap_or(0);
                                let _ = st.record_oast_callback(&OastCallbackRecord {
                                    id: 0,
                                    token: token.clone(),
                                    label: callback_label,
                                    method: method.clone(),
                                    path: path.clone(),
                                    headers_json,
                                    body_preview: preview,
                                    remote_addr: remote.to_string(),
                                    timestamp_ms: ts,
                                });
                                hits.fetch_add(1, Ordering::Relaxed);
                                ev_bus.publish(
                                    Actor::System,
                                    EventKind::TrafficExchangeCaptured,
                                    format!("Loopback OAST hit: {method} {path} (token={token})"),
                                );
                                Ok::<_, hyper::Error>(
                                    Response::builder()
                                        .status(StatusCode::OK)
                                        .body(Full::new(Bytes::from_static(b"ok")))
                                        .unwrap_or_else(|_| Response::new(Full::new(Bytes::new()))),
                                )
                            }
                        });
                        let _ = tokio::time::timeout(
                            OAST_CONNECTION_TIMEOUT,
                            http1::Builder::new().serve_connection(io, svc),
                        )
                        .await;
                    });
                }
            }
        }
    });

    Ok(RunningOastCatcher {
        listen_addr: actual_addr,
        reachable_addr,
        hits_total,
        shutdown_tx: Some(tx),
    })
}

/// The address other hosts use for `listen_addr`: itself, or for an all-interfaces bind the
/// address of this machine's outbound interface (loopback when there is no route).
#[must_use]
pub fn reachable_callback_addr(listen_addr: SocketAddr) -> SocketAddr {
    if !listen_addr.ip().is_unspecified() {
        return listen_addr;
    }
    // Connecting a UDP socket only selects a route; no packet is sent. The probe targets are
    // documentation ranges (RFC 5737 / RFC 3849).
    let (local, probe): (IpAddr, &str) = if listen_addr.is_ipv4() {
        (Ipv4Addr::UNSPECIFIED.into(), "192.0.2.1:9")
    } else {
        (Ipv6Addr::UNSPECIFIED.into(), "[2001:db8::1]:9")
    };
    let loopback: IpAddr = if listen_addr.is_ipv4() {
        Ipv4Addr::LOCALHOST.into()
    } else {
        Ipv6Addr::LOCALHOST.into()
    };
    let ip = UdpSocket::bind((local, 0))
        .and_then(|socket| socket.connect(probe).and_then(|()| socket.local_addr()))
        .map(|addr| addr.ip())
        .ok()
        .filter(|ip| !ip.is_unspecified())
        .unwrap_or(loopback);
    SocketAddr::new(ip, listen_addr.port())
}

/// A fresh, unguessable callback identifier: [`OAST_IDENTIFIER_LEN`] lower-case letters and
/// digits starting with a letter, so it also works as a DNS label.
#[must_use]
pub fn generate_oast_identifier() -> String {
    const ALPHABET: &[u8; 36] = b"abcdefghijklmnopqrstuvwxyz0123456789";
    static SEQUENCE: AtomicU64 = AtomicU64::new(0);
    let sequence = SEQUENCE.fetch_add(1, Ordering::Relaxed);
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_nanos());
    let mut out = String::with_capacity(OAST_IDENTIFIER_LEN);
    let mut word = 0_u64;
    for index in 0..OAST_IDENTIFIER_LEN {
        // A u64 holds 12 base-36 digits; refill every 10 to keep each digit uniform enough.
        if index % 10 == 0 {
            // `RandomState` keys come from the OS random source, so the keyed hash is unpredictable.
            let mut hasher = RandomState::new().build_hasher();
            hasher.write_u64(sequence);
            hasher.write_u128(nanos);
            hasher.write_usize(index);
            word = hasher.finish();
        }
        let radix: u64 = if index == 0 { 26 } else { 36 };
        let digit = usize::try_from(word % radix).unwrap_or(0);
        out.push(char::from(ALPHABET[digit]));
        word /= radix;
    }
    out
}

/// The first of `identifiers` this callback reached: its `/cb/<token>`, or the identifier anywhere
/// in the path, headers (for example a `Host` subdomain) or body preview, ignoring case.
#[must_use]
pub fn attribute_oast_callback<'a>(
    callback: &OastCallbackRecord,
    identifiers: impl IntoIterator<Item = &'a str>,
) -> Option<&'a str> {
    let token = callback.token.to_ascii_lowercase();
    let surface = format!(
        "{}\n{}\n{}",
        callback.path, callback.headers_json, callback.body_preview
    )
    .to_ascii_lowercase();
    identifiers.into_iter().find(|id| {
        let id = id.to_ascii_lowercase();
        !id.is_empty() && (token == id || surface.contains(&id))
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use penta_protect::HoneytokenKind;

    #[tokio::test]
    async fn loopback_oast_records_callback_and_refuses_non_loopback()
    -> Result<(), Box<dyn std::error::Error>> {
        let store = WorkspaceStore::open_in_memory()?;
        let bus = EventBus::new();
        assert!(
            start_loopback_oast_catcher("0.0.0.0:9999", store.clone(), bus.clone())
                .await
                .is_err()
        );

        let mut catcher = start_loopback_oast_catcher("127.0.0.1:0", store.clone(), bus).await?;
        let url = catcher.callback_url("ssrf-check-7");
        let resp = reqwest::get(&url).await?;
        assert_eq!(resp.status().as_u16(), 200);

        let hits = store.list_oast_callbacks(10)?;
        assert_eq!(hits.len(), 1);
        assert_eq!(hits[0].token, "ssrf-check-7");
        catcher.shutdown();
        Ok(())
    }

    #[tokio::test]
    async fn loopback_oast_triggers_honeytoken_event_and_audit_entry()
    -> Result<(), Box<dyn std::error::Error>> {
        let store = WorkspaceStore::open_in_memory()?;
        let bus = EventBus::new();
        let registry = Arc::new(HoneytokenRegistry::new());
        let audit = Arc::new(ProtectionAuditLog::new());

        let mut catcher = start_loopback_oast_catcher_with_honeytokens(
            "127.0.0.1:0",
            store.clone(),
            bus.clone(),
            Some(Arc::clone(&registry)),
            Some(Arc::clone(&audit)),
        )
        .await?;

        let base_url = format!("http://{}", catcher.listen_addr);
        let canary = registry.mint_shared(
            "staging-env-oast-canary",
            HoneytokenKind::OastCallbackUrl,
            ".env.staging",
            Some(&base_url),
        );

        let resp = reqwest::get(&canary.decoy_value).await?;
        assert_eq!(resp.status().as_u16(), 200);

        let listed = registry.list();
        assert_eq!(listed.len(), 1);
        assert_eq!(listed[0].trigger_count, 1);

        let callbacks = store.list_oast_callbacks(10)?;
        assert_eq!(callbacks.len(), 1);
        assert_eq!(callbacks[0].label, "staging-env-oast-canary");

        let events = bus.snapshot();
        assert!(
            events
                .iter()
                .any(|e| e.kind == EventKind::HoneytokenTriggered)
        );
        assert_eq!(audit.snapshot().len(), 1);
        assert!(audit.verify_chain());

        catcher.shutdown();
        Ok(())
    }

    #[tokio::test]
    async fn non_loopback_bind_needs_explicit_opt_in() -> Result<(), Box<dyn std::error::Error>> {
        let store = WorkspaceStore::open_in_memory()?;
        let bus = EventBus::new();
        let refused =
            start_oast_catcher("0.0.0.0:0", false, store.clone(), bus.clone(), None, None)
                .await
                .err()
                .ok_or("non-loopback bind accepted without opt-in")?;
        assert!(refused.contains("confirm network access"), "{refused}");

        let mut catcher = start_oast_catcher("0.0.0.0:0", true, store, bus, None, None).await?;
        assert!(catcher.listen_addr.ip().is_unspecified());
        assert!(!catcher.reachable_addr.ip().is_unspecified());
        assert_eq!(catcher.reachable_addr.port(), catcher.listen_addr.port());
        assert!(
            catcher
                .callback_base()
                .starts_with(&format!("http://{}", catcher.reachable_addr))
        );
        catcher.shutdown();
        Ok(())
    }

    #[tokio::test]
    async fn callbacks_are_attributed_to_generated_identifiers()
    -> Result<(), Box<dyn std::error::Error>> {
        let store = WorkspaceStore::open_in_memory()?;
        let mut catcher = start_oast_catcher(
            "127.0.0.1:0",
            false,
            store.clone(),
            EventBus::new(),
            None,
            None,
        )
        .await?;
        let ids: Vec<String> = (0..3).map(|_| generate_oast_identifier()).collect();
        assert_ne!(ids[0], ids[1]);
        assert_ne!(ids[1], ids[2]);
        for id in &ids {
            assert_eq!(id.len(), OAST_IDENTIFIER_LEN);
            assert!(id.starts_with(|c: char| c.is_ascii_lowercase()));
            assert!(
                id.chars()
                    .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit())
            );
        }

        let client = reqwest::Client::new();
        let direct = client
            .get(format!("{}/extra?q=1", catcher.callback_url(&ids[1])))
            .send()
            .await?;
        assert_eq!(direct.status().as_u16(), 200);
        let exfil = client
            .post(catcher.callback_url("unrelated"))
            .body(format!("leaked={}", ids[2].to_ascii_uppercase()))
            .send()
            .await?;
        assert_eq!(exfil.status().as_u16(), 200);
        client.get(catcher.callback_url("nobody")).send().await?;

        let hits = store.list_oast_callbacks(10)?;
        assert_eq!(hits.len(), 3);
        let attributed: Vec<Option<&str>> = hits
            .iter()
            .rev()
            .map(|hit| attribute_oast_callback(hit, ids.iter().map(String::as_str)))
            .collect();
        assert_eq!(
            attributed,
            vec![Some(ids[1].as_str()), Some(ids[2].as_str()), None]
        );
        assert_eq!(hits[2].token, ids[1]);
        assert_eq!(hits[2].method, "GET");
        assert_eq!(catcher.hits_total.load(Ordering::Relaxed), 3);
        catcher.shutdown();
        Ok(())
    }
}
