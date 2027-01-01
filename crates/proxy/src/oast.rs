//! HTTP callback catcher for out-of-band checks (blind SSRF, webhooks, injected URLs) and live
//! honeytoken canary detection. Loopback by default; other bind addresses need an explicit opt-in.

use std::hash::{BuildHasher, Hasher, RandomState};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, UdpSocket};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use bytes::Bytes;
use domain::{Actor, EventBus, EventKind, OastCallbackRecord, WorkspaceStore};
use http_body_util::Full;
use hyper::server::conn::http1;
use hyper::service::service_fn;
use hyper::{Request, Response, StatusCode};
use hyper_util::rt::TokioIo;
use protect::StoredHoneytokens;
use tokio::net::TcpListener;
use tokio::sync::{Semaphore, oneshot};

use crate::listener_task::ListenerTask;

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
    listening: ListenerTask,
}

impl RunningOastCatcher {
    /// Stop listening and wait until the socket is closed, so its port can be bound again.
    pub async fn shutdown(&mut self) {
        self.listening.stop().await;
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

/// Start a loopback-only HTTP callback catcher on `127.0.0.1:<port>` (pass `127.0.0.1:0` for ephemeral).
pub async fn start_loopback_oast_catcher(
    bind_addr: &str,
    store: WorkspaceStore,
    bus: EventBus,
) -> Result<RunningOastCatcher, String> {
    start_oast_catcher(bind_addr, false, store, bus).await
}

/// Start the HTTP callback catcher. Every request is stored as an [`OastCallbackRecord`]; the
/// token is the first path segment after `/cb/`.
///
/// A non-loopback `bind_addr` is refused unless `allow_non_loopback` is set, because it lets any
/// host that can reach this machine write callback records.
///
/// A callback carrying a canary saved in `store` (see [`StoredHoneytokens`]) is labelled with it,
/// counted and alarmed, and the canary's value is masked in everything kept of the callback.
pub async fn start_oast_catcher(
    bind_addr: &str,
    allow_non_loopback: bool,
    store: WorkspaceStore,
    bus: EventBus,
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
    let honeytokens = Arc::new(StoredHoneytokens::new(store.clone(), bus.clone()));

    let task = tokio::spawn(async move {
        loop {
            tokio::select! {
                _ = &mut rx => break,
                accepted = listener.accept() => {
                    let Ok((stream, remote)) = accepted else {
                        // A failed accept (out of descriptors) is temporary: pause, keep listening.
                        tokio::time::sleep(Duration::from_millis(100)).await;
                        continue;
                    };
                    let Ok(permit) = Arc::clone(&conn_semaphore).try_acquire_owned() else {
                        drop(stream);
                        continue;
                    };
                    let st = store.clone();
                    let ev_bus = bus.clone();
                    let hits = Arc::clone(&hits_clone);
                    let canaries = Arc::clone(&honeytokens);
                    tokio::spawn(async move {
                        let _permit = permit;
                        let io = TokioIo::new(stream);
                        let svc = service_fn(move |req: Request<hyper::body::Incoming>| {
                            let st = st.clone();
                            let ev_bus = ev_bus.clone();
                            let hits = Arc::clone(&hits);
                            let canaries = Arc::clone(&canaries);
                            async move {
                                let method = req.method().to_string();
                                let mut path = req
                                    .uri()
                                    .path_and_query()
                                    .map_or_else(|| "/".to_string(), ToString::to_string);
                                let mut token = path
                                    .strip_prefix("/cb/")
                                    .and_then(|rest| rest.split(['/', '?']).next())
                                    .unwrap_or("root")
                                    .to_string();
                                let mut headers_json =
                                    crate::capture_headers(req.headers()).to_json();
                                let (parts, mut body) = req.into_parts();
                                let body_bytes = match crate::read_incoming_body_bounded(
                                    &parts.headers,
                                    &mut body,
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
                                let mut body_text =
                                    String::from_utf8_lossy(&body_bytes).into_owned();
                                let caught = canaries.catch(
                                    &mut [
                                        &mut path,
                                        &mut token,
                                        &mut headers_json,
                                        &mut body_text,
                                    ],
                                    protect::honeytokens::CALLBACK_SURFACE,
                                );
                                let callback_label = match caught {
                                    Ok(labels) => labels.into_iter().next().unwrap_or_default(),
                                    // Any part may hold a canary: only the marker of a scan,
                                    // which its finding waits for, is kept.
                                    Err(_) => {
                                        const NOT_KEPT: &str =
                                            "[not kept: the honeytokens could not be read]";
                                        if crate::active::is_canary(&token) {
                                            path = format!("/cb/{token}");
                                        } else {
                                            path = NOT_KEPT.to_string();
                                            token = NOT_KEPT.to_string();
                                        }
                                        headers_json = "[]".to_string();
                                        body_text = NOT_KEPT.to_string();
                                        String::new()
                                    }
                                };
                                let preview: String = body_text.chars().take(240).collect();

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
        listening: ListenerTask::new(tx, task),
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
    use base64::Engine;
    use domain::HoneytokenRow;
    use protect::{HoneytokenKind, HoneytokenRecord, HoneytokenRegistry};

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
        catcher.shutdown().await;
        Ok(())
    }

    #[tokio::test]
    async fn a_stopped_catchers_port_can_be_bound_at_once() -> Result<(), Box<dyn std::error::Error>>
    {
        let store = WorkspaceStore::open_in_memory()?;
        let bus = EventBus::new();
        let mut catcher =
            start_loopback_oast_catcher("127.0.0.1:0", store.clone(), bus.clone()).await?;
        let addr = catcher.listen_addr;
        catcher.shutdown().await;
        let again = start_loopback_oast_catcher(&addr.to_string(), store, bus).await?;
        assert_eq!(again.listen_addr, addr);
        Ok(())
    }

    /// A canary saved the way the Protect pane saves one.
    fn save_canary(
        store: &WorkspaceStore,
        label: &str,
        base: &str,
    ) -> Result<HoneytokenRecord, domain::StoreError> {
        let minted = HoneytokenRegistry::new().mint_shared(
            label,
            HoneytokenKind::OastCallbackUrl,
            ".env.staging",
            Some(base),
        );
        let row = HoneytokenRow {
            id: minted.id.clone(),
            label: minted.label.clone(),
            kind: "oast_callback_url".to_string(),
            decoy_value: minted.decoy_value.clone(),
            placement: minted.placement.clone(),
            created_at_ms: 1,
            trigger_count: 0,
        };
        store.upsert_honeytoken_row(&row)?;
        Ok(minted)
    }

    fn count(store: &WorkspaceStore, id: &str) -> Result<Option<i64>, domain::StoreError> {
        Ok(store
            .list_honeytoken_rows()?
            .into_iter()
            .find(|row| row.id == id)
            .map(|row| row.trigger_count))
    }

    #[tokio::test]
    async fn unreadable_canaries_keep_only_the_marker_of_a_scan()
    -> Result<(), Box<dyn std::error::Error>> {
        let dir = tempfile::tempdir()?;
        let path = dir.path().join("workspace.db");
        let store = WorkspaceStore::open(&path)?;
        let mut catcher =
            start_loopback_oast_catcher("127.0.0.1:0", store.clone(), EventBus::new()).await?;
        rusqlite::Connection::open(&path)?.execute_batch("DROP TABLE honeytokens")?;
        let marker = crate::active::canary("probe");
        for asked in [marker.as_str(), "canary-abc123"] {
            reqwest::Client::new()
                .post(format!("{}?k=canary-abc123", catcher.callback_url(asked)))
                .header("X-Key", "canary-abc123")
                .body("canary-abc123")
                .send()
                .await?;
        }
        let hits = store.list_oast_callbacks(10)?;
        assert_eq!(hits.len(), 2);
        assert!(hits.iter().any(|hit| hit.token == marker));
        assert!(!format!("{hits:?}").contains("canary-abc123"), "{hits:?}");
        catcher.shutdown().await;
        Ok(())
    }

    fn alarms(bus: &EventBus) -> usize {
        bus.snapshot()
            .iter()
            .filter(|e| e.kind == EventKind::HoneytokenTriggered)
            .count()
    }

    #[tokio::test]
    async fn saved_canaries_alarm_once_and_stay_triggered() -> Result<(), Box<dyn std::error::Error>>
    {
        let dir = tempfile::tempdir()?;
        let path = dir.path().join("workspace.db");
        let store = WorkspaceStore::open(&path)?;
        let bus = EventBus::new();
        let saved = save_canary(&store, "saved-before", "http://canary-host.invalid")?;
        let mut catcher =
            start_loopback_oast_catcher("127.0.0.1:0", store.clone(), bus.clone()).await?;
        let base = format!("http://{}", catcher.listen_addr);
        let client = reqwest::Client::new();
        let token = |value: &str| value.rsplit('/').next().unwrap_or_default().to_string();

        for _ in 0..3 {
            client
                .get(format!("{base}/cb/{}", token(&saved.decoy_value)))
                .send()
                .await?;
        }
        assert_eq!(count(&store, &saved.id)?, Some(3));
        assert_eq!(alarms(&bus), 1, "repeated hits do not flood");

        let later = save_canary(&store, "minted-after-start", &base)?;
        client
            .post(format!("{base}/cb/exfil"))
            .body(base64::engine::general_purpose::STANDARD.encode(&later.decoy_value))
            .send()
            .await?;
        assert_eq!(count(&store, &later.id)?, Some(1));
        assert_eq!(alarms(&bus), 2);

        client
            .get(format!("{base}/cb/canary-000000"))
            .send()
            .await?;
        assert_eq!(alarms(&bus), 2, "an unknown canary is no hit");

        store.delete_honeytoken_row(&later.id)?;
        client.get(&later.decoy_value).send().await?;
        assert_eq!(alarms(&bus), 2);
        catcher.shutdown().await;

        // Neither the token nor its URL is kept or published for a saved canary.
        let callbacks = store.list_oast_callbacks(10)?;
        let caught: Vec<_> = callbacks.iter().filter(|c| !c.label.is_empty()).collect();
        assert_eq!(caught.len(), 4);
        let kept = format!("{caught:?}{:?}", bus.snapshot());
        assert!(!kept.contains(&token(&saved.decoy_value)), "{kept}");

        drop(store);
        let reopened = WorkspaceStore::open(&path)?;
        assert_eq!(count(&reopened, &saved.id)?, Some(3));
        let audit = reopened.list_protection_audit_rows()?;
        assert_eq!(audit.len(), 2);
        assert_eq!(audit[0].resource, saved.id);
        assert_eq!(audit[1].prev_hash, audit[0].entry_hash);
        Ok(())
    }

    #[tokio::test]
    async fn non_loopback_bind_needs_explicit_opt_in() -> Result<(), Box<dyn std::error::Error>> {
        let store = WorkspaceStore::open_in_memory()?;
        let bus = EventBus::new();
        let refused = start_oast_catcher("0.0.0.0:0", false, store.clone(), bus.clone())
            .await
            .err()
            .ok_or("non-loopback bind accepted without opt-in")?;
        assert!(refused.contains("confirm network access"), "{refused}");

        let mut catcher = start_oast_catcher("0.0.0.0:0", true, store, bus).await?;
        assert!(catcher.listen_addr.ip().is_unspecified());
        assert!(!catcher.reachable_addr.ip().is_unspecified());
        assert_eq!(catcher.reachable_addr.port(), catcher.listen_addr.port());
        assert!(
            catcher
                .callback_base()
                .starts_with(&format!("http://{}", catcher.reachable_addr))
        );
        catcher.shutdown().await;
        Ok(())
    }

    #[tokio::test]
    async fn callbacks_are_attributed_to_generated_identifiers()
    -> Result<(), Box<dyn std::error::Error>> {
        let store = WorkspaceStore::open_in_memory()?;
        let mut catcher =
            start_oast_catcher("127.0.0.1:0", false, store.clone(), EventBus::new()).await?;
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
        catcher.shutdown().await;
        Ok(())
    }
}
