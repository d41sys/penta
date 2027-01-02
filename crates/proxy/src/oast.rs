//! HTTP callback catcher for out-of-band checks (blind SSRF, webhooks, injected URLs) and live
//! honeytoken canary detection. Loopback by default; other bind addresses need an explicit opt-in.

use std::hash::{BuildHasher, Hasher, RandomState};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, UdpSocket};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use bytes::Bytes;
use domain::{Actor, EventBus, EventKind, WorkspaceStore};
use http_body_util::{BodyExt, Full};
use hyper::body::Incoming;
use hyper::server::conn::http1;
use hyper::service::service_fn;
use hyper::{Request, Response, StatusCode};
use hyper_util::rt::{TokioIo, TokioTimer};
use protect::StoredHoneytokens;
use tokio::net::TcpListener;
use tokio::sync::{Semaphore, oneshot};

use crate::listener_task::ListenerTask;
use crate::oast_hit::{Arrived, caught, record_of, summary_of};

/// Maximum OAST callback request body size buffered in memory (64 KiB).
pub const MAX_OAST_CALLBACK_BODY_BYTES: usize = 64 * 1024;
/// Maximum number of concurrent accepted OAST callback connections.
pub const MAX_CONCURRENT_OAST_CONNECTIONS: usize = 64;
/// For the head of a request, and then for its body.
const OAST_READ_TIMEOUT: Duration = Duration::from_secs(5);
/// For both, and the answer.
const OAST_CONNECTION_TIMEOUT: Duration = Duration::from_secs(15);
/// The person hears of connections turned away again once there were none for this long.
const TURNED_AWAY_QUIET: Duration = Duration::from_secs(60 * 60);

/// Length of identifiers from [`generate_oast_identifier`].
pub const OAST_IDENTIFIER_LEN: usize = domain::OAST_ID_LEN;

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

/// What arrives of a callback's body, up to [`MAX_OAST_CALLBACK_BODY_BYTES`], and the status to
/// answer with when that is not all of it.
async fn read_body(body: &mut Incoming) -> (Vec<u8>, Option<StatusCode>) {
    let mut kept = Vec::new();
    let broken = tokio::time::timeout(OAST_READ_TIMEOUT, async {
        while let Some(frame) = body.frame().await {
            let Ok(frame) = frame else {
                return Some(StatusCode::BAD_REQUEST);
            };
            let Ok(data) = frame.into_data() else {
                continue;
            };
            let room = MAX_OAST_CALLBACK_BODY_BYTES - kept.len();
            kept.extend_from_slice(data.get(..room).unwrap_or(&data));
            if data.len() > room {
                return Some(StatusCode::PAYLOAD_TOO_LARGE);
            }
        }
        None
    })
    .await
    .unwrap_or(Some(StatusCode::REQUEST_TIMEOUT));
    (kept, broken)
}

/// Start a loopback-only HTTP callback catcher on `127.0.0.1:<port>` (pass `127.0.0.1:0` for ephemeral).
pub async fn start_loopback_oast_catcher(
    bind_addr: &str,
    store: WorkspaceStore,
    bus: EventBus,
) -> Result<RunningOastCatcher, String> {
    start_oast_catcher(bind_addr, false, store, bus).await
}

/// Start the HTTP callback catcher. Every request is stored as an `OastCallbackRecord`, also one
/// whose body is too large, too slow or broken off, with what came of it. The
/// token is the first path segment after `/cb/`, and a payload with an answer set (see
/// [`crate::set_answer`]) gets that in place of `ok`.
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
        let mut turned_away_at: Option<Instant> = None;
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
                        // It may have been a callback: no scan under way takes silence for an
                        // answer.
                        store.miss_oast_callback();
                        if turned_away_at
                            .replace(Instant::now())
                            .is_none_or(|last| last.elapsed() >= TURNED_AWAY_QUIET)
                        {
                            bus.publish_with_payload(
                                Actor::System,
                                EventKind::TrafficExchangeCaptured,
                                "A callback was turned away: too many connections".to_string(),
                                serde_json::json!({ "oast": true, "turned_away": true }),
                            );
                        }
                        continue;
                    };
                    let st = store.clone();
                    let ev_bus = bus.clone();
                    let hits = Arc::clone(&hits_clone);
                    let canaries = Arc::clone(&honeytokens);
                    tokio::spawn(async move {
                        let _permit = permit;
                        let io = TokioIo::new(stream);
                        let svc = service_fn(move |req: Request<Incoming>| {
                            let st = st.clone();
                            let ev_bus = ev_bus.clone();
                            let hits = Arc::clone(&hits);
                            let canaries = Arc::clone(&canaries);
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
                                let headers_json =
                                    crate::capture_headers(req.headers()).to_json();
                                let (body, broken) = read_body(&mut req.into_body()).await;
                                let answer = match broken {
                                    None => crate::oast_answer::answer_to(&st, &path),
                                    Some(status) => {
                                        let why = status.canonical_reason().unwrap_or_default();
                                        let mut answer =
                                            Response::new(Full::new(Bytes::from_static(
                                                why.as_bytes(),
                                            )));
                                        *answer.status_mut() = status;
                                        answer
                                    }
                                };
                                let record = record_of(
                                    &st,
                                    &canaries,
                                    Arrived {
                                        token,
                                        label: "",
                                        method,
                                        path,
                                        headers_json,
                                        body: String::from_utf8_lossy(&body).into_owned(),
                                        cut: broken.is_some(),
                                        remote_addr: remote.to_string(),
                                        at_ms: crate::now_ms(),
                                    },
                                );
                                caught(
                                    &st,
                                    &ev_bus,
                                    &record,
                                    &summary_of(&record),
                                    serde_json::json!({}),
                                );
                                hits.fetch_add(1, Ordering::Relaxed);
                                Ok::<_, hyper::Error>(answer)
                            }
                        });
                        let _ = tokio::time::timeout(
                            OAST_CONNECTION_TIMEOUT,
                            http1::Builder::new()
                                .timer(TokioTimer::new())
                                .header_read_timeout(OAST_READ_TIMEOUT)
                                // One that stays open takes the place of another callback.
                                .keep_alive(false)
                                // Who sends a request and is gone at once has called, too.
                                .half_close(true)
                                .serve_connection(io, svc),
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

#[cfg(test)]
mod tests {
    use super::*;
    use base64::Engine;
    use domain::{EventKind, HoneytokenRow, OastPayload};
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

    fn payload(id: &str) -> OastPayload {
        OastPayload {
            id: id.to_string(),
            created_at_ms: 1,
            server: String::new(),
            run: String::new(),
            probe_json: String::new(),
            settled: false,
        }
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
    async fn unreadable_canaries_keep_only_an_id_handed_out()
    -> Result<(), Box<dyn std::error::Error>> {
        let dir = tempfile::tempdir()?;
        let path = dir.path().join("workspace.db");
        let store = WorkspaceStore::open(&path)?;
        let mut catcher =
            start_loopback_oast_catcher("127.0.0.1:0", store.clone(), EventBus::new()).await?;
        rusqlite::Connection::open(&path)?.execute_batch("DROP TABLE honeytokens")?;
        let marker = generate_oast_identifier();
        store.add_oast_payloads(&[payload(&marker)])?;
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
        let audit = reopened.list_protection_audit_rows(10)?;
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

        // The first is never handed out.
        store.add_oast_payloads(&[payload(&ids[1]), payload(&ids[2])])?;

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
        client.get(catcher.callback_url(&ids[0])).send().await?;

        let hits = store.list_oast_hits(0, 10)?;
        assert_eq!(hits.len(), 3);
        let attributed: Vec<Option<&str>> = hits
            .iter()
            .rev()
            .map(|hit| hit.payload_id.as_deref())
            .collect();
        assert_eq!(
            attributed,
            vec![Some(ids[1].as_str()), Some(ids[2].as_str()), None]
        );
        assert_eq!(hits[2].callback.token, ids[1]);
        assert_eq!(hits[2].callback.method, "GET");
        assert_eq!(catcher.hits_total.load(Ordering::Relaxed), 3);
        catcher.shutdown().await;
        Ok(())
    }
}
