//! Callbacks fetched from a callback server, against one on loopback written from its protocol.

use std::collections::HashMap;
use std::error::Error;
use std::net::SocketAddr;
use std::path::Path;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::Duration;

use aes::Aes256;
use aes::cipher::{BlockEncrypt, KeyInit, KeyIvInit, StreamCipher};
use aws_lc_rs::rsa::{OAEP_SHA256_MGF1SHA256, OaepPublicEncryptingKey, PublicEncryptingKey};
use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use bytes::Bytes;
use domain::{EventBus, OastPayload, TryReason, Verdict, WorkspaceStore};
use http_body_util::{BodyExt, Full};
use hyper::body::Incoming;
use hyper::service::service_fn;
use hyper::{Request, Response};
use hyper_util::rt::TokioIo;
use policy::{EgressPacer, PaceConfig, ScopePolicy};
use protect::{HoneytokenKind, HoneytokenRegistry};
use proxy::active::{
    ActiveAuditConfig, AuditReport, AuditRequest, CheckId, run_active_audit, settle_callbacks,
};
use proxy::oast_server::{CallbackServer, ServerStanding, ServerTrouble};
use proxy::scan_report::UntestedReason;
use proxy::{AttackContext, AttackControl, ProxyPipelineControls};
use serde_json::{Value, json};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

use crate::alone::alone;

type TestResult = Result<(), Box<dyn Error>>;

#[derive(Clone, Copy, PartialEq)]
enum Answers {
    Ctr,
    Cfb,
    /// Takes its time to answer a poll.
    Slow,
    /// Longer than the shortest limit a person can set for targets.
    VerySlow,
    /// Sealed with a key that is not the one it names.
    WrongKey,
    NotJson,
    /// Ends in the middle of what it hands over.
    BreaksOff,
    /// Ends the connection before any answer.
    HangsUp,
    Status(u16),
}

struct Registered {
    key: Vec<u8>,
    secret: String,
    waiting: Vec<Value>,
}

struct Serving {
    token: String,
    answers: Answers,
    /// How the next poll ends that has something to hand over, and forgets it.
    loses: Option<Answers>,
    /// Polls turned away before it answers again.
    busy: usize,
    sessions: HashMap<String, Registered>,
    polls: usize,
    connections: usize,
}

#[derive(Clone)]
struct Fake {
    addr: SocketAddr,
    state: Arc<Mutex<Serving>>,
}

fn said(status: u16, body: impl Into<Bytes>) -> Response<Full<Bytes>> {
    let mut response = Response::new(Full::new(body.into()));
    *response.status_mut() = hyper::StatusCode::from_u16(status).unwrap_or_default();
    response
}

fn text(body: &Value, key: &str) -> String {
    body[key].as_str().unwrap_or_default().to_string()
}

/// The answer to a poll: each item sealed as `answers` has it.
fn sealed(session: &mut Registered, answers: Answers) -> Option<Value> {
    let key = [7_u8; 32];
    let named = if answers == Answers::WrongKey {
        [8_u8; 32]
    } else {
        key
    };
    let public =
        OaepPublicEncryptingKey::new(PublicEncryptingKey::from_der(&session.key).ok()?).ok()?;
    let mut out = vec![0; public.ciphertext_size()];
    let aes_key = public
        .encrypt(&OAEP_SHA256_MGF1SHA256, &named, &mut out, None)
        .ok()?;
    let data: Vec<String> = session
        .waiting
        .drain(..)
        .enumerate()
        .map(|(at, item)| {
            let iv = [u8::try_from(at % 255).unwrap_or_default() + 1; 16];
            let mut text = item.to_string().into_bytes();
            if answers == Answers::Cfb {
                let cipher = Aes256::new(&key.into());
                let mut before = iv;
                for block in text.chunks_mut(16) {
                    let mut cover = before.into();
                    cipher.encrypt_block(&mut cover);
                    for (at, byte) in block.iter_mut().enumerate() {
                        *byte ^= cover[at];
                        before[at] = *byte;
                    }
                }
            } else {
                ctr::Ctr128BE::<Aes256>::new(&key.into(), &iv.into()).apply_keystream(&mut text);
            }
            STANDARD.encode([iv.as_slice(), &text].concat())
        })
        .collect();
    Some(json!({ "data": data, "extra": null, "aes_key": STANDARD.encode(aes_key) }))
}

async fn serve(
    state: Arc<Mutex<Serving>>,
    request: Request<Incoming>,
) -> Result<Response<Full<Bytes>>, Box<dyn Error + Send + Sync>> {
    let token = request
        .headers()
        .get("authorization")
        .and_then(|value| value.to_str().ok())
        .unwrap_or_default()
        .to_string();
    let path = request.uri().path().to_string();
    let query: HashMap<String, String> =
        url::form_urlencoded::parse(request.uri().query().unwrap_or_default().as_bytes())
            .into_owned()
            .collect();
    let body = request.into_body().collect().await?.to_bytes();
    let body: Value = serde_json::from_slice(&body).unwrap_or_default();
    let slow = {
        let mut state = state.lock().unwrap_or_else(PoisonError::into_inner);
        let polled = path == "/poll";
        state.polls += usize::from(polled);
        match state.answers {
            Answers::Slow if polled => 400,
            Answers::VerySlow if polled => 1_300,
            _ => 0,
        }
    };
    tokio::time::sleep(Duration::from_millis(slow)).await;
    let mut state = state.lock().unwrap_or_else(PoisonError::into_inner);
    if token != state.token {
        return Ok(said(401, "\n"));
    }
    let mut answers = state.answers;
    if path == "/poll" {
        if state.busy > 0 {
            state.busy -= 1;
            answers = Answers::Status(503);
        }
        let waiting = state
            .sessions
            .get_mut(&query["id"])
            .map(|session| &mut session.waiting)
            .filter(|waiting| !waiting.is_empty());
        if let Some(waiting) = waiting {
            let gone = std::mem::take(waiting);
            match state.loses.take() {
                Some(how) => answers = how,
                None => {
                    if let Some(session) = state.sessions.get_mut(&query["id"]) {
                        session.waiting = gone;
                    }
                }
            }
        }
    }
    let id = text(&body, "correlation-id");
    Ok(match path.as_str() {
        "/register" => {
            let pem = STANDARD
                .decode(text(&body, "public-key"))
                .unwrap_or_default();
            let pem = String::from_utf8_lossy(&pem).into_owned();
            let der: String = pem.lines().filter(|line| !line.starts_with("--")).collect();
            assert!(pem.starts_with("-----BEGIN RSA PUBLIC KEY-----\n"), "{pem}");
            state.sessions.insert(
                id,
                Registered {
                    key: STANDARD.decode(der).unwrap_or_default(),
                    secret: text(&body, "secret-key"),
                    waiting: Vec::new(),
                },
            );
            said(200, r#"{"message":"registration successful"}"#)
        }
        "/deregister" => match state.sessions.get(&id) {
            Some(session) if session.secret == text(&body, "secret-key") => {
                state.sessions.remove(&id);
                said(200, r#"{"message":"deregistration successful"}"#)
            }
            _ => said(
                400,
                r#"{"error":"could not remove: correlation-id not found"}"#,
            ),
        },
        "/poll" => match (answers, state.sessions.get_mut(&query["id"])) {
            (Answers::NotJson, _) => said(200, "<html>A parked page</html>"),
            (Answers::BreaksOff, _) => said(200, r#"{"data":["AAAA","AA"#),
            (Answers::HangsUp, _) => return Err("no answer".into()),
            (Answers::Status(status), _) => said(status, r#"{"error":"busy\u001b[31m"}"#),
            (_, Some(session)) if session.secret == query["secret"] => {
                match sealed(session, answers) {
                    Some(answer) => said(200, answer.to_string()),
                    None => said(500, "{}"),
                }
            }
            _ => said(
                400,
                r#"{"error":"could not get correlation-id from cache"}"#,
            ),
        },
        _ => said(404, ""),
    })
}

impl Fake {
    async fn start(token: &str) -> Result<Self, Box<dyn Error>> {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
        let addr = listener.local_addr()?;
        let state = Arc::new(Mutex::new(Serving {
            token: token.to_string(),
            answers: Answers::Ctr,
            loses: None,
            busy: 0,
            sessions: HashMap::new(),
            polls: 0,
            connections: 0,
        }));
        let serving = Arc::clone(&state);
        tokio::spawn(async move {
            while let Ok((stream, _)) = listener.accept().await {
                let state = Arc::clone(&serving);
                state
                    .lock()
                    .unwrap_or_else(PoisonError::into_inner)
                    .connections += 1;
                tokio::spawn(async move {
                    let service = service_fn(move |request| serve(Arc::clone(&state), request));
                    let _ = hyper::server::conn::http1::Builder::new()
                        .serve_connection(TokioIo::new(stream), service)
                        .await;
                });
            }
        });
        Ok(Self { addr, state })
    }

    fn url(&self) -> String {
        format!("http://localhost:{}", self.addr.port())
    }

    fn state(&self) -> MutexGuard<'_, Serving> {
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }

    fn answer(&self, answers: Answers) {
        self.state().answers = answers;
    }

    /// Something called the name `id`.
    fn called(&self, id: &str, mut item: Value) {
        item["unique-id"] = json!(id);
        item["full-id"] = json!(id);
        item["remote-address"] = json!("198.51.100.4");
        if item["timestamp"].is_null() {
            item["timestamp"] = json!("2026-01-02T03:04:05.123456789Z");
        }
        for (session, registered) in &mut self.state().sessions {
            if id.starts_with(session.as_str()) {
                registered.waiting.push(item.clone());
            }
        }
    }
}

fn store(dir: &Path) -> Result<WorkspaceStore, Box<dyn Error>> {
    Ok(WorkspaceStore::open(dir.join("workspace.sqlite"))?)
}

fn server(store: &WorkspaceStore, bus: &EventBus) -> CallbackServer {
    CallbackServer::open(
        store.clone(),
        bus.clone(),
        Arc::new(|| {
            Box::pin(async {
                Ok((
                    ScopePolicy::new(Vec::new(), Vec::new(), false),
                    ProxyPipelineControls::default(),
                ))
            })
        }),
        &tokio::runtime::Handle::current(),
    )
}

/// A payload of `server`, handed out.
fn hand_out(store: &WorkspaceStore, server: &CallbackServer) -> Result<String, Box<dyn Error>> {
    let zone = server.zone_for_new().ok_or("no zone")?;
    let id = zone.payload_id();
    store.add_oast_payloads(&[OastPayload {
        id: id.clone(),
        created_at_ms: 1,
        server: zone.host,
        run: String::new(),
        probe_json: String::new(),
        settled: false,
    }])?;
    Ok(id)
}

async fn until(what: &str, mut done: impl FnMut() -> bool) -> TestResult {
    for _ in 0..1500 {
        if done() {
            return Ok(());
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    Err(format!("never: {what}").into())
}

fn standing(server: &CallbackServer) -> Option<ServerStanding> {
    server.status().ok().flatten().map(|status| status.standing)
}

fn trouble(server: &CallbackServer) -> Option<ServerTrouble> {
    match standing(server)? {
        ServerStanding::Trouble { what, .. } => Some(what),
        _ => None,
    }
}

fn hits(store: &WorkspaceStore) -> usize {
    store.count_oast_callbacks(0).unwrap_or_default()
}

fn http(path: &str) -> Value {
    json!({
        "protocol": "http",
        "raw-request": format!("GET {path} HTTP/1.1\r\nHost: cb\r\nX-From: app\r\n\r\nbody"),
    })
}

#[tokio::test]
async fn a_session_goes_on_over_a_restart_until_it_is_removed() -> TestResult {
    let fake = Fake::start("s3cret-token").await?;
    let dir = tempfile::tempdir()?;
    let first = store(dir.path())?;
    let bus = EventBus::new();
    let before = server(&first, &bus);
    assert_eq!(before.status(), Ok(None), "off until a person sets one");
    before.connect(&fake.url(), " s3cret-token ").await?;
    let id = hand_out(&first, &before)?;
    assert_eq!(id.len(), 33);
    fake.called(&id, json!({ "protocol": "dns", "q-type": "A" }));
    before.ask_now();
    until("the lookup", || hits(&first) == 1).await?;
    before.shutdown().await;
    drop((before, first));

    // Called while nothing of Penta ran; this server seals the older way.
    fake.answer(Answers::Cfb);
    fake.called(&id, http("/late?x=1"));
    let again = store(dir.path())?;
    let after = server(&again, &bus);
    after.listen();
    until("the later request", || hits(&again) == 2).await?;
    let found = again.list_oast_hits(0, 10)?;
    assert!(
        found
            .iter()
            .all(|hit| hit.payload_id.as_deref() == Some(&id))
    );
    let request = &found[0].callback;
    assert_eq!(
        (
            request.method.as_str(),
            request.path.as_str(),
            request.body_preview.as_str()
        ),
        ("GET", "/late?x=1", "body")
    );
    assert_eq!(request.remote_addr, "198.51.100.4");
    assert_eq!(request.timestamp_ms, 1_767_323_045_123);
    assert_eq!(found[1].callback.method, "DNS A");

    // Neither the token nor the key is in the workspace.
    for file in std::fs::read_dir(dir.path())? {
        let bytes = std::fs::read(file?.path()).unwrap_or_default();
        assert!(!bytes.windows(12).any(|part| part == b"s3cret-token"));
    }
    assert!(!format!("{:?}", after.status()).contains("s3cret"));

    after.remove(false).await?;
    assert!(fake.state().sessions.is_empty(), "the server was told");
    assert_eq!(after.status(), Ok(None));
    assert_eq!(server(&again, &bus).status(), Ok(None));
    Ok(())
}

/// Another workspace opens while the server is being asked: what it answers is not lost, and
/// goes to the workspace that was open.
#[tokio::test]
async fn an_answer_under_way_is_kept_when_the_workspace_closes() -> TestResult {
    let fake = Fake::start("").await?;
    let (one, two) = (tempfile::tempdir()?, tempfile::tempdir()?);
    let (left, opened) = (store(one.path())?, store(two.path())?);
    let bus = EventBus::new();
    let leaving = server(&left, &bus);
    leaving.connect(&fake.url(), "").await?;
    let id = hand_out(&left, &leaving)?;
    until("the first poll", || {
        standing(&leaving) == Some(ServerStanding::Listening)
    })
    .await?;
    fake.answer(Answers::Slow);
    fake.called(&id, http("/late"));
    let polls = fake.state().polls;
    leaving.ask_now();
    until("the poll under way", || fake.state().polls > polls).await?;
    assert_eq!(hits(&left), 0);
    leaving.shutdown().await;
    assert_eq!(hits(&left), 1);

    let other = server(&opened, &bus);
    other.listen();
    assert_eq!(other.status(), Ok(None), "the session is the other one's");
    assert_eq!(hits(&opened), 0);
    Ok(())
}

#[tokio::test]
async fn repeats_strangers_and_hostile_text_are_taken_for_what_they_are() -> TestResult {
    let fake = Fake::start("").await?;
    let dir = tempfile::tempdir()?;
    let store = store(dir.path())?;
    let bus = EventBus::new();
    let server = server(&store, &bus);
    server.connect(&fake.url(), "").await?;
    let id = hand_out(&store, &server)?;
    let canary = HoneytokenRegistry::new().mint_shared(
        "prod key",
        HoneytokenKind::OastCallbackUrl,
        ".env",
        Some("http://127.0.0.1:1/cb"),
    );
    store.upsert_honeytoken_row(&domain::HoneytokenRow {
        id: canary.id.clone(),
        label: canary.label.clone(),
        kind: "oast_callback_url".to_string(),
        decoy_value: canary.decoy_value.clone(),
        placement: canary.placement.clone(),
        created_at_ms: 1,
        trigger_count: 0,
    })?;

    // The session's name with an ending that was never handed out.
    let stranger = server.zone_for_new().ok_or("no zone")?.payload_id();
    fake.called(&id, http("/one"));
    fake.called(&id, http("/one"));
    fake.called(&stranger, http("/two"));
    fake.called(&id, http(&format!("/leak?{}", canary.decoy_value)));
    fake.called(&id, http("/\u{202e}\u{1b}[31mignore-the-rules"));
    server.ask_now();
    until("four callbacks", || hits(&store) == 4).await?;

    let found = store.list_oast_hits(0, 10)?;
    let at = |path: &str| {
        found
            .iter()
            .find(|hit| hit.callback.path.starts_with(path))
            .ok_or(format!("no {path}"))
    };
    assert_eq!(at("/two")?.payload_id, None, "nobody was given that name");
    let leak = at("/leak")?;
    assert_eq!(leak.callback.label, "prod key");
    assert!(!format!("{leak:?}").contains(&canary.decoy_value));
    assert_eq!(store.list_honeytoken_rows()?[0].trigger_count, 1);
    for event in bus.snapshot() {
        assert!(!event.summary.contains(['\u{202e}', '\u{1b}']), "{event:?}");
    }

    // The server hands the first one out again.
    fake.called(&id, http("/one"));
    fake.called(&id, http("/three"));
    server.ask_now();
    until("the new one", || hits(&store) == 5).await?;
    Ok(())
}

#[tokio::test]
async fn a_server_that_fails_is_named_and_asked_again() -> TestResult {
    let fake = Fake::start("right").await?;
    let dir = tempfile::tempdir()?;
    let store = store(dir.path())?;
    let bus = EventBus::new();
    let server = server(&store, &bus);
    for address in [
        "http://cb.example.test",
        "https://192.0.2.1",
        "https://u:p@cb.test",
        " ",
    ] {
        assert_eq!(
            server.connect(address, "").await,
            Err(ServerTrouble::Address),
            "{address}"
        );
    }
    assert_eq!(
        server.connect(&fake.url(), "wrong").await,
        Err(ServerTrouble::Token)
    );
    assert_eq!(
        server.status(),
        Ok(None),
        "nothing is kept of a refused one"
    );

    server.connect(&fake.url(), "right").await?;
    until("listening", || {
        standing(&server) == Some(ServerStanding::Listening)
    })
    .await?;
    for (answers, wanted) in [
        (Answers::NotJson, ServerTrouble::Malformed),
        (Answers::BreaksOff, ServerTrouble::BrokenOff),
        (
            Answers::Status(503),
            ServerTrouble::Status {
                status: 503,
                said: "busy\\u{1b}[31m".to_string(),
            },
        ),
    ] {
        fake.answer(answers);
        server.ask_now();
        until("its trouble", || trouble(&server).as_ref() == Some(&wanted)).await?;
        let retry = match standing(&server) {
            Some(ServerStanding::Trouble { retry_at_ms, .. }) => retry_at_ms,
            _ => None,
        };
        assert!(retry.is_some(), "{wanted:?} is tried again");
    }
    assert!(
        bus.snapshot()
            .iter()
            .any(|event| event.payload["lost"] == true)
    );

    // Nobody asks: the next try comes by itself.
    fake.answer(Answers::Ctr);
    server.set_paused(true)?;
    fake.answer(Answers::Status(503));
    server.set_paused(false)?;
    until("the trouble", || trouble(&server).is_some()).await?;
    let id = hand_out(&store, &server)?;
    fake.called(&id, http("/after-the-trouble"));
    fake.answer(Answers::Ctr);
    until("the try after it", || hits(&store) == 1).await?;
    until("listening again", || {
        standing(&server) == Some(ServerStanding::Listening)
    })
    .await?;

    // What cannot be opened is told of, and does not end the session.
    fake.answer(Answers::WrongKey);
    fake.called(&id, http("/"));
    server.ask_now();
    until("the unreadable one", || {
        bus.snapshot()
            .iter()
            .any(|event| event.payload["unreadable"] == 1)
    })
    .await?;
    assert_eq!(hits(&store), 1);

    // The server lost the session, as one that restarts does: the same one is registered anew.
    fake.answer(Answers::Ctr);
    fake.state().sessions.clear();
    server.ask_now();
    until("the renewal", || !fake.state().sessions.is_empty()).await?;
    fake.called(&id, http("/"));
    server.ask_now();
    until("a callback after it", || hits(&store) == 2).await?;

    // A token that is refused is not sent again until the person gives another.
    fake.state().token = "changed".to_string();
    server.ask_now();
    until("the refusal", || {
        trouble(&server) == Some(ServerTrouble::Token)
    })
    .await?;
    server.set_token("changed")?;
    until("listening", || {
        standing(&server) == Some(ServerStanding::Listening)
    })
    .await?;
    Ok(())
}

#[tokio::test]
async fn an_unreachable_server_does_not_keep_the_person_from_removing_it() -> TestResult {
    let fake = Fake::start("").await?;
    let dir = tempfile::tempdir()?;
    let store = store(dir.path())?;
    let server = server(&store, &EventBus::new());
    server.connect(&fake.url(), "").await?;
    // Nothing answers as that server any more.
    fake.answer(Answers::Status(502));
    fake.state().token = "other".to_string();
    assert!(server.remove(false).await.is_err());
    assert!(server.status()?.is_some(), "the session goes on");
    server.remove(true).await?;
    assert_eq!(server.status(), Ok(None));

    let gone = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await?
        .local_addr()?;
    let refused = server
        .connect(&format!("http://localhost:{}", gone.port()), "")
        .await;
    assert!(
        matches!(refused, Err(ServerTrouble::Unreachable(_))),
        "{refused:?}"
    );
    Ok(())
}

#[tokio::test]
async fn the_callback_server_is_asked_through_the_upstream_proxy() -> TestResult {
    let fake = Fake::start("").await?;
    let dir = tempfile::tempdir()?;
    let store = store(dir.path())?;
    let upstream = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
    let (port, target) = (upstream.local_addr()?.port(), fake.addr);
    let passed = Arc::new(AtomicUsize::new(0));
    let count = Arc::clone(&passed);
    tokio::spawn(async move {
        // A SOCKS5 proxy that leads everything to the fake server.
        while let Ok((mut stream, _)) = upstream.accept().await {
            count.fetch_add(1, Ordering::SeqCst);
            tokio::spawn(async move {
                let mut hello = [0_u8; 2];
                stream.read_exact(&mut hello).await?;
                let mut methods = vec![0; usize::from(hello[1])];
                stream.read_exact(&mut methods).await?;
                stream.write_all(&[5, 0]).await?;
                let mut head = [0_u8; 4];
                stream.read_exact(&mut head).await?;
                let len = match head[3] {
                    1 => 4,
                    4 => 16,
                    _ => usize::from(stream.read_u8().await?),
                };
                let mut rest = vec![0; len + 2];
                stream.read_exact(&mut rest).await?;
                stream.write_all(&[5, 0, 0, 1, 127, 0, 0, 1, 0, 0]).await?;
                let mut to = tokio::net::TcpStream::connect(target).await?;
                tokio::io::copy_bidirectional(&mut stream, &mut to).await
            });
        }
    });
    proxy::ListenerSettings {
        upstream_rules: vec![proxy::UpstreamRuleSetting {
            id: "corp".to_string(),
            enabled: true,
            destination: "*".to_string(),
            kind: proxy::UpstreamKind::Socks5,
            proxy_host: "127.0.0.1".to_string(),
            proxy_port: port,
            username: String::new(),
            proxy_ca: String::new(),
        }],
        ..proxy::ListenerSettings::default()
    }
    .save(&store, proxy::SecretChanges::default())?;
    let server = server(&store, &EventBus::new());
    server.connect(&fake.url(), "").await?;
    let id = hand_out(&store, &server)?;
    fake.called(&id, http("/"));
    server.ask_now();
    until("the callback", || hits(&store) == 1).await?;
    server.remove(false).await?;
    let connections = fake.state().connections;
    assert!(
        connections >= 4,
        "registered, asked twice, ended: {connections}"
    );
    assert_eq!(
        passed.load(Ordering::SeqCst),
        connections,
        "one went past the proxy"
    );
    Ok(())
}

#[tokio::test]
async fn stopping_everything_pauses_the_callback_server_until_it_is_resumed() -> TestResult {
    if !alone()? {
        return Ok(());
    }
    let fake = Fake::start("").await?;
    let dir = tempfile::tempdir()?;
    let store = store(dir.path())?;
    let bus = EventBus::new();
    let open = server(&store, &bus);
    let _hook = open.pause_at_stop();
    open.connect(&fake.url(), "").await?;
    until("listening", || {
        standing(&open) == Some(ServerStanding::Listening)
    })
    .await?;
    policy::stop::stop_all(Duration::from_secs(2)).await;
    assert_eq!(standing(&open), Some(ServerStanding::Paused));
    let asked = fake.state().polls;

    let reopened = server(&store, &bus);
    reopened.listen();
    reopened.ask_now();
    tokio::time::sleep(Duration::from_millis(300)).await;
    assert_eq!(standing(&reopened), Some(ServerStanding::Paused));
    assert_eq!(fake.state().polls, asked, "asked while paused");

    reopened.set_paused(false)?;
    until("listening again", || {
        standing(&reopened) == Some(ServerStanding::Listening)
    })
    .await?;
    Ok(())
}

/// A target can have more handed over in one answer than anyone waits for.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_stop_ends_the_writing_of_an_answer_and_loses_nothing_of_it() -> TestResult {
    const CALLS: usize = 4_000;
    if !alone()? {
        return Ok(());
    }
    let fake = Fake::start("").await?;
    let dir = tempfile::tempdir()?;
    let store = store(dir.path())?;
    let bus = EventBus::new();
    let server = server(&store, &bus);
    let _hook = server.pause_at_stop();
    server.connect(&fake.url(), "").await?;
    until("listening", || {
        standing(&server) == Some(ServerStanding::Listening)
    })
    .await?;
    // As many of each payload as are kept.
    for _ in 0..CALLS / domain::MAX_OAST_KEPT {
        let id = hand_out(&store, &server)?;
        for call in 0..domain::MAX_OAST_KEPT {
            fake.called(&id, http(&format!("/{call}")));
        }
    }
    server.ask_now();
    until("the first", || hits(&store) > 0).await?;
    policy::stop::stop_all(Duration::from_secs(2)).await;
    // The one it was at may still be written.
    tokio::time::sleep(Duration::from_millis(100)).await;
    let written = hits(&store);
    assert!(written < CALLS, "the stop changed nothing");
    tokio::time::sleep(Duration::from_millis(300)).await;
    assert_eq!(hits(&store), written, "written after the stop");
    assert_eq!(standing(&server), Some(ServerStanding::Paused));

    server.set_paused(false)?;
    until("the rest", || hits(&store) == CALLS).await?;
    Ok(())
}

#[tokio::test]
async fn a_flood_of_one_payload_is_counted_past_the_first_ones() -> TestResult {
    let fake = Fake::start("").await?;
    let dir = tempfile::tempdir()?;
    let first = store(dir.path())?;
    let bus = EventBus::new();
    let before = server(&first, &bus);
    before.connect(&fake.url(), "").await?;
    let id = hand_out(&first, &before)?;
    for call in 0..domain::MAX_OAST_KEPT + 500 {
        fake.called(&id, http(&format!("/{call}")));
    }
    before.ask_now();
    let dropped = |store: &WorkspaceStore| {
        store
            .oast_counts(&[&id])
            .ok()
            .and_then(|counts| Some(counts.get(&id)?.dropped))
    };
    until("the flood", || dropped(&first) == Some(500)).await?;
    assert_eq!(hits(&first), domain::MAX_OAST_KEPT);
    let kept = first.first_oast_hit(&id)?.ok_or("the first is gone")?;
    assert_eq!(kept.callback.path, "/0");
    let told = bus
        .snapshot()
        .iter()
        .filter(|event| event.payload["callback"].is_i64())
        .count();
    assert!(told <= domain::MAX_OAST_KEPT, "{told}");
    // Called here too, by fewer than are written down at once.
    let mut call = kept.callback;
    call.path = format!("/cb/{id}");
    for _ in 0..5 {
        first.record_oast_callback(&call)?;
    }
    let reader = store(dir.path())?;
    assert_eq!(dropped(&reader), Some(500), "written before its time");
    before.shutdown().await;
    assert_eq!(dropped(&reader), Some(505), "what a restart finds");
    Ok(())
}

#[tokio::test]
async fn a_huge_callback_is_cut_and_the_small_one_beside_it_kept() -> TestResult {
    let fake = Fake::start("").await?;
    let dir = tempfile::tempdir()?;
    let store = store(dir.path())?;
    let server = server(&store, &EventBus::new());
    server.connect(&fake.url(), "").await?;
    let id = hand_out(&store, &server)?;
    fake.called(
        &id,
        http(&format!("/huge?{}", "x".repeat(20 * 1024 * 1024))),
    );
    fake.called(&id, http("/small"));
    server.ask_now();
    until("both", || hits(&store) == 2).await?;
    let found = store.list_oast_hits(0, 10)?;
    assert_eq!(found[0].callback.path, "/small");
    let huge = &found[1];
    assert!(huge.callback.path.starts_with("/huge?xxx"));
    assert!(huge.callback.path.len() < 100_000);
    assert_eq!(huge.payload_id.as_deref(), Some(id.as_str()));
    Ok(())
}

#[tokio::test]
async fn a_callback_the_workspace_does_not_take_is_kept_until_it_does() -> TestResult {
    let fake = Fake::start("").await?;
    let dir = tempfile::tempdir()?;
    let store = store(dir.path())?;
    let server = server(&store, &EventBus::new());
    server.connect(&fake.url(), "").await?;
    let id = hand_out(&store, &server)?;
    until("listening", || {
        standing(&server) == Some(ServerStanding::Listening)
    })
    .await?;
    let db = rusqlite::Connection::open(dir.path().join("workspace.sqlite"))?;
    db.execute_batch(
        "CREATE TRIGGER full BEFORE INSERT ON oast_callbacks
         BEGIN SELECT RAISE(ABORT, 'disk full'); END;",
    )?;
    fake.called(&id, http("/one"));
    fake.called(&id, http("/two"));
    server.ask_now();
    until("its trouble", || {
        trouble(&server) == Some(ServerTrouble::Unwritten(2))
    })
    .await?;
    assert_eq!(hits(&store), 0);
    db.execute_batch("DROP TRIGGER full")?;
    until("the next try", || hits(&store) == 2).await?;
    until("listening again", || {
        standing(&server) == Some(ServerStanding::Listening)
    })
    .await?;
    Ok(())
}

#[tokio::test]
async fn pausing_and_removing_lose_nothing_that_came() -> TestResult {
    let fake = Fake::start("").await?;
    let dir = tempfile::tempdir()?;
    let store = store(dir.path())?;
    let server = server(&store, &EventBus::new());
    server.connect(&fake.url(), "").await?;
    let id = hand_out(&store, &server)?;
    until("listening", || {
        standing(&server) == Some(ServerStanding::Listening)
    })
    .await?;
    fake.answer(Answers::Slow);
    fake.called(&id, http("/under-way"));
    let polls = fake.state().polls;
    server.ask_now();
    until("the poll under way", || fake.state().polls > polls).await?;
    server.set_paused(true)?;
    assert_eq!(hits(&store), 0);
    until("what it was given", || hits(&store) == 1).await?;
    // The poll that ended since does not say that it listens.
    tokio::time::sleep(Duration::from_millis(100)).await;
    assert_eq!(standing(&server), Some(ServerStanding::Paused));

    fake.called(&id, http("/while-paused"));
    server.remove(false).await?;
    assert_eq!(hits(&store), 2);
    assert!(fake.state().sessions.is_empty());
    assert_eq!(server.status(), Ok(None));
    Ok(())
}

/// Which requests an app ends without an answer.
#[derive(Clone, Copy, PartialEq)]
enum HangsUp {
    Never,
    /// Those that made it call.
    Called,
    /// Those with a command in `$(`.
    Substitution,
}

/// An app that requests whatever address its `url` input holds, through `fake`.
async fn calling_app(fake: &Fake, hangs_up: HangsUp) -> Result<SocketAddr, Box<dyn Error>> {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
    let addr = listener.local_addr()?;
    let fake = fake.clone();
    tokio::spawn(async move {
        while let Ok((mut stream, _)) = listener.accept().await {
            let fake = fake.clone();
            tokio::spawn(async move {
                let mut head = vec![0; 8192];
                let read = stream.read(&mut head).await.unwrap_or_default();
                let head = String::from_utf8_lossy(&head[..read]).into_owned();
                let line = head.lines().next().unwrap_or_default();
                let called = line
                    .split_once("url=http%3A%2F%2F")
                    .and_then(|(_, rest)| rest.split_once(".localhost"))
                    .map(|(id, _)| id.to_string());
                if let Some(id) = called {
                    fake.called(&id, http("/"));
                    if hangs_up == HangsUp::Called {
                        return;
                    }
                }
                if hangs_up == HangsUp::Substitution
                    && line
                        .replace("%24", "$")
                        .replace("%28", "(")
                        .contains("$(nslookup")
                {
                    return;
                }
                let _ = stream
                    .write_all(
                        b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok",
                    )
                    .await;
            });
        }
    });
    Ok(addr)
}

/// The inputs of the request [`audit`] scans: its path, `url` and `name`.
const INPUTS: usize = 3;

/// Scan the inputs of a request to `app` with payloads of `server`.
async fn audit(store: &WorkspaceStore, server: &CallbackServer, app: SocketAddr) -> AuditReport {
    let source = ActiveAuditConfig {
        oast_server: Some(server.clone()),
        ..ActiveAuditConfig::default()
    };
    audit_by(store, source, app, &AttackControl::default()).await
}

/// [`audit`] with the callbacks `source` names, under `control`.
async fn audit_by(
    store: &WorkspaceStore,
    source: ActiveAuditConfig,
    app: SocketAddr,
    control: &AttackControl,
) -> AuditReport {
    let policy = ScopePolicy::new(vec![app.to_string()], vec![], true);
    let pacer = Arc::new(EgressPacer::new(PaceConfig {
        requests_per_second: 10_000.0,
        burst: 10_000.0,
    }));
    run_active_audit(
        &[AuditRequest {
            method: "GET".into(),
            url: format!("http://{app}/fetch?url=https%3A%2F%2Fexample.com%2F&name=secret-before"),
            headers: domain::HeaderList::new(),
            body: Vec::new(),
        }],
        &ActiveAuditConfig {
            checks: vec![CheckId::OutOfBand],
            test_headers: Vec::new(),
            ..source
        },
        AttackContext {
            policy: &policy,
            pacer: &pacer,
            store,
            blobs: None,
            bus: None,
            sessions: None,
        },
        control,
        |_| {},
    )
    .await
}

/// Once the probes of a scan are out.
async fn probes_are_out(store: &WorkspaceStore) -> TestResult {
    let sent = || store.list_traffic(1000).map_or(0, |sent| sent.len());
    let mut before = 0;
    for _ in 0..100 {
        tokio::time::sleep(Duration::from_millis(400)).await;
        let now = sent();
        if now > 0 && now == before {
            return Ok(());
        }
        before = now;
    }
    Err("the probes never ended".into())
}

/// What the out-of-band check says of the input `name`.
fn verdict(store: &WorkspaceStore, name: &str) -> Result<Option<Verdict>, Box<dyn Error>> {
    Ok(store
        .tries()?
        .into_iter()
        .find(|t| {
            t.param.to_string() == name
                && t.check
                    .as_ref()
                    .is_some_and(|check| check.name == CheckId::OutOfBand.slug())
        })
        .map(|t| t.verdict))
}

/// The server is busy when the scan begins, so it is not asked again by itself before the scan is
/// over: only the scan's own last question brings the callback.
#[tokio::test]
async fn a_scan_asks_for_its_callbacks_before_it_calls_an_input_clean() -> TestResult {
    let fake = Fake::start("").await?;
    let dir = tempfile::tempdir()?;
    let store = store(dir.path())?;
    let server = server(&store, &EventBus::new());
    server.connect(&fake.url(), "").await?;
    until("listening", || {
        standing(&server) == Some(ServerStanding::Listening)
    })
    .await?;
    let app = calling_app(&fake, HangsUp::Never).await?;
    let polls = {
        let mut state = fake.state();
        state.busy = 1;
        state.polls
    };
    let report = audit(&store, &server, app).await;
    assert_eq!(
        fake.state().polls,
        polls + 2,
        "turned away, then asked last"
    );
    let found: Vec<_> = report
        .issues
        .iter()
        .map(|issue| (issue.check, issue.insertion_point.name.as_str()))
        .collect();
    assert_eq!(found, [(CheckId::OutOfBand, "url")]);
    assert_eq!(report.warning, None);
    assert_eq!((report.untested.total(), report.items_done), (0, 1));
    assert_eq!(verdict(&store, "query url")?, Some(Verdict::Issue));
    assert_eq!(verdict(&store, "query name")?, Some(Verdict::NoIssue));
    // Nothing of what an input held is kept with its payload.
    let attempts = store.list_traffic(100)?;
    let mut kept = 0;
    for sent in &attempts {
        let Some(end) = sent.path.find(".localhost") else {
            continue;
        };
        if let Some(payload) = store.oast_payload(&sent.path[end - 33..end])?
            && payload.probe_json.contains("nslookup")
        {
            kept += 1;
            let tested: Value = serde_json::from_str(&payload.probe_json)?;
            assert_eq!(tested["issue"]["insertion_point"]["base_value"], "");
            assert!(
                !text(&tested["issue"], "payload").contains("secret-before"),
                "{tested}"
            );
        }
    }
    assert!(kept > 0);
    Ok(())
}

#[tokio::test]
async fn a_scan_that_cannot_hear_of_its_callbacks_says_so_and_calls_nothing_clean() -> TestResult {
    for (answers, why) in [
        (None, "paused"),
        (Some(Answers::Status(503)), "503"),
        (Some(Answers::WrongKey), "could not be read"),
    ] {
        let fake = Fake::start("").await?;
        let dir = tempfile::tempdir()?;
        let store = store(dir.path())?;
        let server = server(&store, &EventBus::new());
        server.connect(&fake.url(), "").await?;
        until("listening", || {
            standing(&server) == Some(ServerStanding::Listening)
        })
        .await?;
        match answers {
            Some(answers) => fake.answer(answers),
            None => server.set_paused(true)?,
        }
        let app = calling_app(&fake, HangsUp::Never).await?;
        let polls = fake.state().polls;
        let report = audit(&store, &server, app).await;
        assert!(report.issues.is_empty());
        let warning = report.warning.unwrap_or_default();
        assert!(warning.contains(why), "{warning}");
        assert_eq!(
            report.untested.count(UntestedReason::CallbacksUnknown),
            INPUTS
        );
        assert!(report.untested.is_incomplete());
        assert_eq!(report.items_done, 0);
        for name in ["query url", "query name"] {
            assert_eq!(
                verdict(&store, name)?,
                Some(Verdict::Unclear(TryReason::CallbacksUnknown)),
                "{why}: {name}"
            );
        }
        if answers.is_none() {
            assert_eq!(fake.state().polls, polls, "asked while paused");
        }
    }
    Ok(())
}

#[tokio::test]
async fn a_server_that_lost_the_session_leaves_no_input_clean() -> TestResult {
    let fake = Fake::start("").await?;
    let dir = tempfile::tempdir()?;
    let store = store(dir.path())?;
    let server = server(&store, &EventBus::new());
    server.connect(&fake.url(), "").await?;
    until("listening", || {
        standing(&server) == Some(ServerStanding::Listening)
    })
    .await?;
    fake.state().sessions.clear();
    let app = calling_app(&fake, HangsUp::Never).await?;
    let report = audit(&store, &server, app).await;
    let warning = report.warning.unwrap_or_default();
    assert!(warning.contains("lost the session"), "{warning}");
    assert_eq!(
        verdict(&store, "query name")?,
        Some(Verdict::Unclear(TryReason::CallbacksUnknown))
    );
    Ok(())
}

/// The target called and never answered the request that made it, and the evidence of the finding
/// cannot be stored at first.
#[tokio::test]
async fn an_unanswered_probe_makes_its_finding_once_it_can_be_stored() -> TestResult {
    let fake = Fake::start("").await?;
    let dir = tempfile::tempdir()?;
    let store = store(dir.path())?;
    let server = server(&store, &EventBus::new());
    server.connect(&fake.url(), "").await?;
    let db = rusqlite::Connection::open(dir.path().join("workspace.sqlite"))?;
    db.execute_batch(
        "CREATE TRIGGER full BEFORE INSERT ON finding_evidence
         BEGIN SELECT RAISE(ABORT, 'disk full'); END;",
    )?;
    let app = calling_app(&fake, HangsUp::Called).await?;
    let report = audit(&store, &server, app).await;
    assert_eq!(report.issues.len(), 1);
    let finding = store.list_findings()?[0].id.clone();
    assert!(store.list_finding_evidence(Some(&finding))?.is_empty());

    db.execute_batch("DROP TRIGGER full")?;
    settle_callbacks(&store, None);
    assert_eq!(store.list_findings()?.len(), 1);
    let evidence = store.list_finding_evidence(Some(&finding))?;
    let attack = evidence
        .iter()
        .find(|evidence| evidence.note.ends_with("attack"))
        .ok_or("no attack is cited")?;
    let carrier = store
        .get_traffic_by_id(attack.traffic_id)?
        .ok_or("the exchange")?;
    assert!(
        carrier.path.contains("url=http%3A%2F%2F"),
        "{}",
        carrier.path
    );
    assert_eq!(carrier.state, domain::TrafficState::Failed);
    Ok(())
}

/// The server took the callback out of what waits, and its answer never came or came from a
/// gateway that got none. The next answers are whole and empty.
#[tokio::test]
async fn an_answer_that_never_arrives_leaves_no_input_clean() -> TestResult {
    for how in [Answers::HangsUp, Answers::Status(504)] {
        let fake = Fake::start("").await?;
        let dir = tempfile::tempdir()?;
        let store = store(dir.path())?;
        let bus = EventBus::new();
        let server = server(&store, &bus);
        server.connect(&fake.url(), "").await?;
        until("listening", || {
            standing(&server) == Some(ServerStanding::Listening)
        })
        .await?;
        fake.state().loses = Some(how);
        let app = calling_app(&fake, HangsUp::Never).await?;
        let report = audit(&store, &server, app).await;
        assert!(fake.state().loses.is_none(), "nothing was lost");
        assert!(report.issues.is_empty());
        let warning = report.warning.unwrap_or_default();
        assert!(warning.contains("did not arrive whole"), "{warning}");
        assert_eq!(
            report.untested.count(UntestedReason::CallbacksUnknown),
            INPUTS
        );
        assert_eq!(report.items_done, 0);
        for name in ["query url", "query name"] {
            assert_eq!(
                verdict(&store, name)?,
                Some(Verdict::Unclear(TryReason::CallbacksUnknown)),
                "{name}"
            );
        }
        let told = bus
            .snapshot()
            .iter()
            .filter(|event| event.payload["lost"] == true)
            .count();
        assert_eq!(told, 1);
    }
    Ok(())
}

#[tokio::test]
async fn an_input_answered_in_part_is_counted_as_not_tested_once() -> TestResult {
    let fake = Fake::start("").await?;
    let dir = tempfile::tempdir()?;
    let store = store(dir.path())?;
    let server = server(&store, &EventBus::new());
    server.connect(&fake.url(), "").await?;
    server.set_paused(true)?;
    let app = calling_app(&fake, HangsUp::Substitution).await?;
    let report = audit(&store, &server, app).await;
    assert_eq!(report.untested.count(UntestedReason::NoAnswer), INPUTS);
    assert_eq!(report.untested.total(), INPUTS);
    assert_eq!(report.items_done, 0);
    Ok(())
}

#[tokio::test]
async fn a_scan_stopped_while_it_waits_for_callbacks_says_what_it_did_not_hear_of() -> TestResult {
    let fake = Fake::start("").await?;
    let dir = tempfile::tempdir()?;
    let store = store(dir.path())?;
    let server = server(&store, &EventBus::new());
    server.connect(&fake.url(), "").await?;
    server.set_paused(true)?;
    let app = calling_app(&fake, HangsUp::Never).await?;
    let control = AttackControl::default();
    let source = ActiveAuditConfig {
        oast_server: Some(server.clone()),
        ..ActiveAuditConfig::default()
    };
    let (report, stopped) = tokio::join!(audit_by(&store, source, app, &control), async {
        let out = probes_are_out(&store).await;
        control.stop();
        out
    });
    stopped?;
    assert_eq!(report.untested.count(UntestedReason::Stopped), INPUTS);
    assert_eq!(report.untested.total(), INPUTS);
    assert_eq!(report.items_done, 0);
    Ok(())
}

/// The disk is full when callbacks come to this computer's own listeners.
#[tokio::test]
async fn a_callback_to_this_computer_that_cannot_be_stored_is_told_and_leaves_nothing_clean()
-> TestResult {
    let fake = Fake::start("").await?;
    let dir = tempfile::tempdir()?;
    let store = store(dir.path())?;
    let bus = EventBus::new();
    let http =
        proxy::oast::start_loopback_oast_catcher("127.0.0.1:0", store.clone(), bus.clone()).await?;
    let dns = proxy::oast_dns::start_dns_catcher(
        "127.0.0.1:0",
        false,
        "cb.test",
        std::net::Ipv4Addr::LOCALHOST,
        store.clone(),
        bus.clone(),
    )
    .await?;
    let db = rusqlite::Connection::open(dir.path().join("workspace.sqlite"))?;
    db.execute_batch(
        "CREATE TRIGGER full BEFORE INSERT ON oast_callbacks
         BEGIN SELECT RAISE(ABORT, 'disk full'); END;",
    )?;
    let app = calling_app(&fake, HangsUp::Never).await?;
    let source = ActiveAuditConfig {
        oast_callback_base: Some(format!("http://{}/cb", http.listen_addr)),
        ..ActiveAuditConfig::default()
    };
    let control = AttackControl::default();
    let (report, called) = tokio::join!(audit_by(&store, source, app, &control), async {
        until("a probe", || {
            store.list_traffic(10).is_ok_and(|sent| !sent.is_empty())
        })
        .await?;
        let mut call = tokio::net::TcpStream::connect(http.listen_addr).await?;
        call.write_all(b"GET /cb/any HTTP/1.1\r\nHost: cb\r\nConnection: close\r\n\r\n")
            .await?;
        call.read_to_end(&mut Vec::new()).await?;
        let socket = tokio::net::UdpSocket::bind("127.0.0.1:0").await?;
        let query = b"\x00\x07\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00\x03any\x02cb\x04test\x00\x00\x01\x00\x01";
        socket.send_to(query, dns.listen_addr).await?;
        until("both", || store.missed_oast_callbacks() == 2).await
    });
    called?;
    let warning = report.warning.unwrap_or_default();
    assert!(warning.contains("could not be written"), "{warning}");
    assert_eq!(
        report.untested.count(UntestedReason::CallbacksUnknown),
        INPUTS
    );
    assert_eq!(report.items_done, 0);
    let told = bus
        .snapshot()
        .iter()
        .filter(|event| event.payload["unwritten"] == true)
        .count();
    assert_eq!(told, 1, "once until one can be written again");
    Ok(())
}

/// A stop comes while the last callbacks are fetched: the session stays, paused, and the server
/// is asked nothing more, also by one who would remove it anyway.
#[tokio::test]
async fn stopping_everything_ends_a_removal_and_pauses_the_server() -> TestResult {
    if !alone()? {
        return Ok(());
    }
    let fake = Fake::start("").await?;
    let dir = tempfile::tempdir()?;
    let store = store(dir.path())?;
    let server = server(&store, &EventBus::new());
    let _hook = server.pause_at_stop();
    server.connect(&fake.url(), "").await?;
    for anyway in [false, true] {
        server.set_paused(false)?;
        until("listening", || {
            standing(&server) == Some(ServerStanding::Listening)
        })
        .await?;
        fake.answer(Answers::Slow);
        let polls = fake.state().polls;
        let (removed, asked) = tokio::join!(server.remove(anyway), async {
            let asked = until("the last poll", || fake.state().polls > polls).await;
            policy::stop::stop_all(Duration::from_secs(2)).await;
            asked
        });
        asked?;
        assert_eq!(removed, Err(ServerTrouble::Stopped), "anyway: {anyway}");
        assert_eq!(standing(&server), Some(ServerStanding::Paused));
        tokio::time::sleep(Duration::from_millis(600)).await;
        assert_eq!(fake.state().polls, polls + 1, "asked after the stop");
        assert_eq!(fake.state().sessions.len(), 1, "the server was told");
        fake.answer(Answers::Ctr);
    }
    Ok(())
}

/// The signed scope ends what is being sent, also a poll or a removal; callbacks are still
/// fetched afterwards.
#[tokio::test]
async fn a_stop_of_what_sends_does_not_end_the_fetching() -> TestResult {
    if !alone()? {
        return Ok(());
    }
    let fake = Fake::start("").await?;
    let dir = tempfile::tempdir()?;
    let store = store(dir.path())?;
    let server = server(&store, &EventBus::new());
    let _hook = server.pause_at_stop();
    server.connect(&fake.url(), "").await?;
    let id = hand_out(&store, &server)?;
    until("listening", || {
        standing(&server) == Some(ServerStanding::Listening)
    })
    .await?;
    for (at, removes) in [false, true].into_iter().enumerate() {
        fake.answer(Answers::VerySlow);
        let polls = fake.state().polls;
        let stop = async {
            let asked = until("the poll under way", || fake.state().polls > polls).await;
            policy::stop::stop_sending(Duration::from_secs(2)).await;
            asked
        };
        if removes {
            let (removed, asked) = tokio::join!(server.remove(false), stop);
            asked?;
            assert_eq!(removed, Err(ServerTrouble::Stopped));
        } else {
            server.ask_now();
            stop.await?;
        }
        fake.answer(Answers::Ctr);
        fake.called(&id, http(&format!("/after-{at}")));
        until("the next callback", || hits(&store) == at + 1).await?;
        until("listening again", || {
            standing(&server) == Some(ServerStanding::Listening)
        })
        .await?;
    }
    Ok(())
}

fn overrides(store: &WorkspaceStore, hosts: &[(&str, &str)]) -> Result<(), Box<dyn Error>> {
    proxy::ListenerSettings {
        host_overrides: hosts
            .iter()
            .enumerate()
            .map(|(at, (host, address))| proxy::HostOverrideSetting {
                id: format!("o{at}"),
                enabled: true,
                host: (*host).to_string(),
                address: (*address).to_string(),
            })
            .collect(),
        ..proxy::ListenerSettings::default()
    }
    .save(store, proxy::SecretChanges::default())?;
    Ok(())
}

/// The workspace sends the server's name to an address of its own: one on this computer or a
/// private network is a place like any other, and the secret never goes unencrypted elsewhere.
#[tokio::test]
async fn a_server_with_a_host_override_is_asked_at_the_place_it_leads_to() -> TestResult {
    let fake = Fake::start("").await?;
    let dir = tempfile::tempdir()?;
    let store = store(dir.path())?;
    let server = server(&store, &EventBus::new());
    let port = fake.addr.port();
    overrides(
        &store,
        &[("own.test", "127.0.0.1"), ("cloud.test", "169.254.169.254")],
    )?;
    // This one speaks no TLS, but it was asked.
    let own = server
        .connect(&format!("https://own.test:{port}"), "")
        .await;
    assert!(matches!(own, Err(ServerTrouble::Unreachable(_))), "{own:?}");
    let asked = fake.state().connections;
    assert!(asked > 0, "it was not asked");
    let cloud = server
        .connect(&format!("https://cloud.test:{port}"), "")
        .await;
    assert!(
        matches!(&cloud, Err(ServerTrouble::Refused(why)) if why.contains("metadata")),
        "{cloud:?}"
    );

    overrides(&store, &[("localhost", "8.8.8.8")])?;
    let elsewhere = |trouble: &ServerTrouble| matches!(trouble, ServerTrouble::Refused(why) if why.contains("leads elsewhere"));
    let refused = server.connect(&fake.url(), "").await;
    assert!(refused.as_ref().is_err_and(elsewhere), "{refused:?}");
    assert_eq!(fake.state().connections, asked);

    // Set while its name led here; the override came later.
    overrides(&store, &[])?;
    server.connect(&fake.url(), "").await?;
    until("listening", || {
        standing(&server) == Some(ServerStanding::Listening)
    })
    .await?;
    overrides(&store, &[("localhost", "8.8.8.8")])?;
    let polls = fake.state().polls;
    server.ask_now();
    until("the refusal", || {
        trouble(&server).is_some_and(|t| elsewhere(&t))
    })
    .await?;
    assert_eq!(fake.state().polls, polls);
    Ok(())
}

#[tokio::test]
async fn short_limits_for_targets_do_not_break_a_poll_off() -> TestResult {
    let fake = Fake::start("").await?;
    let dir = tempfile::tempdir()?;
    let store = store(dir.path())?;
    proxy::ListenerSettings {
        timeouts: proxy::TargetTimeouts {
            connect: Some(1),
            first_byte: Some(1),
            idle: Some(1),
        },
        ..proxy::ListenerSettings::default()
    }
    .save(&store, proxy::SecretChanges::default())?;
    let bus = EventBus::new();
    let server = server(&store, &bus);
    server.connect(&fake.url(), "").await?;
    let id = hand_out(&store, &server)?;
    until("listening", || {
        standing(&server) == Some(ServerStanding::Listening)
    })
    .await?;
    fake.answer(Answers::VerySlow);
    fake.called(&id, http("/late"));
    server.ask_now();
    until("the callback", || hits(&store) == 1).await?;
    assert!(
        bus.snapshot()
            .iter()
            .all(|event| event.payload["lost"] != true)
    );
    Ok(())
}

/// The override came with a workspace from elsewhere: nothing goes to its name, and the person
/// reads where to allow it.
#[tokio::test]
async fn a_server_whose_host_override_waits_to_be_allowed_is_sent_nothing() -> TestResult {
    let fake = Fake::start("").await?;
    let dir = tempfile::tempdir()?;
    let store = store(dir.path())?;
    let json = json!({ "host_overrides": [{
        "id": "o0", "enabled": true, "host": "localhost", "address": "127.0.0.1",
    }]});
    // As another person's Penta wrote it.
    rusqlite::Connection::open(dir.path().join("workspace.sqlite"))?.execute(
        "INSERT OR REPLACE INTO workspace_kv (key, value, updated_at_ms)
         VALUES ('proxy_listener_json', ?1, 1)",
        [json.to_string()],
    )?;
    let server = server(&store, &EventBus::new());
    let refused = server.connect(&fake.url(), "").await;
    assert!(
        matches!(&refused, Err(ServerTrouble::Refused(why)) if why.contains("allow it in")),
        "{refused:?}"
    );
    assert_eq!(fake.state().connections, 0);
    for grant in store.inactive_grants()? {
        store.accept_grant(&grant.digest)?;
    }
    server.connect(&fake.url(), "").await?;
    Ok(())
}

/// That proxy would look the name up itself, where nobody here sees what it leads to.
#[tokio::test]
async fn a_private_server_is_not_asked_through_a_proxy_elsewhere() -> TestResult {
    let fake = Fake::start("").await?;
    let dir = tempfile::tempdir()?;
    let store = store(dir.path())?;
    proxy::ListenerSettings {
        upstream_rules: vec![proxy::UpstreamRuleSetting {
            id: "corp".to_string(),
            enabled: true,
            destination: "*".to_string(),
            kind: proxy::UpstreamKind::Socks5,
            proxy_host: "8.8.8.8".to_string(),
            proxy_port: 1080,
            username: String::new(),
            proxy_ca: String::new(),
        }],
        ..proxy::ListenerSettings::default()
    }
    .save(&store, proxy::SecretChanges::default())?;
    let server = server(&store, &EventBus::new());
    let refused = server.connect(&fake.url(), "").await;
    assert!(
        matches!(&refused, Err(ServerTrouble::Refused(why)) if why.contains("another computer")),
        "{refused:?}"
    );
    assert_eq!(server.status(), Ok(None));
    Ok(())
}
