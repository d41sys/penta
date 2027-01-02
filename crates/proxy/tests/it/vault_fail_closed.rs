//! A response that cannot be decoded cannot be searched for the secret that was sent with its
//! request, so none of its bytes are kept or passed on.

use std::io::Write;
use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use domain::{BlobStore, EventBus, HeaderList, WorkspaceStore};
use flate2::Compression;
use flate2::write::{DeflateEncoder, GzEncoder, ZlibEncoder};
use policy::{EgressPacer, PaceConfig, ScopePolicy};
use protect::{
    AccessBundle, AgentVaultBroker, LeaseBroker, ProtectionAuditLog, SealedState, SecretVault,
};
use proxy::authz::{
    AuthzConfig, AuthzIdentity, AuthzOriginal, AuthzSessions, AuthzVerdict, check_authorization,
};
use proxy::intruder::{AttackContext, AttackControl};
use proxy::race::run_last_byte_race;
use proxy::replay::{RedirectMode, ReplayInput, replay_following_redirects};
use proxy::{
    ProxyConfig, ReplayOptions, ReplayRequest, redact_response_with_vault, replay_with_options,
    start_proxy_with_vault,
};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use zeroize::Zeroizing;

type TestResult = Result<(), Box<dyn std::error::Error>>;

const SECRET: &str = "failClosedKey7Qm2Lx";

/// Claims gzip and sends bytes that are not, with the request's `X-Key` among them.
async fn broken_gzip_server() -> std::io::Result<SocketAddr> {
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let addr = listener.local_addr()?;
    tokio::spawn(async move {
        while let Ok((mut sock, _)) = listener.accept().await {
            let mut buf = vec![0_u8; 8192];
            let _ = sock.read(&mut buf).await;
            let body = format!("not gzip: {SECRET}");
            let resp = format!(
                "HTTP/1.1 200 OK\r\nContent-Encoding: gzip\r\nContent-Length: {}\r\n\
                 Connection: close\r\n\r\n{body}",
                body.len()
            );
            let _ = sock.write_all(resp.as_bytes()).await;
        }
    });
    Ok(addr)
}

struct Env {
    policy: ScopePolicy,
    store: WorkspaceStore,
    blobs: BlobStore,
    broker: AgentVaultBroker,
    _dir: tempfile::TempDir,
}

impl Env {
    fn new(addr: SocketAddr, name: &str) -> Result<Self, Box<dyn std::error::Error>> {
        let dir = tempfile::Builder::new().prefix(name).tempdir()?;
        let broker = AgentVaultBroker::ephemeral();
        broker.put_secret(
            "operator",
            "env",
            "",
            "key",
            SECRET,
            AccessBundle::for_http(vec![addr.to_string()], vec!["GET".into()], vec![]),
        )?;
        Ok(Self {
            policy: ScopePolicy::new(vec![addr.to_string()], vec![], true),
            store: WorkspaceStore::open_in_memory()?,
            blobs: BlobStore::open(dir.path().join("blobs"))?,
            broker,
            _dir: dir,
        })
    }

    /// The one recorded exchange says why its body is gone and holds only the placeholder.
    fn assert_withheld(&self) -> TestResult {
        let record = self
            .store
            .list_traffic(1)?
            .pop()
            .ok_or("nothing recorded")?;
        assert!(
            record.state_reason.contains("withheld"),
            "{}",
            record.state_reason
        );
        let hash = record.response_blob_hash.ok_or("no response body")?;
        let body = String::from_utf8(self.blobs.get(&hash)?)?;
        assert!(body.starts_with("[REDACTED"), "{body}");
        assert!(!body.contains(SECRET));
        Ok(())
    }
}

#[tokio::test]
async fn an_undecodable_replay_response_is_replaced_by_a_placeholder() -> TestResult {
    let addr = broken_gzip_server().await?;
    let env = Env::new(addr, "replay")?;
    let mut headers = HeaderList::new();
    headers.push("X-Key", "{{vault:env/key}}");

    let response = replay_with_options(
        &ReplayRequest {
            method: "GET".into(),
            url: format!("http://{addr}/"),
            headers,
            body: Vec::new(),
        },
        &env.policy,
        &env.store,
        ReplayOptions {
            blobs: Some(&env.blobs),
            vault_broker: Some(&env.broker),
            ..ReplayOptions::default()
        },
    )
    .await?;

    assert!(!response.body_utf8.contains(SECRET));
    assert!(!String::from_utf8_lossy(&response.body).contains(SECRET));
    env.assert_withheld()
}

#[tokio::test]
async fn an_undecodable_proxied_response_reaches_neither_client_nor_history() -> TestResult {
    let addr = broken_gzip_server().await?;
    let env = Env::new(addr, "proxy")?;
    let running = start_proxy_with_vault(
        ProxyConfig {
            listen_addr: "127.0.0.1:0".to_string(),
            ..ProxyConfig::default()
        },
        env.policy.clone(),
        env.store.clone(),
        env.blobs.clone(),
        EventBus::new(),
        "vault-closed",
        Some(env.broker.clone()),
    )
    .await?;

    let mut client = TcpStream::connect(running.addr).await?;
    client
        .write_all(
            format!(
                "GET http://{addr}/ HTTP/1.1\r\nHost: {addr}\r\n{}X-Key: {{{{vault:env/key}}}}\r\n\
                 Connection: close\r\n\r\n",
                crate::asked_host::key_line(&running)
            )
            .as_bytes(),
        )
        .await?;
    let mut answer = Vec::new();
    client.read_to_end(&mut answer).await?;
    let answer = String::from_utf8_lossy(&answer);
    assert!(answer.contains("[REDACTED"), "{answer}");
    assert!(!answer.contains(SECRET), "{answer}");
    env.assert_withheld()
}

/// A program signs in to the proxy with its own credentials and has a secret filled in for as
/// long as it is lent: after that its request does not leave, and neither does the handle.
#[tokio::test]
async fn a_program_is_refused_by_the_proxy_once_its_lease_is_revoked() -> TestResult {
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let addr = listener.local_addr()?;
    let reached = Arc::new(AtomicUsize::new(0));
    let count = Arc::clone(&reached);
    tokio::spawn(async move {
        while let Ok((mut sock, _)) = listener.accept().await {
            let mut buf = vec![0_u8; 8192];
            let n = sock.read(&mut buf).await.unwrap_or(0);
            let request = String::from_utf8_lossy(&buf[..n]);
            if request.contains(SECRET) {
                count.fetch_add(1, Ordering::SeqCst);
            } else {
                count.fetch_add(100, Ordering::SeqCst);
            }
            if request.starts_with("GET /events") {
                let head = "HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\n\r\n";
                let _ = sock.write_all(head.as_bytes()).await;
                tokio::spawn(async move {
                    while sock.write_all(b"data: tick\n\n").await.is_ok() {
                        tokio::time::sleep(Duration::from_millis(100)).await;
                    }
                });
                continue;
            }
            let _ = sock
                .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok")
                .await;
        }
    });

    let env = Env::new(addr, "machine")?;
    let mut vault = SecretVault::from_master_key([7_u8; 32]);
    vault.put_secret(
        "env",
        "",
        "key",
        SECRET,
        AccessBundle::for_http(vec![addr.to_string()], vec!["GET".into()], vec![]),
    )?;
    vault.save_to_store(&env.store)?;
    let leases = || {
        LeaseBroker::open(SealedState::open(
            &vault,
            &env.store,
            ProtectionAuditLog::new(),
        ))
    };
    let outside = leases()?;
    let (program, secret) = outside.register("runner")?;
    let lease = outside.grant(&vault, &program.client_id, "env/key", 60)?;
    let running = start_proxy_with_vault(
        ProxyConfig {
            listen_addr: "127.0.0.1:0".to_string(),
            ..ProxyConfig::default()
        },
        env.policy.clone(),
        env.store.clone(),
        env.blobs.clone(),
        EventBus::new(),
        "machine",
        Some(AgentVaultBroker::new(vault.clone()).with_leases(leases()?)),
    )
    .await?;
    let credentials =
        proxy::encode_body_b64(format!("{}:{}", program.client_id, secret.as_str()).as_bytes());
    let send = async |path: &str| -> Result<TcpStream, std::io::Error> {
        let mut client = TcpStream::connect(running.addr).await?;
        client
            .write_all(
                format!(
                    "GET http://{addr}{path} HTTP/1.1\r\nHost: {addr}\r\n\
                     Proxy-Authorization: Basic {credentials}\r\n\
                     X-Key: {{{{vault:env/key}}}}\r\nConnection: close\r\n\r\n"
                )
                .as_bytes(),
            )
            .await?;
        Ok(client)
    };
    let ask = async || -> Result<String, std::io::Error> {
        let mut answer = String::new();
        send("/").await?.read_to_string(&mut answer).await?;
        Ok(answer)
    };

    let lent = ask().await?;
    assert!(lent.starts_with("HTTP/1.1 200"), "{lent}");
    let mut events = send("/events").await?;
    let mut start = [0_u8; 12];
    events.read_exact(&mut start).await?;
    assert_eq!(&start, b"HTTP/1.1 200");
    outside.revoke_lease(&lease.lease_id)?;
    // An event stream that is open is ended; the server itself never does.
    let mut rest = Vec::new();
    let _ = tokio::time::timeout(Duration::from_secs(30), events.read_to_end(&mut rest)).await?;
    let refused = ask().await?;
    assert!(!refused.starts_with("HTTP/1.1 200"), "{refused}");
    // One shut out is not served as someone unknown, whom a rule may give a secret.
    outside.revoke_identity(&program.client_id)?;
    let refused = ask().await?;
    assert!(refused.starts_with("HTTP/1.1 407"), "{refused}");
    assert!(
        refused
            .to_ascii_lowercase()
            .contains("proxy-authenticate: basic")
    );
    assert_eq!(reached.load(Ordering::SeqCst), 2);
    running.shutdown().await;
    Ok(())
}

fn gzip(data: &[u8]) -> std::io::Result<Vec<u8>> {
    let mut enc = GzEncoder::new(Vec::new(), Compression::default());
    enc.write_all(data)?;
    enc.finish()
}

fn zlib(data: &[u8]) -> std::io::Result<Vec<u8>> {
    let mut enc = ZlibEncoder::new(Vec::new(), Compression::default());
    enc.write_all(data)?;
    enc.finish()
}

fn raw_deflate(data: &[u8]) -> std::io::Result<Vec<u8>> {
    let mut enc = DeflateEncoder::new(Vec::new(), Compression::default());
    enc.write_all(data)?;
    enc.finish()
}

/// `data` (under 64 KiB) as a brotli stream of one uncompressed block.
fn brotli(data: &[u8]) -> Vec<u8> {
    let len = data.len() - 1;
    // WBITS 22, then a meta-block of MLEN bytes stored as they are, then the empty last one.
    let header = 0b1011_u32 | (u32::try_from(len).unwrap_or(0) << 7) | (1 << 23);
    let mut out = header.to_le_bytes()[..3].to_vec();
    out.extend_from_slice(data);
    out.push(3);
    out
}

fn scrubbed(encoding: &str, body: &[u8]) -> (Option<String>, Vec<u8>) {
    let redactor =
        protect::ResponseRedactor::from_secrets(vec![Zeroizing::new(SECRET.to_string())]);
    let mut headers = HeaderList::new();
    headers.push("Content-Encoding", encoding);
    let mut bytes = body.to_vec();
    let withheld = redact_response_with_vault(&redactor, &mut headers, &mut bytes);
    (withheld, bytes)
}

fn holds_secret(bytes: &[u8]) -> bool {
    bytes.windows(SECRET.len()).any(|w| w == SECRET.as_bytes())
}

#[test]
fn a_secret_in_a_later_gzip_member_is_scrubbed() -> TestResult {
    let mut body = gzip(b"harmless ")?;
    body.extend(gzip(format!("echo {SECRET}").as_bytes())?);
    let (withheld, kept) = scrubbed("gzip", &body);
    assert!(withheld.is_none(), "{withheld:?}");
    let text = String::from_utf8(kept)?;
    assert!(
        text.starts_with("harmless ") && !text.contains(SECRET),
        "{text:?}"
    );
    Ok(())
}

#[test]
fn bytes_the_decoder_did_not_read_withhold_the_body() -> TestResult {
    let harmless = b"harmless".as_slice();
    for (encoding, mut body) in [
        ("gzip", gzip(harmless)?),
        ("deflate", zlib(harmless)?),
        ("deflate", raw_deflate(harmless)?),
        ("br", brotli(harmless)),
    ] {
        let (withheld, kept) = scrubbed(encoding, &body);
        assert!(withheld.is_none(), "{encoding}: {withheld:?}");
        assert_eq!(kept, body, "{encoding}");
        body.extend_from_slice(SECRET.as_bytes());
        let (withheld, kept) = scrubbed(encoding, &body);
        assert!(withheld.is_some(), "{encoding}");
        assert!(!holds_secret(&kept), "{encoding}");
        // Further than any read-ahead of the decoder.
        let at = body.len() - SECRET.len();
        body.splice(at..at, vec![b' '; 16 * 1024]);
        let (withheld, kept) = scrubbed(encoding, &body);
        assert!(withheld.is_some(), "{encoding}, far behind");
        assert!(!holds_secret(&kept), "{encoding}, far behind");
    }
    Ok(())
}

/// HEAD, 204, 304 and empty redirects often name an encoding for the body they do not send.
#[test]
fn an_empty_body_is_passed_on_empty_whatever_its_encoding() {
    for encoding in ["gzip", "br", "deflate", "zstd", "gzip, br"] {
        let (withheld, kept) = scrubbed(encoding, b"");
        assert!(withheld.is_none(), "{encoding}: {withheld:?}");
        assert!(kept.is_empty(), "{encoding}");
    }
}

#[test]
fn stacked_and_unknown_encodings_withhold_the_body() -> TestResult {
    let plain = format!("echo {SECRET}");
    for (encoding, body) in [
        ("gzip, gzip", gzip(&gzip(plain.as_bytes())?)?),
        ("zstd", plain.clone().into_bytes()),
        ("x-custom", plain.clone().into_bytes()),
    ] {
        let (withheld, kept) = scrubbed(encoding, &body);
        assert!(withheld.is_some(), "{encoding}");
        assert!(!holds_secret(&kept), "{encoding}");
    }
    Ok(())
}

#[tokio::test]
async fn a_handle_no_vault_fills_in_never_reaches_the_server() -> TestResult {
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let addr = listener.local_addr()?;
    let hits = Arc::new(AtomicUsize::new(0));
    let seen = Arc::clone(&hits);
    tokio::spawn(async move {
        while let Ok((_sock, _)) = listener.accept().await {
            seen.fetch_add(1, Ordering::SeqCst);
        }
    });
    let env = Env::new(addr, "unresolved")?;
    let mut headers = HeaderList::new();
    headers.push("Authorization", "{{vault:role/user_a}}");
    let request = ReplayRequest {
        method: "GET".into(),
        url: format!("http://{addr}/"),
        headers,
        body: Vec::new(),
    };
    for broker in [None, Some(&env.broker)] {
        let sent = replay_with_options(
            &request,
            &env.policy,
            &env.store,
            ReplayOptions {
                vault_broker: broker,
                ..ReplayOptions::default()
            },
        )
        .await;
        let err = sent.err().ok_or("it was sent")?.to_string();
        assert!(
            err.contains("vault") && err.contains("nothing was sent"),
            "{err}"
        );
    }
    let raw = format!("GET / HTTP/1.1\r\nHost: {addr}\r\nX-Key: {{{{vault:env/key}}}}\r\n\r\n");
    let verbatim = replay_following_redirects(
        ReplayInput::Verbatim {
            url: &format!("http://{addr}/"),
            raw: raw.as_bytes(),
        },
        &env.policy,
        &env.store,
        ReplayOptions::default(),
        RedirectMode::Never,
        0,
    )
    .await;
    assert!(verbatim.is_err());
    let race = run_last_byte_race(
        &[request.clone(), request],
        &env.policy,
        &env.store,
        &proxy::ReplayOptions::default(),
        Duration::from_secs(2),
    )
    .await;
    assert!(race.is_err());
    assert_eq!(hits.load(Ordering::SeqCst), 0);
    Ok(())
}

#[tokio::test]
async fn a_withheld_body_is_not_evidence_of_a_bypass() -> TestResult {
    let addr = broken_gzip_server().await?;
    let env = Env::new(addr, "compare")?;
    let request = ReplayRequest {
        method: "GET".into(),
        url: format!("http://{addr}/"),
        headers: HeaderList::new(),
        body: Vec::new(),
    };
    let identity = AuthzIdentity {
        name: "bob".into(),
        headers: [("X-Key".to_string(), "{{vault:env/key}}".to_string())].into(),
    };
    let result = check_authorization(
        AuthzOriginal {
            request: &request,
            status: 200,
            body: b"[REDACTED]",
            traffic_id: None,
        },
        &[identity],
        Some(&env.broker),
        &AuthzSessions::default(),
        &AuthzConfig::default(),
        AttackContext {
            policy: &env.policy,
            pacer: &EgressPacer::new(PaceConfig {
                requests_per_second: 100.0,
                burst: 100.0,
            }),
            store: &env.store,
            blobs: Some(&env.blobs),
            bus: None,
            sessions: None,
        },
        &AttackControl::default(),
        proxy::authz::AccountUse {
            caller: proxy::Caller::Operator,
            sign_in: proxy::SignInMode::May,
        },
    )
    .await?
    .ok_or("no result")?;
    let bob = &result.variants[0];
    assert_eq!(bob.verdict, AuthzVerdict::Uncertain, "{bob:?}");
    let note = bob.note.as_deref().unwrap_or_default();
    assert!(note.contains("withheld"), "{note}");
    Ok(())
}

/// A role's cookie header is a handle with no cookie name of its own; a redirect that also sets
/// a cookie must not lose it.
#[tokio::test]
async fn a_cookie_role_survives_a_redirect_that_sets_a_cookie() -> TestResult {
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let addr = listener.local_addr()?;
    let seen = Arc::new(std::sync::Mutex::new(Vec::new()));
    let log = Arc::clone(&seen);
    tokio::spawn(async move {
        while let Ok((mut sock, _)) = listener.accept().await {
            let mut buf = vec![0_u8; 8192];
            let read = sock.read(&mut buf).await.unwrap_or(0);
            let request = String::from_utf8_lossy(&buf[..read]).into_owned();
            let head = if request.starts_with("GET /go ") {
                "302 Found\r\nLocation: /next\r\nSet-Cookie: seen=1"
            } else {
                "200 OK"
            };
            if let Ok(mut log) = log.lock() {
                log.push(request);
            }
            let resp = format!("HTTP/1.1 {head}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n");
            let _ = sock.write_all(resp.as_bytes()).await;
        }
    });
    let env = Env::new(addr, "cookie-redirect")?;
    env.broker
        .set_role_credential(protect::AuthRole::UserA, "Cookie", "sid=roleSession9Qm2Lx")?;
    let (name, handle) = env
        .broker
        .role_header(protect::AuthRole::UserA)
        .ok_or("role header")?;
    let mut headers = HeaderList::new();
    headers.push(name, handle);
    let broker = env.broker.for_operator();
    let req = ReplayRequest {
        method: "GET".into(),
        url: format!("http://{addr}/go"),
        headers,
        body: Vec::new(),
    };
    replay_following_redirects(
        ReplayInput::Framed(&req),
        &env.policy,
        &env.store,
        ReplayOptions {
            vault_broker: Some(&broker),
            blobs: Some(&env.blobs),
            ..ReplayOptions::default()
        },
        RedirectMode::Always,
        3,
    )
    .await?;
    let log = seen.lock().map_err(|_| "lock")?;
    assert_eq!(log.len(), 2);
    assert!(log[1].contains("sid=roleSession9Qm2Lx"), "{}", log[1]);
    assert!(log[1].contains("seen=1"), "{}", log[1]);
    Ok(())
}

/// An HTTPS server with a certificate it signed itself, keeping connections open; `seen` holds
/// the requests that reached it.
async fn self_signed_server()
-> Result<(SocketAddr, Arc<std::sync::Mutex<Vec<String>>>), Box<dyn std::error::Error>> {
    let certified = rcgen::generate_simple_self_signed(vec!["localhost".to_string()])?;
    let key = rustls::pki_types::PrivateKeyDer::Pkcs8(rustls::pki_types::PrivatePkcs8KeyDer::from(
        certified.key_pair.serialize_der(),
    ));
    let config = rustls::ServerConfig::builder_with_provider(Arc::new(
        rustls::crypto::aws_lc_rs::default_provider(),
    ))
    .with_safe_default_protocol_versions()?
    .with_no_client_auth()
    .with_single_cert(vec![certified.cert.der().clone()], key)?;
    let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(config));
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let addr = listener.local_addr()?;
    let seen = Arc::new(std::sync::Mutex::new(Vec::new()));
    let log = Arc::clone(&seen);
    tokio::spawn(async move {
        while let Ok((sock, _)) = listener.accept().await {
            let (acceptor, log) = (acceptor.clone(), Arc::clone(&log));
            tokio::spawn(async move {
                let Ok(mut tls) = acceptor.accept(sock).await else {
                    return;
                };
                let mut buf = vec![0_u8; 8192];
                while let Ok(read @ 1..) = tls.read(&mut buf).await {
                    let request = String::from_utf8_lossy(&buf[..read]).into_owned();
                    if let Ok(mut log) = log.lock() {
                        log.push(request);
                    }
                    let _ = tls
                        .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok")
                        .await;
                    let _ = tls.flush().await;
                }
            });
        }
    });
    Ok((addr, seen))
}

/// A role an agent names goes over a certificate that checks out, on a kept connection too,
/// unless the person's binding of that host says otherwise.
#[tokio::test]
async fn a_role_goes_over_an_unverified_certificate_only_where_its_binding_says_so() -> TestResult {
    let (addr, seen) = self_signed_server().await?;
    let host = format!("localhost:{}", addr.port());
    let url = format!("https://{host}/me");
    let env = Env::new(addr, "role-tls")?;
    let policy = ScopePolicy::new(vec![host.clone()], vec![], true);
    let bind = |entry: String, at: i64| {
        let settings = serde_json::json!({ "config": {
            "identities": [ { "name": "alice", "headers": { "Authorization": "Bearer alice-T0ken-93kd" } } ],
            "roleHosts": { "alice": [entry] },
        }});
        env.store
            .set_kv(domain::AUTHZ_SETTINGS_KEY, &settings.to_string(), at)
    };
    let slot = proxy::replay::ConnectionSlot::default();
    let send = async |role: Option<&proxy::authz::roles::Applied>| {
        let mut headers = HeaderList::new();
        if let Some(role) = role {
            role.put(&mut headers)?;
        }
        let request = ReplayRequest {
            method: "GET".into(),
            url: url.clone(),
            headers,
            body: Vec::new(),
        };
        replay_with_options(
            &request,
            &policy,
            &env.store,
            ReplayOptions {
                vault_broker: role.map(|role| &role.vault),
                connection: Some(&slot),
                tool_source: proxy::ToolSource::Agent,
                ..ReplayOptions::default()
            },
        )
        .await
        .map_err(|e| e.to_string())
    };

    bind(format!("https://{host}"), 1)?;
    let role = proxy::authz::roles::apply(&env.store, &env.broker, "alice", &url)?;
    // Without the role first, so that the refused send finds a kept connection.
    send(None).await?;
    for _ in 0..2 {
        let why = send(Some(&role)).await.err().ok_or("sent")?;
        assert!(why.contains(&format!("https+insecure://{host}")), "{why}");
        assert!(why.contains("certificate not verified"), "{why}");
    }
    assert_eq!(seen.lock().map_err(|_| "lock")?.len(), 1);

    bind(format!("https+insecure://{host}"), 2)?;
    send(Some(&role)).await?;
    let log = seen.lock().map_err(|_| "lock")?;
    assert_eq!(log.len(), 2);
    assert!(log[1].contains("alice-T0ken-93kd"), "{}", log[1]);
    Ok(())
}
