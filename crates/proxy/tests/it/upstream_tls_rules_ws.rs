//! Burp-style defaults through the live proxy: unverified upstream TLS is reached and flagged,
//! `http://penta/cert` serves the CA, match & replace works on repeated header lines and literal
//! text, and WebSocket handshakes drop the compression offer so frames stay readable.

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use crate::in_folder::ProxyInFolder;
use domain::{BlobStore, EventBus, HeaderList, WorkspaceStore};
use policy::ScopePolicy;
use protect::{AccessBundle, AgentVaultBroker, SecretVault};
use proxy::replay::{RedirectMode, ReplayInput, ReplayOptions, replay_following_redirects};
use proxy::{
    ProxyConfig, ReplayError, ReplayRequest, RewriteAction, RewriteMatcher, RewritePhase,
    RewriteRule, RunningProxy, TLS_UNVERIFIED_TAG, WS_NOTICE_OPCODE, compute_ws_accept_key,
    encode_ws_frame, replay_request_with_vault, start_proxy, start_proxy_with_vault,
};
use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::mpsc;

type TestResult = Result<(), Box<dyn std::error::Error>>;

const WAIT: Duration = Duration::from_secs(5);

async fn proxy(
    tag: &str,
    scope: Vec<String>,
    store: &WorkspaceStore,
) -> std::io::Result<ProxyInFolder> {
    let dir = tempfile::tempdir()?;
    let running = start_proxy(
        ProxyConfig {
            listen_addr: "127.0.0.1:0".to_string(),
            ..ProxyConfig::default()
        },
        ScopePolicy::new(scope, vec![], true).for_operator(),
        store.clone(),
        BlobStore::open(dir.path().join("blobs")).map_err(std::io::Error::other)?,
        EventBus::new(),
        tag,
    )
    .await
    .map_err(std::io::Error::other)?;
    Ok(ProxyInFolder::new(running, dir))
}

async fn read_head<S: AsyncRead + Unpin>(stream: &mut S) -> std::io::Result<String> {
    let mut head = Vec::new();
    let mut byte = [0_u8; 1];
    while !head.ends_with(b"\r\n\r\n") {
        if stream.read(&mut byte).await? == 0 {
            return Err(std::io::ErrorKind::UnexpectedEof.into());
        }
        head.push(byte[0]);
    }
    Ok(String::from_utf8_lossy(&head).into_owned())
}

/// Header lines of a message head (after the start line), in order.
fn header_lines(head: &str) -> Vec<String> {
    head.split("\r\n")
        .skip(1)
        .filter(|l| !l.is_empty())
        .map(str::to_string)
        .collect()
}

async fn eventually<T>(mut probe: impl FnMut() -> Option<T>) -> Result<T, String> {
    let deadline = tokio::time::Instant::now() + WAIT;
    loop {
        if let Some(value) = probe() {
            return Ok(value);
        }
        if tokio::time::Instant::now() > deadline {
            return Err("condition not reached in time".to_string());
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
}

/// HTTPS origin for `localhost` with a self-signed certificate no root store trusts. Each request
/// head it receives is reported on the returned channel.
async fn spawn_self_signed_origin()
-> Result<(SocketAddr, mpsc::UnboundedReceiver<String>), Box<dyn std::error::Error>> {
    let certified = rcgen::generate_simple_self_signed(vec!["localhost".to_string()])?;
    let key = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(certified.key_pair.serialize_der()));
    let config = rustls::ServerConfig::builder_with_provider(Arc::new(
        rustls::crypto::aws_lc_rs::default_provider(),
    ))
    .with_safe_default_protocol_versions()?
    .with_no_client_auth()
    .with_single_cert(vec![certified.cert.der().clone()], key)?;
    let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(config));
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let addr = listener.local_addr()?;
    let (seen_tx, seen) = mpsc::unbounded_channel();
    tokio::spawn(async move {
        while let Ok((sock, _)) = listener.accept().await {
            let acceptor = acceptor.clone();
            let seen_tx = seen_tx.clone();
            tokio::spawn(async move {
                let Ok(mut tls) = acceptor.accept(sock).await else {
                    return;
                };
                if let Ok(head) = read_head(&mut tls).await {
                    let _ = seen_tx.send(head);
                    let _ = tls
                        .write_all(
                            b"HTTP/1.1 200 OK\r\nContent-Length: 7\r\nConnection: close\r\n\r\nself-ok",
                        )
                        .await;
                }
                let _ = tls.shutdown().await;
            });
        }
    });
    Ok((addr, seen))
}

/// Nothing reaches the origin within a short grace period.
async fn assert_origin_saw_nothing(seen: &mut mpsc::UnboundedReceiver<String>) {
    let got = tokio::time::timeout(Duration::from_millis(200), seen.recv()).await;
    assert!(
        !matches!(got, Ok(Some(_))),
        "origin received a request: {got:?}"
    );
}

fn https_client(proxy: &RunningProxy) -> reqwest::Result<reqwest::Client> {
    https_client_at(proxy, &format!("http://{}", proxy.addr))
}

fn https_client_at(proxy: &RunningProxy, address: &str) -> reqwest::Result<reqwest::Client> {
    reqwest::Client::builder()
        .timeout(WAIT)
        .proxy(reqwest::Proxy::all(address)?)
        .add_root_certificate(reqwest::Certificate::from_pem(proxy.ca_pem.as_bytes())?)
        .build()
}

#[tokio::test]
async fn self_signed_upstream_is_reached_and_flagged_unless_verification_is_on() -> TestResult {
    let (origin, _seen) = spawn_self_signed_origin().await?;
    let store = WorkspaceStore::open_in_memory()?;
    let running = proxy("tls-unverified", vec!["localhost".to_string()], &store).await?;
    let client = https_client(&running)?;
    let url = format!("https://localhost:{}/admin", origin.port());

    let resp = client.get(&url).send().await?;
    assert_eq!(resp.status().as_u16(), 200);
    assert_eq!(resp.text().await?, "self-ok");
    let traffic = eventually(|| store.list_traffic(5).ok()?.into_iter().next()).await?;
    let note = eventually(|| {
        store
            .list_traffic_annotations()
            .ok()?
            .remove(&traffic.id)
            .filter(|a| a.tags.iter().any(|t| t == TLS_UNVERIFIED_TAG))
    })
    .await?;
    assert!(
        note.note.contains("certificate not verified") && note.note.contains("UnknownIssuer"),
        "{}",
        note.note
    );

    running.update_upstream(proxy::Upstream::direct().with_strict_tls(true))?;
    let refused = client.get(&url).send().await?;
    assert_eq!(refused.status().as_u16(), 502);
    let body = refused.text().await?;
    assert!(body.contains("upstream TLS handshake failed"), "{body}");
    running.shutdown().await;
    Ok(())
}

const VAULT_HANDLE: &str = "{{vault:engagement/api/key}}";

fn vault_for(origin: SocketAddr) -> Result<AgentVaultBroker, Box<dyn std::error::Error>> {
    let mut vault = SecretVault::generate_ephemeral();
    vault.put_secret(
        "engagement",
        "api",
        "key",
        "s3cr3t-token",
        AccessBundle::for_http(
            vec![
                "localhost".to_string(),
                format!("localhost:{}", origin.port()),
            ],
            vec!["GET".to_string()],
            vec!["/api".to_string()],
        ),
    )?;
    Ok(AgentVaultBroker::new(vault))
}

#[tokio::test]
async fn vault_secrets_are_never_sent_over_unverified_tls() -> TestResult {
    let (origin, mut seen) = spawn_self_signed_origin().await?;
    let broker = vault_for(origin)?;
    let store = WorkspaceStore::open_in_memory()?;
    let dir = tempfile::tempdir()?;
    let blobs = BlobStore::open(dir.path())?;
    let scope = ScopePolicy::new(vec!["localhost".to_string()], vec![], true).for_operator();
    let running = start_proxy_with_vault(
        ProxyConfig {
            listen_addr: "127.0.0.1:0".to_string(),
            ..ProxyConfig::default()
        },
        scope.clone(),
        store.clone(),
        blobs.clone(),
        EventBus::new(),
        "vault-tls",
        Some(broker.clone()),
    )
    .await?;
    let client = https_client(&running)?;
    let url = format!("https://localhost:{}/api/data", origin.port());

    // A client without the key names no secret inside its tunnel either.
    let refused = client
        .get(&url)
        .header("Authorization", format!("Bearer {VAULT_HANDLE}"))
        .send()
        .await?;
    assert_eq!(refused.status().as_u16(), 403);
    assert!(refused.text().await?.contains("proxy --vault"));
    assert_origin_saw_nothing(&mut seen).await;

    // Proxy: the handle would be swapped for the secret, so the request is refused.
    let refused = https_client_at(&running, &running.vault_url())?
        .get(&url)
        .header("Authorization", format!("Bearer {VAULT_HANDLE}"))
        .send()
        .await?;
    assert_eq!(refused.status().as_u16(), 502);
    let body = refused.text().await?;
    assert!(body.contains("refused to send vault secrets"), "{body}");
    assert!(!body.contains("s3cr3t-token"), "{body}");
    assert_origin_saw_nothing(&mut seen).await;

    // The same request without a handle carries no secret and goes through. The key a client
    // repeats inside the tunnel stays with the proxy.
    let keyed = crate::asked_host::key_line(&running);
    let (_, credential) = keyed.trim().split_once(": ").ok_or("no key")?;
    let sent = client
        .get(&url)
        .header("Proxy-Authorization", credential)
        .send()
        .await?;
    assert_eq!(sent.status().as_u16(), 200);
    let head = tokio::time::timeout(WAIT, seen.recv())
        .await?
        .ok_or("origin saw nothing")?;
    assert!(head.starts_with("GET /api/data"), "{head}");
    assert!(
        !head.to_ascii_lowercase().contains("proxy-authorization"),
        "{head}"
    );

    // Repeater: refused before the request is written.
    let mut headers = HeaderList::new();
    headers.push("Authorization", format!("Bearer {VAULT_HANDLE}"));
    let replayed = replay_request_with_vault(
        &ReplayRequest {
            method: "GET".to_string(),
            url: url.clone(),
            headers,
            body: Vec::new(),
        },
        &scope,
        &store,
        Some(&blobs),
        None,
        Some(&broker),
        "operator",
    )
    .await;
    match replayed {
        Err(ReplayError::PolicyDenied(reason)) => {
            assert!(reason.contains("refused to send vault secrets"), "{reason}");
        }
        other => return Err(format!("expected a refusal, got {other:?}").into()),
    }
    assert_origin_saw_nothing(&mut seen).await;
    running.shutdown().await;
    Ok(())
}

#[tokio::test]
async fn verbatim_send_to_unverified_origin_is_flagged_in_history() -> TestResult {
    let (origin, _seen) = spawn_self_signed_origin().await?;
    let store = WorkspaceStore::open_in_memory()?;
    let scope = ScopePolicy::new(vec!["localhost".to_string()], vec![], true).for_operator();
    let url = format!("https://localhost:{}/raw", origin.port());
    let chain = replay_following_redirects(
        ReplayInput::Verbatim {
            url: &url,
            raw: b"GET /raw HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n",
        },
        &scope,
        &store,
        ReplayOptions::default(),
        RedirectMode::Never,
        0,
    )
    .await?;
    let traffic_id = chain.hops.first().ok_or("no hop")?.response.traffic_id;
    let note = store
        .list_traffic_annotations()?
        .remove(&traffic_id)
        .ok_or("verbatim send was not annotated")?;
    assert!(
        note.tags.iter().any(|t| t == TLS_UNVERIFIED_TAG),
        "{note:?}"
    );
    assert!(note.note.contains("UnknownIssuer"), "{}", note.note);
    Ok(())
}

async fn raw_exchange(proxy: SocketAddr, request: &str) -> std::io::Result<(String, Vec<u8>)> {
    let mut client = TcpStream::connect(proxy).await?;
    client.write_all(request.as_bytes()).await?;
    let mut buf = Vec::new();
    tokio::time::timeout(WAIT, client.read_to_end(&mut buf)).await??;
    let end = buf
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .ok_or_else(|| std::io::Error::other("no header terminator"))?;
    Ok((
        String::from_utf8_lossy(&buf[..end]).into_owned(),
        buf[end + 4..].to_vec(),
    ))
}

#[tokio::test]
async fn penta_host_serves_the_ca_without_upstream_or_history() -> TestResult {
    let store = WorkspaceStore::open_in_memory()?;
    // Nothing is in scope and no host called `penta` exists: only the proxy can answer.
    let running = proxy("ca-download", vec![], &store).await?;
    let ca_der = CertificateDer::from_pem_slice(running.ca_pem.as_bytes())?;

    let (head, body) = raw_exchange(
        running.addr,
        "GET http://penta/cert HTTP/1.1\r\nHost: penta\r\nConnection: close\r\n\r\n",
    )
    .await?;
    assert!(head.starts_with("HTTP/1.1 200"), "{head}");
    let lower = head.to_ascii_lowercase();
    assert!(
        lower.contains("content-type: application/x-x509-ca-cert"),
        "{head}"
    );
    assert!(lower.contains("filename=\"penta-ca.der\""), "{head}");
    assert_eq!(body, ca_der.as_ref());

    let (head, page) = raw_exchange(
        running.addr,
        "GET http://penta/ HTTP/1.1\r\nHost: penta\r\nConnection: close\r\n\r\n",
    )
    .await?;
    assert!(head.starts_with("HTTP/1.1 200"), "{head}");
    assert!(String::from_utf8_lossy(&page).contains("href=\"/cert\""));

    assert!(
        store.list_traffic(10)?.is_empty(),
        "CA download is not recorded"
    );
    running.shutdown().await;
    Ok(())
}

/// Plain HTTP upstream that reports each request head and body, then answers `response`.
async fn spawn_capturing_upstream(
    response: &'static [u8],
) -> std::io::Result<(SocketAddr, mpsc::UnboundedReceiver<(String, Vec<u8>)>)> {
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let addr = listener.local_addr()?;
    let (tx, rx) = mpsc::unbounded_channel();
    tokio::spawn(async move {
        while let Ok((mut socket, _)) = listener.accept().await {
            let Ok(head) = read_head(&mut socket).await else {
                continue;
            };
            let len = header_lines(&head)
                .iter()
                .find_map(|l| {
                    l.split_once(':')
                        .filter(|(k, _)| k.eq_ignore_ascii_case("content-length"))
                        .and_then(|(_, v)| v.trim().parse::<usize>().ok())
                })
                .unwrap_or(0);
            let mut body = vec![0_u8; len];
            if socket.read_exact(&mut body).await.is_err() {
                continue;
            }
            let _ = tx.send((head, body));
            let _ = socket.write_all(response).await;
            let _ = socket.shutdown().await;
        }
    });
    Ok((addr, rx))
}

fn rule(id: &str, priority: i32, phase: RewritePhase, action: RewriteAction) -> RewriteRule {
    RewriteRule {
        id: id.to_string(),
        name: id.to_string(),
        enabled: true,
        priority,
        phase,
        matcher: RewriteMatcher::default(),
        actions: vec![action],
    }
}

#[tokio::test]
async fn header_line_first_line_and_literal_rules_rewrite_live_traffic() -> TestResult {
    let (upstream, mut seen) = spawn_capturing_upstream(
        b"HTTP/1.1 200 OK\r\nSet-Cookie: track=1\r\nSet-Cookie: keep=yes\r\nSet-Cookie: track=2\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok",
    )
    .await?;
    let store = WorkspaceStore::open_in_memory()?;
    let running = proxy("rules", vec![upstream.to_string()], &store).await?;
    let rules = [
        rule(
            "drop-trace",
            10,
            RewritePhase::Request,
            RewriteAction::ReplaceHeaderRegex {
                pattern: r"^X-Trace: secret-\d+$".to_string(),
                replacement: String::new(),
                literal: false,
            },
        ),
        rule(
            "first-line",
            20,
            RewritePhase::Request,
            RewriteAction::ReplaceFirstLine {
                pattern: "POST /old?".to_string(),
                replacement: "PUT /new?".to_string(),
                literal: true,
            },
        ),
        rule(
            "literal-body",
            30,
            RewritePhase::Request,
            RewriteAction::ReplaceBodyRegex {
                pattern: "a.b".to_string(),
                replacement: "$1".to_string(),
                literal: true,
            },
        ),
        rule(
            "cookies",
            40,
            RewritePhase::Response,
            RewriteAction::ReplaceHeaderRegex {
                pattern: r"^Set-Cookie: track=\d+$".to_string(),
                replacement: "Set-Cookie: track=gone".to_string(),
                literal: false,
            },
        ),
    ];
    for r in rules {
        running.rewrite.upsert_rule(r)?;
    }

    let request = format!(
        "POST http://{upstream}/old?q=1 HTTP/1.1\r\nHost: {upstream}\r\nX-Trace: secret-1\r\n\
         X-Keep: 1\r\nX-Trace: secret-22\r\nContent-Length: 7\r\nConnection: close\r\n\r\na.b axb"
    );
    let (resp_head, _) = raw_exchange(running.addr, &request).await?;
    let (up_head, up_body) = tokio::time::timeout(WAIT, seen.recv())
        .await?
        .ok_or("upstream saw nothing")?;

    assert!(up_head.starts_with("PUT /new?q=1 HTTP/1.1"), "{up_head}");
    let lines = header_lines(&up_head);
    assert!(
        !lines
            .iter()
            .any(|l| l.to_ascii_lowercase().starts_with("x-trace")),
        "{lines:?}"
    );
    assert!(
        lines.iter().any(|l| l.eq_ignore_ascii_case("X-Keep: 1")),
        "{lines:?}"
    );
    assert_eq!(up_body, b"$1 axb", "literal: '.' and '$1' are plain text");

    let cookies: Vec<String> = header_lines(&resp_head)
        .into_iter()
        .map(|l| l.to_ascii_lowercase())
        .filter(|l| l.starts_with("set-cookie"))
        .collect();
    assert_eq!(
        cookies,
        [
            "set-cookie: track=gone",
            "set-cookie: keep=yes",
            "set-cookie: track=gone"
        ],
        "every repeated line is rewritten in place"
    );
    running.shutdown().await;
    Ok(())
}

/// WebSocket server that reports the handshake it received and echoes each message.
async fn spawn_ws_server() -> std::io::Result<(SocketAddr, mpsc::UnboundedReceiver<String>)> {
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let addr = listener.local_addr()?;
    let (tx, rx) = mpsc::unbounded_channel();
    tokio::spawn(async move {
        while let Ok((mut socket, _)) = listener.accept().await {
            let tx = tx.clone();
            tokio::spawn(async move {
                let Ok(head) = read_head(&mut socket).await else {
                    return;
                };
                let key = header_lines(&head)
                    .iter()
                    .find_map(|l| {
                        l.split_once(':')
                            .filter(|(k, _)| k.eq_ignore_ascii_case("sec-websocket-key"))
                            .map(|(_, v)| v.trim().to_string())
                    })
                    .unwrap_or_default();
                let _ = tx.send(head);
                let reply = format!(
                    "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\n\
                     Connection: Upgrade\r\nSec-WebSocket-Accept: {}\r\n\r\n",
                    compute_ws_accept_key(&key)
                );
                if socket.write_all(reply.as_bytes()).await.is_err() {
                    return;
                }
                let mut decoder = proxy::WsFrameDecoder::new();
                let mut buf = [0_u8; 4096];
                while let Ok(n) = socket.read(&mut buf).await {
                    if n == 0 {
                        return;
                    }
                    let Ok(frames) = decoder.push_and_drain(&buf[..n]) else {
                        return;
                    };
                    for frame in frames {
                        let echo = encode_ws_frame(true, 0, frame.opcode, None, &frame.payload);
                        if socket.write_all(&echo).await.is_err() {
                            return;
                        }
                    }
                }
            });
        }
    });
    Ok((addr, rx))
}

#[tokio::test]
async fn websocket_offer_is_stripped_frames_are_text_and_oversize_frames_leave_a_notice()
-> TestResult {
    let (server, mut handshakes) = spawn_ws_server().await?;
    let store = WorkspaceStore::open_in_memory()?;
    let running = proxy("ws-ext", vec![server.to_string()], &store).await?;

    let mut client = TcpStream::connect(running.addr).await?;
    let request = format!(
        "GET http://{server}/live HTTP/1.1\r\nHost: {server}\r\nUpgrade: websocket\r\n\
         Connection: Upgrade\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n\
         Sec-WebSocket-Version: 13\r\n\
         Sec-WebSocket-Extensions: permessage-deflate; client_max_window_bits\r\n\r\n"
    );
    client.write_all(request.as_bytes()).await?;
    let head = read_head(&mut client).await?;
    assert!(head.starts_with("HTTP/1.1 101"), "{head}");
    let upstream_head = tokio::time::timeout(WAIT, handshakes.recv())
        .await?
        .ok_or("server saw no handshake")?;
    assert!(
        !upstream_head
            .to_ascii_lowercase()
            .contains("sec-websocket-extensions"),
        "{upstream_head}"
    );

    client
        .write_all(&encode_ws_frame(true, 0, 0x1, Some([1, 2, 3, 4]), b"hello"))
        .await?;
    let mut echo = [0_u8; 7];
    tokio::time::timeout(WAIT, client.read_exact(&mut echo)).await??;
    assert_eq!(&echo[2..], b"hello");

    let traffic_id = eventually(|| store.list_traffic(1).ok()?.first().map(|t| t.id)).await?;
    let text = eventually(|| {
        store
            .list_ws_frames(Some(traffic_id), 50)
            .ok()?
            .into_iter()
            .find(|f| f.opcode == "text" && f.payload_preview == "hello")
    })
    .await?;
    assert_eq!(text.direction, "client_to_server");

    // A frame header announcing 2 MiB exceeds the relay's framing cap.
    let mut oversized = vec![0x82_u8, 0xFF];
    oversized.extend_from_slice(&(2_u64 * 1024 * 1024).to_be_bytes());
    oversized.extend_from_slice(&[0, 0, 0, 0]);
    client.write_all(&oversized).await?;
    let notice = eventually(|| {
        store
            .list_ws_frames(Some(traffic_id), 50)
            .ok()?
            .into_iter()
            .find(|f| f.opcode == WS_NOTICE_OPCODE)
    })
    .await?;
    assert!(
        notice.payload_preview.contains("not recorded"),
        "{}",
        notice.payload_preview
    );
    running.shutdown().await;
    Ok(())
}
