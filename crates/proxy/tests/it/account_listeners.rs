//! A listener per account: what comes in on it is recorded as that account's, and it is
//! otherwise the proxy.

use std::collections::BTreeMap;
use std::net::SocketAddr;
use std::time::Duration;

use bytes::Bytes;
use domain::WorkspaceStore;
use domain::store::{TrafficPage, TrafficQueryFilter, TrafficSort};
use http_body_util::Full;
use hyper::Request;
use hyper::client::conn::http1;
use hyper_util::rt::TokioIo;
use protect::{AccessBundle, AgentVaultBroker, SecretVault};
use proxy::{
    InterceptResolution, ProxyStartOptions, RewriteAction, RewriteMatcher, RewritePhase,
    RewriteRule,
};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

use crate::mitm_client::{TestResult, connect_at, listener, origin, read_request};

const OK: &[u8] = b"HTTP/1.1 200 OK\r\ncontent-length: 2\r\nconnection: close\r\n\r\nok";

async fn plain_origin() -> Result<SocketAddr, Box<dyn std::error::Error>> {
    let listening = TcpListener::bind("127.0.0.1:0").await?;
    let addr = listening.local_addr()?;
    tokio::spawn(async move {
        while let Ok((mut socket, _)) = listening.accept().await {
            tokio::spawn(async move {
                let mut head = Vec::new();
                while !head.ends_with(b"\r\n\r\n") {
                    let Ok(byte) = socket.read_u8().await else {
                        return;
                    };
                    head.push(byte);
                }
                let _ = socket.write_all(OK).await;
            });
        }
    });
    Ok(addr)
}

/// The status line of what `at` answers to `request`.
async fn status(at: SocketAddr, request: String) -> std::io::Result<String> {
    let mut socket = TcpStream::connect(at).await?;
    socket.write_all(request.as_bytes()).await?;
    let mut answer = Vec::new();
    while !answer.ends_with(b"\r\n") {
        answer.push(socket.read_u8().await?);
    }
    Ok(String::from_utf8_lossy(&answer).trim_end().to_string())
}

fn get(host: &str, path: &str) -> String {
    format!("GET http://{host}{path} HTTP/1.1\r\nHost: {host}\r\nConnection: close\r\n\r\n")
}

async fn tunnelled(at: SocketAddr, ca: &str, port: u16, path: &str) -> TestResult {
    let tls = connect_at(at, ca, port, b"http/1.1").await?;
    let (mut sender, conn) = http1::handshake(TokioIo::new(tls)).await?;
    tokio::spawn(conn);
    let request = Request::get(path)
        .header("host", format!("localhost:{port}"))
        .body(Full::<Bytes>::default())?;
    assert_eq!(sender.send_request(request).await?.status(), 200);
    Ok(())
}

/// Path to account, of everything recorded.
fn recorded(store: &WorkspaceStore) -> Result<BTreeMap<String, String>, domain::StoreError> {
    let page = TrafficPage {
        offset: 0,
        limit: 100,
    };
    let filter = TrafficQueryFilter::default();
    Ok(store
        .query_traffic(&filter, TrafficSort::default(), page)?
        .rows
        .into_iter()
        .map(|row| (row.record.path, row.account))
        .collect())
}

#[tokio::test]
async fn each_listener_records_what_it_takes_in_as_its_account() -> TestResult {
    let plain = plain_origin().await?;
    let (secure, _) = origin(b"http/1.1", |mut tls, _| async move {
        while read_request(&mut tls).await.is_some() {
            if tls.write_all(OK).await.is_err() {
                return;
            }
        }
    })
    .await?;
    let store = WorkspaceStore::open_in_memory()?;
    let (proxy, _blobs) =
        listener("accounts", &store, 1 << 20, ProxyStartOptions::default()).await?;
    let alice = proxy.account_listener("alice", 0).await?;
    let bob = proxy.account_listener("bob", 0).await?;
    assert!(alice.addr.ip().is_loopback() && bob.addr.ip().is_loopback());

    let host = format!("localhost:{}", plain.port());
    let (a, b, main) = tokio::join!(
        status(alice.addr, get(&host, "/alice")),
        status(bob.addr, get(&host, "/bob")),
        status(proxy.addr, get(&host, "/main")),
    );
    for answer in [a?, b?, main?] {
        assert!(answer.ends_with("200 OK"), "{answer}");
    }
    let (a, b) = tokio::join!(
        tunnelled(alice.addr, &proxy.ca_pem, secure.port(), "/alice-tls"),
        tunnelled(bob.addr, &proxy.ca_pem, secure.port(), "/bob-tls"),
    );
    a?;
    b?;

    let expected = [
        ("/alice", "alice"),
        ("/alice-tls", "alice"),
        ("/bob", "bob"),
        ("/bob-tls", "bob"),
        ("/main", ""),
    ]
    .map(|(path, account)| (path.to_string(), account.to_string()));
    assert_eq!(recorded(&store)?, BTreeMap::from(expected));
    assert_eq!(store.list_traffic_accounts()?, ["alice", "bob"]);

    // Out of scope is refused as on the main listener, plain and tunnelled.
    for request in [
        get("denied.invalid", "/out"),
        "CONNECT denied.invalid:443 HTTP/1.1\r\nHost: denied.invalid:443\r\n\r\n".to_string(),
    ] {
        let refused = status(proxy.addr, request.clone()).await?;
        assert!(refused.contains("403"), "{refused}");
        assert_eq!(status(alice.addr, request).await?, refused);
    }
    assert_eq!(recorded(&store)?.len(), 5);

    // Closed, a listener takes nothing, and its port can be listened on again.
    let port = bob.addr.port();
    bob.close().await;
    let again = proxy.account_listener("bob", port).await?;
    assert_eq!(again.addr.port(), port);
    let at = again.addr;
    drop(again);
    refused(at).await;
    assert!(!alice.is_closed());
    let at = alice.addr;
    proxy.shutdown().await;
    refused(at).await;
    assert!(alice.is_closed());
    Ok(())
}

/// Wait, briefly, until nothing listens at `at`.
async fn refused(at: SocketAddr) {
    let gone = async {
        while TcpStream::connect(at).await.is_ok() {
            tokio::time::sleep(std::time::Duration::from_millis(10)).await;
        }
    };
    let closed = tokio::time::timeout(std::time::Duration::from_secs(5), gone).await;
    assert!(closed.is_ok(), "{at} still listens");
}

/// Everything `at` answers to `request` until it closes.
async fn whole(at: SocketAddr, request: String) -> std::io::Result<String> {
    let mut socket = TcpStream::connect(at).await?;
    socket.write_all(request.as_bytes()).await?;
    let mut answer = Vec::new();
    socket.read_to_end(&mut answer).await?;
    Ok(String::from_utf8_lossy(&answer).into_owned())
}

/// A server that answers 200, or 101 and one text frame to a WebSocket handshake, and hands
/// over the head of everything it was asked.
async fn heard()
-> Result<(SocketAddr, tokio::sync::mpsc::UnboundedReceiver<String>), Box<dyn std::error::Error>> {
    let listening = TcpListener::bind("127.0.0.1:0").await?;
    let addr = listening.local_addr()?;
    let (hear, heard) = tokio::sync::mpsc::unbounded_channel();
    tokio::spawn(async move {
        while let Ok((mut socket, _)) = listening.accept().await {
            let hear = hear.clone();
            tokio::spawn(async move {
                let mut head = Vec::new();
                while !head.ends_with(b"\r\n\r\n") {
                    let Ok(byte) = socket.read_u8().await else {
                        return;
                    };
                    head.push(byte);
                }
                let head = String::from_utf8_lossy(&head).to_ascii_lowercase();
                let upgrade = head.contains("upgrade: websocket");
                let _ = hear.send(head);
                if upgrade {
                    let switch = b"HTTP/1.1 101 Switching Protocols\r\nupgrade: websocket\r\n\
                        connection: Upgrade\r\nsec-websocket-accept: s3pPLMBiTxaQ9kYGzzhZRbK+xOo=\r\n\r\n";
                    let _ = socket.write_all(switch).await;
                    let _ = socket.write_all(b"\x81\x02hi").await;
                    let _ = socket.read_u8().await;
                } else {
                    let _ = socket.write_all(OK).await;
                }
            });
        }
    });
    Ok((addr, heard))
}

#[tokio::test]
async fn an_account_port_is_held_rewritten_and_carries_a_websocket() -> TestResult {
    let (server, mut asked) = heard().await?;
    let store = WorkspaceStore::open_in_memory()?;
    let (proxy, _blobs) =
        listener("accounts", &store, 1 << 20, ProxyStartOptions::default()).await?;
    let alice = proxy.account_listener("alice", 0).await?;
    let host = format!("localhost:{}", server.port());
    proxy.rewrite.upsert_rule(RewriteRule {
        id: "mark".into(),
        name: "mark".into(),
        enabled: true,
        priority: 1,
        phase: RewritePhase::Request,
        matcher: RewriteMatcher::default(),
        actions: vec![RewriteAction::SetHeader {
            name: "X-Marked".into(),
            value: "yes".into(),
        }],
    })?;

    proxy.intercept.set_enabled(true);
    let page = tokio::spawn(whole(alice.addr, get(&host, "/held")));
    let held = tokio::time::timeout(Duration::from_secs(5), async {
        loop {
            if let Some(pending) = proxy.intercept.list_pending().into_iter().next() {
                return pending;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await?;
    assert!(asked.try_recv().is_err(), "held before it leaves");
    proxy.intercept.set_enabled(false);
    // Turning it off forwards what it held; this is for one that was not.
    let _ = proxy
        .intercept
        .resolve(held.id, InterceptResolution::FORWARD);
    assert!(page.await??.ends_with("ok"));
    let head = asked.recv().await.ok_or("no request")?;
    assert!(head.contains("x-marked: yes"), "{head}");

    let mut socket = TcpStream::connect(alice.addr).await?;
    let handshake = format!(
        "GET http://{host}/ws HTTP/1.1\r\nHost: {host}\r\nUpgrade: websocket\r\n\
         Connection: Upgrade\r\nSec-WebSocket-Version: 13\r\n\
         Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n\r\n"
    );
    socket.write_all(handshake.as_bytes()).await?;
    let mut answer = Vec::new();
    while !answer.ends_with(b"hi") {
        answer.push(tokio::time::timeout(Duration::from_secs(5), socket.read_u8()).await??);
    }
    assert!(answer.starts_with(b"HTTP/1.1 101"));
    let connection = tokio::time::timeout(Duration::from_secs(5), async {
        loop {
            if let Some(found) = store.list_ws_connections(10)?.into_iter().next()
                && found.frames_to_client > 0
            {
                return Ok::<_, domain::StoreError>(found);
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await??;
    let handshake = connection.traffic_id.ok_or("no handshake in history")?;
    let rows = store.query_traffic(
        &TrafficQueryFilter::default(),
        TrafficSort::default(),
        TrafficPage {
            offset: 0,
            limit: 100,
        },
    )?;
    let recorded = rows.rows.iter().find(|row| row.record.id == handshake);
    assert_eq!(recorded.map(|row| row.account.as_str()), Some("alice"));
    proxy.shutdown().await;
    Ok(())
}

#[tokio::test]
async fn a_page_in_an_account_browser_cannot_name_a_secret() -> TestResult {
    let (server, mut asked) = heard().await?;
    let mut vault = SecretVault::generate_ephemeral();
    vault.put_secret(
        "e",
        "api",
        "key",
        "s3cretvalue",
        AccessBundle::for_http(
            vec!["localhost".to_string()],
            vec!["GET".to_string()],
            vec!["/".to_string()],
        ),
    )?;
    let store = WorkspaceStore::open_in_memory()?;
    let options = ProxyStartOptions::default().with_vault(AgentVaultBroker::new(vault));
    let (proxy, _blobs) = listener("accounts", &store, 1 << 20, options).await?;
    let alice = proxy.account_listener("alice", 0).await?;
    let host = format!("localhost:{}", server.port());
    // What a page can write: no key, which only a client told the proxy's address has.
    let answer = whole(
        alice.addr,
        format!(
            "GET http://{host}/x HTTP/1.1\r\nHost: {host}\r\n\
             X-Key: {{{{vault:e/api/key}}}}\r\nConnection: close\r\n\r\n"
        ),
    )
    .await?;
    assert!(answer.starts_with("HTTP/1.1 403"), "{answer}");
    assert!(answer.contains("was not filled"), "{answer}");
    assert!(!answer.contains("s3cretvalue"), "{answer}");
    assert!(asked.try_recv().is_err(), "nothing reached the server");
    proxy.shutdown().await;
    Ok(())
}

#[tokio::test]
async fn no_listener_relays_to_another_of_pentas_own_ports() -> TestResult {
    let store = WorkspaceStore::open_in_memory()?;
    let (proxy, _blobs) =
        listener("accounts", &store, 1 << 20, ProxyStartOptions::default()).await?;
    let alice = proxy.account_listener("alice", 0).await?;
    let bob = proxy.account_listener("bob", 0).await?;
    for (through, to) in [
        (alice.addr, proxy.addr),
        (proxy.addr, alice.addr),
        (alice.addr, bob.addr),
        (alice.addr, alice.addr),
    ] {
        let host = format!("localhost:{}", to.port());
        let answer =
            tokio::time::timeout(Duration::from_secs(5), whole(through, get(&host, "/"))).await??;
        assert!(
            answer.contains("Penta's own proxy"),
            "{through} {to}: {answer}"
        );
    }
    proxy.shutdown().await;
    Ok(())
}

#[tokio::test]
async fn a_request_that_fails_keeps_its_account() -> TestResult {
    let gone = TcpListener::bind("127.0.0.1:0").await?.local_addr()?;
    let store = WorkspaceStore::open_in_memory()?;
    let (proxy, _blobs) =
        listener("accounts", &store, 1 << 20, ProxyStartOptions::default()).await?;
    let alice = proxy.account_listener("alice", 0).await?;
    let host = format!("localhost:{}", gone.port());
    let answer = whole(alice.addr, get(&host, "/gone")).await?;
    assert!(answer.starts_with("HTTP/1.1 502"), "{answer}");
    assert_eq!(
        recorded(&store)?,
        BTreeMap::from([("/gone".to_string(), "alice".to_string())])
    );
    proxy.shutdown().await;
    Ok(())
}
