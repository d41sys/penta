//! A listener per account: what comes in on it is recorded as that account's, and it is
//! otherwise the proxy.

use std::collections::BTreeMap;
use std::net::SocketAddr;

use bytes::Bytes;
use domain::WorkspaceStore;
use domain::store::{TrafficPage, TrafficQueryFilter, TrafficSort};
use http_body_util::Full;
use hyper::Request;
use hyper::client::conn::http1;
use hyper_util::rt::TokioIo;
use proxy::ProxyStartOptions;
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
