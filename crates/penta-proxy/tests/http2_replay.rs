//! Replay over HTTP/2 (cleartext prior knowledge) and HTTP/1.1 against one server.

use std::collections::BTreeMap;
use std::net::SocketAddr;

use bytes::Bytes;
use http_body_util::{BodyExt, Full};
use hyper::service::service_fn;
use hyper::{Request, Response};
use hyper_util::rt::{TokioExecutor, TokioIo};
use hyper_util::server::conn::auto;
use penta_core::WorkspaceStore;
use penta_policy::ScopePolicy;
use penta_proxy::replay::{HttpVersion, ReplayOptions, ReplayRequest, replay_with_options};
use tokio::net::TcpListener;

type TestResult = Result<(), Box<dyn std::error::Error>>;

/// Echoes the protocol, the authority and the request body.
async fn start_server() -> Result<SocketAddr, Box<dyn std::error::Error>> {
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let addr = listener.local_addr()?;
    tokio::spawn(async move {
        while let Ok((stream, _)) = listener.accept().await {
            tokio::spawn(async move {
                let svc = service_fn(|req: Request<hyper::body::Incoming>| async move {
                    let version = format!("{:?}", req.version());
                    let authority = req
                        .uri()
                        .authority()
                        .map(ToString::to_string)
                        .or_else(|| {
                            req.headers()
                                .get("host")
                                .and_then(|h| h.to_str().ok())
                                .map(str::to_string)
                        })
                        .unwrap_or_default();
                    let body = req.into_body().collect().await?.to_bytes();
                    Ok::<_, hyper::Error>(Response::new(Full::new(Bytes::from(format!(
                        "{version} {authority} {}",
                        String::from_utf8_lossy(&body)
                    )))))
                });
                let _ = auto::Builder::new(TokioExecutor::new())
                    .serve_connection(TokioIo::new(stream), svc)
                    .await;
            });
        }
    });
    Ok(addr)
}

#[tokio::test]
async fn http2_is_used_when_asked_and_forbidden_headers_are_dropped() -> TestResult {
    let addr = start_server().await?;
    let policy = ScopePolicy::new(vec![addr.to_string()], vec![], true);
    let store = WorkspaceStore::open_in_memory()?;
    let req = ReplayRequest {
        method: "POST".into(),
        url: format!("http://{addr}/echo"),
        headers: BTreeMap::from([
            ("Connection".to_string(), "keep-alive".to_string()),
            ("Transfer-Encoding".to_string(), "chunked".to_string()),
            ("X-Test".to_string(), "1".to_string()),
        ]),
        body: b"ping".to_vec(),
    };

    let h2 = replay_with_options(
        &req,
        &policy,
        &store,
        ReplayOptions {
            http2: true,
            ..ReplayOptions::default()
        },
    )
    .await?;
    assert_eq!(h2.http_version, HttpVersion::Http2);
    assert_eq!(h2.body_utf8, format!("HTTP/2.0 {addr} ping"));

    let plain = ReplayRequest {
        headers: BTreeMap::new(),
        ..req
    };
    let h1 = replay_with_options(&plain, &policy, &store, ReplayOptions::default()).await?;
    assert_eq!(h1.http_version, HttpVersion::Http11);
    assert_eq!(h1.body_utf8, format!("HTTP/1.1 {addr} ping"));
    assert_eq!(store.list_traffic(10)?.len(), 2);
    Ok(())
}
