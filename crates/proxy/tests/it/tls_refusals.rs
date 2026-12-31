//! A client that will not take Penta's certificate leaves no exchange behind, so the listener
//! says why.

use std::sync::Arc;
use std::time::Duration;

use domain::WorkspaceStore;
use proxy::{HostPattern, ListenerRouting, ProxyStartOptions, RunningProxy, TlsRefusal, Upstream};
use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, ServerName};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;

use crate::mitm_client::{H1, TestResult, listener, origin, read_request};

/// A `CONNECT` tunnel; `headers` are extra header lines.
async fn tunnel(
    proxy: &RunningProxy,
    port: u16,
    headers: &str,
) -> Result<TcpStream, Box<dyn std::error::Error>> {
    let mut tcp = TcpStream::connect(proxy.addr).await?;
    let target = format!("localhost:{port}");
    tcp.write_all(
        format!("CONNECT {target} HTTP/1.1\r\nHost: {target}\r\n{headers}\r\n").as_bytes(),
    )
    .await?;
    let mut head = Vec::new();
    while !head.ends_with(b"\r\n\r\n") {
        head.push(tcp.read_u8().await?);
    }
    Ok(tcp)
}

async fn refuse(proxy: &RunningProxy, port: u16, headers: &str) -> TestResult {
    let config = rustls::ClientConfig::builder_with_provider(Arc::new(
        rustls::crypto::aws_lc_rs::default_provider(),
    ))
    .with_safe_default_protocol_versions()?
    .with_root_certificates(rustls::RootCertStore::empty())
    .with_no_client_auth();
    let tcp = tunnel(proxy, port, headers).await?;
    let refused = tokio_rustls::TlsConnector::from(Arc::new(config))
        .connect(ServerName::try_from("localhost")?, tcp)
        .await;
    assert!(refused.is_err());
    Ok(())
}

/// A client that trusts Penta's CA and nothing else.
fn trusting(ca_pem: &str) -> Result<rustls::ClientConfig, Box<dyn std::error::Error>> {
    let mut roots = rustls::RootCertStore::empty();
    roots.add(CertificateDer::from_pem_slice(ca_pem.as_bytes())?)?;
    Ok(rustls::ClientConfig::builder_with_provider(Arc::new(
        rustls::crypto::aws_lc_rs::default_provider(),
    ))
    .with_safe_default_protocol_versions()?
    .with_root_certificates(roots)
    .with_no_client_auth())
}

async fn until(
    proxy: &RunningProxy,
    done: impl Fn(&[TlsRefusal]) -> bool,
) -> Result<Vec<TlsRefusal>, Box<dyn std::error::Error>> {
    Ok(tokio::time::timeout(Duration::from_secs(10), async {
        loop {
            let refusals = proxy.tls_refusals();
            if done(&refusals) {
                return refusals;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    })
    .await?)
}

#[tokio::test]
async fn a_refused_certificate_is_counted_and_an_early_close_is_not() -> TestResult {
    let (addr, _) = origin(b"http/1.1", |mut stream, _| async move {
        while read_request(&mut stream).await.is_some() {
            let _ = stream
                .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok")
                .await;
        }
    })
    .await?;
    let store = WorkspaceStore::open_in_memory()?;
    let (proxy, _) = listener("refused", &store, 1 << 20, ProxyStartOptions::default()).await?;

    // Closed without a word, as a connection opened ahead of need is.
    const AGENT: &str = "User-Agent: untrusting/1\r\n";
    drop(tunnel(&proxy, addr.port(), AGENT).await?);
    for _ in 0..3 {
        refuse(&proxy, addr.port(), AGENT).await?;
    }
    let refusals = until(&proxy, |r| r.first().is_some_and(|e| e.count == 3)).await?;
    assert_eq!(refusals.len(), 1);
    assert_eq!(refusals[0].host, "localhost");
    assert_eq!(refusals[0].port, addr.port());
    assert_eq!(refusals[0].client, "untrusting/1");
    assert_eq!(refusals[0].reason, "UnknownCA");
    assert!(store.list_traffic(5)?.is_empty());

    // Leaving the host encrypted settles it.
    proxy.update_upstream(Upstream::new(ListenerRouting {
        tls_passthrough: vec![HostPattern::parse(&refusals[0].passthrough_pattern())?],
        ..ListenerRouting::default()
    }))?;
    assert!(proxy.tls_refusals().is_empty());
    // The next connection is the origin's own TLS: its certificate, not one of Penta's.
    let tcp = tunnel(&proxy, addr.port(), AGENT).await?;
    let through = tokio_rustls::TlsConnector::from(Arc::new(trusting(&proxy.ca_pem)?))
        .connect(ServerName::try_from("localhost")?, tcp)
        .await;
    assert!(through.is_err(), "Penta still answered for the host");
    proxy.shutdown().await;
    Ok(())
}

#[tokio::test]
async fn a_client_that_comes_to_trust_the_certificate_is_no_longer_listed() -> TestResult {
    let (addr, _) = origin(b"http/1.1", |mut stream, _| async move {
        while read_request(&mut stream).await.is_some() {
            let _ = stream
                .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok")
                .await;
        }
    })
    .await?;
    let store = WorkspaceStore::open_in_memory()?;
    let (proxy, _) = listener("trusted", &store, 1 << 20, ProxyStartOptions::default()).await?;
    refuse(&proxy, addr.port(), "").await?;
    until(&proxy, |r| !r.is_empty()).await?;
    let mut client = H1::open(&proxy, addr.port()).await?;
    assert_eq!(client.get("/").await?.0, 200);
    assert!(
        proxy.tls_refusals().is_empty(),
        "{:?}",
        proxy.tls_refusals()
    );
    proxy.shutdown().await;
    Ok(())
}
