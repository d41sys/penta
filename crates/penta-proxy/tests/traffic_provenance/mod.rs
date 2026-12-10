use penta_core::HeaderList;
use std::error::Error;
use std::time::Duration;

use rustls::pki_types::{CertificateDer, pem::PemObject};

use super::*;

async fn serve_origin(stream: impl AsyncRead + AsyncWrite + Unpin) -> std::io::Result<()> {
    http1::Builder::new()
        .serve_connection(
            TokioIo::new(stream),
            service_fn(|_| async {
                Response::builder()
                    .header(hyper::header::CONNECTION, "close")
                    .body(Full::new(Bytes::from_static(b"fixture-ok")))
            }),
        )
        .await
        .map_err(std::io::Error::other)
}

#[tokio::test]
async fn proxied_http_https_and_replay_keep_their_provenance() -> Result<(), Box<dyn Error>> {
    let http = TcpListener::bind("127.0.0.1:0").await?;
    let https = TcpListener::bind("127.0.0.1:0").await?;
    let http_addr = http.local_addr()?;
    let https_addr = https.local_addr()?;
    let origin_ca = WorkspaceCa::generate("traffic-provenance-origin")?;
    let acceptor = TlsAcceptor::from(origin_ca.server_config_for_host("127.0.0.1")?);
    let mut origin_roots = rustls::RootCertStore::empty();
    origin_roots.add(CertificateDer::from_pem_slice(
        origin_ca.ca_cert_pem().as_bytes(),
    )?)?;
    let http_server = tokio::spawn(async move {
        for _ in 0..2 {
            let (stream, _) = http.accept().await?;
            serve_origin(stream).await?;
        }
        Ok::<_, std::io::Error>(())
    });
    let https_server = tokio::spawn(async move {
        let (stream, _) = https.accept().await?;
        serve_origin(acceptor.accept(stream).await?).await
    });

    let dir = std::env::temp_dir().join(format!(
        "penta-traffic-provenance-{}-{}",
        std::process::id(),
        https_addr.port()
    ));
    let policy = ScopePolicy::new(
        vec![http_addr.to_string(), https_addr.to_string()],
        vec![],
        true,
    )
    .for_operator();
    let store = WorkspaceStore::open_in_memory()?;
    let proxy = start_proxy_with_options(
        ProxyConfig {
            listen_addr: "127.0.0.1:0".to_string(),
            ..ProxyConfig::default()
        },
        policy.clone(),
        store.clone(),
        BlobStore::open(dir.join("blobs"))?,
        EventBus::new(),
        "traffic-provenance-proxy",
        ProxyStartOptions {
            test_upstream_roots: Some(origin_roots),
            ..ProxyStartOptions::default()
        },
    )
    .await?;
    let client = reqwest::Client::builder()
        .timeout(Duration::from_secs(5))
        .proxy(reqwest::Proxy::all(format!("http://{}", proxy.addr))?)
        .add_root_certificate(reqwest::Certificate::from_pem(proxy.ca_pem.as_bytes())?)
        .build()?;
    for url in [
        format!("http://{http_addr}/plain"),
        format!("https://{https_addr}/tls"),
    ] {
        let response = client
            .get(url)
            .send()
            .await?
            .error_for_status()?
            .text()
            .await?;
        assert_eq!(response, "fixture-ok");
    }

    let replayed = replay_request(
        &ReplayRequest {
            method: "GET".to_string(),
            url: format!("http://{http_addr}/repeated"),
            headers: HeaderList::new(),
            body: Vec::new(),
        },
        &policy,
        &store,
        None,
        None,
    )
    .await?;
    assert_eq!(replayed.body, b"fixture-ok");
    let actual: Vec<_> = store
        .list_traffic(5)?
        .into_iter()
        .map(|row| (row.path, row.scheme, row.tool))
        .collect();
    assert_eq!(
        actual,
        [
            (
                "/repeated".to_string(),
                TrafficScheme::Http,
                TrafficTool::Repeater
            ),
            ("/tls".to_string(), TrafficScheme::Https, TrafficTool::Proxy),
            (
                "/plain".to_string(),
                TrafficScheme::Http,
                TrafficTool::Proxy
            ),
        ]
    );
    http_server.await??;
    https_server.await??;
    proxy.shutdown();
    std::fs::remove_dir_all(dir)?;
    Ok(())
}
