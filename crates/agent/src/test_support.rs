//! Local HTTP server for tests that need a target.

use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;

/// What a test server answers: status, body and a delay before answering.
pub type Reply = (u16, String, Duration);

/// [`serve`] for replies that carry extra response headers.
pub type RawReply = (u16, Vec<(String, String)>, String, Duration);

/// Serve every connection on a local port; `handler(request_target, nth_request)` decides
/// the reply. The task ends with the test runtime.
pub async fn serve<F>(handler: F) -> Result<std::net::SocketAddr, Box<dyn std::error::Error>>
where
    F: Fn(&str, usize) -> Reply + Send + Sync + 'static,
{
    serve_raw(move |target, nth| {
        let (status, body, delay) = handler(target, nth);
        (status, Vec::new(), body, delay)
    })
    .await
}

/// Like [`serve`], with response headers.
pub async fn serve_raw<F>(handler: F) -> Result<std::net::SocketAddr, Box<dyn std::error::Error>>
where
    F: Fn(&str, usize) -> RawReply + Send + Sync + 'static,
{
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let addr = listener.local_addr()?;
    let count = Arc::new(AtomicUsize::new(0));
    let handler = Arc::new(handler);
    tokio::spawn(async move {
        loop {
            let Ok((mut sock, _)) = listener.accept().await else {
                break;
            };
            let handler = Arc::clone(&handler);
            let nth = count.fetch_add(1, Ordering::SeqCst);
            tokio::spawn(async move {
                let mut buf = vec![0_u8; 8192];
                let n = sock.read(&mut buf).await.unwrap_or(0);
                let req = String::from_utf8_lossy(&buf[..n]).into_owned();
                let target = req.split_whitespace().nth(1).unwrap_or("/").to_string();
                let (status, extra, body, delay) = handler(&target, nth);
                tokio::time::sleep(delay).await;
                let extra: String = extra.iter().map(|(k, v)| format!("{k}: {v}\r\n")).collect();
                let resp = format!(
                    "HTTP/1.1 {status} X\r\nContent-Length: {}\r\n{extra}Connection: close\r\n\r\n{body}",
                    body.len()
                );
                let _ = sock.write_all(resp.as_bytes()).await;
            });
        }
    });
    Ok(addr)
}

/// A server with a blind SSRF bug: after answering `/fetch?u=<url>` it requests `<url>` and
/// shows nothing of it. With `vulnerable` false it ignores the parameter.
pub async fn serve_blind_fetch(
    vulnerable: bool,
) -> Result<std::net::SocketAddr, Box<dyn std::error::Error>> {
    serve(move |target, _| {
        let fetch = target.split_once('?').and_then(|(_, query)| {
            url::form_urlencoded::parse(query.as_bytes())
                .find(|(k, v)| k == "u" && v.starts_with("http"))
                .map(|(_, v)| v.into_owned())
        });
        if vulnerable && let Some(url) = fetch {
            tokio::spawn(async move {
                if let Ok(client) = reqwest::Client::builder().no_proxy().build() {
                    let _ = client.get(url).send().await;
                }
            });
        }
        (200, "queued".to_string(), Duration::ZERO)
    })
    .await
}
