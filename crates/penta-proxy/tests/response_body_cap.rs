use std::fs;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

use penta_core::{BlobStore, EventBus, WorkspaceStore};
use penta_policy::ScopePolicy;
use penta_proxy::{ProxyConfig, start_proxy};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

const RESPONSE_BODY_CAP: usize = 32 * 1024 * 1024;

fn unique_temp_dir(label: &str) -> std::path::PathBuf {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    std::env::temp_dir().join(format!(
        "penta-proxy-cap-{label}-{}-{nanos}",
        std::process::id()
    ))
}

#[tokio::test]
async fn proxy_allows_normal_response_and_aborts_oversized_responses_with_502()
-> Result<(), Box<dyn std::error::Error>> {
    let chunked_bytes_sent = Arc::new(AtomicUsize::new(0));
    let chunked_bytes_sent_srv = Arc::clone(&chunked_bytes_sent);

    let upstream = TcpListener::bind("127.0.0.1:0").await?;
    let upstream_addr = upstream.local_addr()?;

    let server = tokio::spawn(async move {
        for _ in 0..3 {
            let Ok((mut sock, _)) = upstream.accept().await else {
                break;
            };
            let mut req_buf = [0_u8; 4096];
            let n = sock.read(&mut req_buf).await.unwrap_or(0);
            let req = String::from_utf8_lossy(&req_buf[..n]);

            if req.starts_with("GET /ok ") {
                let body = b"normal-bounded-response";
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                    body.len()
                );
                let _ = sock.write_all(resp.as_bytes()).await;
                let _ = sock.write_all(body).await;
            } else if req.starts_with("GET /oversized-cl ") {
                // Advertises a 1 GiB body via Content-Length; proxy must reject immediately with 502.
                let resp = "HTTP/1.1 200 OK\r\nContent-Type: application/octet-stream\r\nContent-Length: 1073741824\r\nConnection: close\r\n\r\n";
                let _ = sock.write_all(resp.as_bytes()).await;
            } else if req.starts_with("GET /oversized-chunked ") {
                // Streams chunked 64 KiB payloads past the 32 MiB cap without Content-Length.
                let hdr = "HTTP/1.1 200 OK\r\nContent-Type: application/octet-stream\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n";
                if sock.write_all(hdr.as_bytes()).await.is_err() {
                    continue;
                }
                let chunk_size = 64 * 1024;
                let mut wire_chunk = format!("{chunk_size:x}\r\n").into_bytes();
                wire_chunk.extend(std::iter::repeat_n(b'A', chunk_size));
                wire_chunk.extend_from_slice(b"\r\n");

                // Attempt to stream up to 48 MiB; proxy must drop the upstream connection once > 32 MiB.
                let max_chunks = (48 * 1024 * 1024) / chunk_size;
                for _ in 0..max_chunks {
                    if sock.write_all(&wire_chunk).await.is_err() {
                        break;
                    }
                    chunked_bytes_sent_srv.fetch_add(chunk_size, Ordering::Relaxed);
                }
                let _ = sock.write_all(b"0\r\n\r\n").await;
            }
        }
    });

    let dir = unique_temp_dir("response-body");
    let blobs = BlobStore::open(dir.join("blobs"))?;
    let store = WorkspaceStore::open_in_memory()?;
    let bus = EventBus::new();
    let policy = ScopePolicy::new(vec![upstream_addr.to_string()], vec![], true);

    let running = start_proxy(
        ProxyConfig {
            listen_addr: "127.0.0.1:0".to_string(),
            record_bodies: true,
            max_body_bytes: 1024 * 1024,
        },
        policy,
        store,
        blobs,
        bus,
        "response-body-cap-test",
    )
    .await?;

    // 1. Normal response succeeds with 200 OK and intact body
    {
        let mut client = TcpStream::connect(running.addr).await?;
        let raw_req = format!(
            "GET http://{upstream_addr}/ok HTTP/1.1\r\nHost: {upstream_addr}\r\nConnection: close\r\n\r\n"
        );
        client.write_all(raw_req.as_bytes()).await?;
        let mut resp_buf = Vec::new();
        client.read_to_end(&mut resp_buf).await?;
        let resp_text = String::from_utf8_lossy(&resp_buf);
        assert!(
            resp_text.starts_with("HTTP/1.1 200 OK"),
            "expected 200 OK, got: {resp_text}"
        );
        assert!(resp_text.ends_with("normal-bounded-response"));
    }

    // 2. Oversized Content-Length response fails fast with 502 Bad Gateway
    {
        let mut client = TcpStream::connect(running.addr).await?;
        let raw_req = format!(
            "GET http://{upstream_addr}/oversized-cl HTTP/1.1\r\nHost: {upstream_addr}\r\nConnection: close\r\n\r\n"
        );
        client.write_all(raw_req.as_bytes()).await?;
        let mut resp_buf = Vec::new();
        client.read_to_end(&mut resp_buf).await?;
        let resp_text = String::from_utf8_lossy(&resp_buf);
        assert!(
            resp_text.starts_with("HTTP/1.1 502 Bad Gateway"),
            "expected 502 Bad Gateway for oversized Content-Length, got: {resp_text}"
        );
        assert!(resp_text.contains(&RESPONSE_BODY_CAP.to_string()));
    }

    // 3. Oversized chunked response without Content-Length aborts mid-stream with 502 Bad Gateway
    {
        let mut client = TcpStream::connect(running.addr).await?;
        let raw_req = format!(
            "GET http://{upstream_addr}/oversized-chunked HTTP/1.1\r\nHost: {upstream_addr}\r\nConnection: close\r\n\r\n"
        );
        client.write_all(raw_req.as_bytes()).await?;
        let mut resp_buf = Vec::new();
        client.read_to_end(&mut resp_buf).await?;
        let resp_text = String::from_utf8_lossy(&resp_buf);
        assert!(
            resp_text.starts_with("HTTP/1.1 502 Bad Gateway"),
            "expected 502 Bad Gateway for oversized chunked response, got: {resp_text}"
        );
        assert!(resp_text.contains(&RESPONSE_BODY_CAP.to_string()));
    }

    running.shutdown();
    server.abort();
    let _ = fs::remove_dir_all(&dir);
    Ok(())
}
