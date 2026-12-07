use std::collections::BTreeMap;
use std::fs;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

use penta_core::{BlobStore, EventBus, WorkspaceStore};
use penta_policy::ScopePolicy;
use penta_proxy::oast::{MAX_OAST_CALLBACK_BODY_BYTES, start_loopback_oast_catcher};
use penta_proxy::{ProxyConfig, ReplayError, ReplayRequest, replay_request, start_proxy};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

const PROXY_BODY_CAP: usize = 32 * 1024 * 1024;

fn unique_temp_dir(label: &str) -> std::path::PathBuf {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    std::env::temp_dir().join(format!(
        "penta-proxy-caps-{label}-{}-{nanos}",
        std::process::id()
    ))
}

async fn read_response_allowing_reset(
    reader: &mut (impl tokio::io::AsyncRead + Unpin),
) -> std::io::Result<Vec<u8>> {
    let mut resp_buf = Vec::new();
    let mut chunk = [0_u8; 4096];
    loop {
        match reader.read(&mut chunk).await {
            Ok(0) => break,
            Ok(n) => resp_buf.extend_from_slice(&chunk[..n]),
            Err(err)
                if matches!(
                    err.kind(),
                    std::io::ErrorKind::ConnectionReset | std::io::ErrorKind::ConnectionAborted
                ) && !resp_buf.is_empty() =>
            {
                break;
            }
            Err(err) => return Err(err),
        }
    }
    Ok(resp_buf)
}

#[tokio::test]
async fn oast_catcher_caps_oversized_content_length_and_chunked_bodies_with_413()
-> Result<(), Box<dyn std::error::Error>> {
    let store = WorkspaceStore::open_in_memory()?;
    let bus = EventBus::new();
    let mut catcher = start_loopback_oast_catcher("127.0.0.1:0", store.clone(), bus).await?;

    // 1. Valid callback body at the exact 64 KiB boundary succeeds.
    {
        let mut client = TcpStream::connect(catcher.listen_addr).await?;
        let payload = vec![b'x'; MAX_OAST_CALLBACK_BODY_BYTES];
        let header = format!(
            "POST /cb/exact-ok HTTP/1.1\r\nHost: {}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
            catcher.listen_addr,
            payload.len()
        );
        client.write_all(header.as_bytes()).await?;
        client.write_all(&payload).await?;
        let mut resp_buf = Vec::new();
        client.read_to_end(&mut resp_buf).await?;
        let resp_text = String::from_utf8_lossy(&resp_buf);
        assert!(
            resp_text.starts_with("HTTP/1.1 200 OK"),
            "expected 200 OK for exact-limit OAST body, got: {resp_text}"
        );
    }

    // 2. Oversized Content-Length fails fast with 413 Payload Too Large.
    {
        let mut client = TcpStream::connect(catcher.listen_addr).await?;
        let header = format!(
            "POST /cb/too-big-cl HTTP/1.1\r\nHost: {}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
            catcher.listen_addr,
            MAX_OAST_CALLBACK_BODY_BYTES + 1
        );
        client.write_all(header.as_bytes()).await?;
        let mut resp_buf = Vec::new();
        client.read_to_end(&mut resp_buf).await?;
        let resp_text = String::from_utf8_lossy(&resp_buf);
        assert!(
            resp_text.starts_with("HTTP/1.1 413 Payload Too Large"),
            "expected 413 for oversized OAST Content-Length, got: {resp_text}"
        );
    }

    // 3. Oversized chunked body without Content-Length aborts with 413 Payload Too Large.
    {
        let client = TcpStream::connect(catcher.listen_addr).await?;
        let (mut reader, mut writer) = client.into_split();
        let addr = catcher.listen_addr;
        let write_task = tokio::spawn(async move {
            let header = format!(
                "POST /cb/too-big-chunked HTTP/1.1\r\nHost: {addr}\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n"
            );
            if writer.write_all(header.as_bytes()).await.is_err() {
                return;
            }
            let chunk_size = 16 * 1024;
            let mut wire_chunk = format!("{chunk_size:x}\r\n").into_bytes();
            wire_chunk.extend(std::iter::repeat_n(b'B', chunk_size));
            wire_chunk.extend_from_slice(b"\r\n");

            // Send 6 chunks (96 KiB > 64 KiB cap); server must reject once > 64 KiB.
            for _ in 0..6 {
                if writer.write_all(&wire_chunk).await.is_err() {
                    break;
                }
            }
            let _ = writer.write_all(b"0\r\n\r\n").await;
        });

        let resp_buf = read_response_allowing_reset(&mut reader).await?;
        let _ = write_task.await;
        let resp_text = String::from_utf8_lossy(&resp_buf);
        assert!(
            resp_text.starts_with("HTTP/1.1 413 Payload Too Large"),
            "expected 413 for oversized chunked OAST body, got: {resp_text}"
        );
    }

    // Only the single valid callback should have been recorded.
    let recorded = store.list_oast_callbacks(10)?;
    assert_eq!(recorded.len(), 1);
    assert_eq!(recorded[0].token, "exact-ok");
    assert_eq!(catcher.hits_total.load(Ordering::Relaxed), 1);

    catcher.shutdown();
    Ok(())
}

#[tokio::test]
async fn proxy_caps_oversized_incoming_request_bodies_with_413()
-> Result<(), Box<dyn std::error::Error>> {
    let upstream_hits = Arc::new(AtomicUsize::new(0));
    let upstream_hits_srv = Arc::clone(&upstream_hits);

    let upstream = TcpListener::bind("127.0.0.1:0").await?;
    let upstream_addr = upstream.local_addr()?;

    let server = tokio::spawn(async move {
        while let Ok((mut sock, _)) = upstream.accept().await {
            upstream_hits_srv.fetch_add(1, Ordering::Relaxed);
            let mut req_buf = [0_u8; 4096];
            let _ = sock.read(&mut req_buf).await;
            let body = b"upstream-ok";
            let resp = format!(
                "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                body.len()
            );
            let _ = sock.write_all(resp.as_bytes()).await;
            let _ = sock.write_all(body).await;
        }
    });

    let dir = unique_temp_dir("request-body");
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
        "request-body-cap-test",
    )
    .await?;

    // 1. Small POST succeeds and reaches upstream once.
    {
        let mut client = TcpStream::connect(running.addr).await?;
        let raw_req = format!(
            "POST http://{upstream_addr}/submit HTTP/1.1\r\nHost: {upstream_addr}\r\nContent-Length: 5\r\nConnection: close\r\n\r\nhello"
        );
        client.write_all(raw_req.as_bytes()).await?;
        let mut resp_buf = Vec::new();
        client.read_to_end(&mut resp_buf).await?;
        let resp_text = String::from_utf8_lossy(&resp_buf);
        assert!(
            resp_text.starts_with("HTTP/1.1 200 OK"),
            "expected 200 OK for normal request, got: {resp_text}"
        );
        assert!(resp_text.ends_with("upstream-ok"));
    }

    // 2. Oversized Content-Length request is rejected with 413 before reaching upstream.
    {
        let mut client = TcpStream::connect(running.addr).await?;
        let raw_req = format!(
            "POST http://{upstream_addr}/submit HTTP/1.1\r\nHost: {upstream_addr}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
            PROXY_BODY_CAP + 1
        );
        client.write_all(raw_req.as_bytes()).await?;
        let mut resp_buf = Vec::new();
        client.read_to_end(&mut resp_buf).await?;
        let resp_text = String::from_utf8_lossy(&resp_buf);
        assert!(
            resp_text.starts_with("HTTP/1.1 413 Payload Too Large"),
            "expected 413 for oversized request Content-Length, got: {resp_text}"
        );
        assert!(resp_text.contains(&PROXY_BODY_CAP.to_string()));
    }

    // 3. Oversized chunked request without Content-Length is rejected with 413 mid-stream.
    {
        let client = TcpStream::connect(running.addr).await?;
        let (mut reader, mut writer) = client.into_split();
        let write_task = tokio::spawn(async move {
            let header = format!(
                "POST http://{upstream_addr}/submit HTTP/1.1\r\nHost: {upstream_addr}\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n"
            );
            if writer.write_all(header.as_bytes()).await.is_err() {
                return;
            }

            let chunk_size = 256 * 1024;
            let mut wire_chunk = format!("{chunk_size:x}\r\n").into_bytes();
            wire_chunk.extend(std::iter::repeat_n(b'C', chunk_size));
            wire_chunk.extend_from_slice(b"\r\n");

            // Send exactly 32 MiB (128 * 256 KiB), then a single 1 KiB overflow chunk and
            // half-close so hyper reads the overflow chunk cleanly and returns 413 without
            // leaving megabytes unread in the kernel buffer (which triggers Winsock RST 10053).
            let exact_cap_chunks = PROXY_BODY_CAP / chunk_size;
            for _ in 0..exact_cap_chunks {
                if writer.write_all(&wire_chunk).await.is_err() {
                    return;
                }
            }
            let overflow_size = 1024;
            let mut overflow_chunk = format!("{overflow_size:x}\r\n").into_bytes();
            overflow_chunk.extend(std::iter::repeat_n(b'C', overflow_size));
            overflow_chunk.extend_from_slice(b"\r\n");
            let _ = writer.write_all(&overflow_chunk).await;
            let _ = writer.shutdown().await;
        });

        let resp_buf = read_response_allowing_reset(&mut reader).await?;
        let _ = write_task.await;
        let resp_text = String::from_utf8_lossy(&resp_buf);
        assert!(
            resp_text.starts_with("HTTP/1.1 413 Payload Too Large"),
            "expected 413 for oversized chunked request, got: {resp_text}"
        );
        assert!(resp_text.contains(&PROXY_BODY_CAP.to_string()));
    }

    assert_eq!(
        upstream_hits.load(Ordering::Relaxed),
        1,
        "oversized requests must not be forwarded to upstream"
    );

    running.shutdown();
    server.abort();
    let _ = fs::remove_dir_all(&dir);
    Ok(())
}

#[tokio::test]
async fn replay_caps_oversized_non_sse_upstream_response_bodies()
-> Result<(), Box<dyn std::error::Error>> {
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
                let body = b"replay-bounded-ok";
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                    body.len()
                );
                let _ = sock.write_all(resp.as_bytes()).await;
                let _ = sock.write_all(body).await;
            } else if req.starts_with("GET /oversized-cl ") {
                let resp = "HTTP/1.1 200 OK\r\nContent-Type: application/octet-stream\r\nContent-Length: 1073741824\r\nConnection: close\r\n\r\n";
                let _ = sock.write_all(resp.as_bytes()).await;
            } else if req.starts_with("GET /oversized-chunked ") {
                let hdr = "HTTP/1.1 200 OK\r\nContent-Type: application/octet-stream\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n";
                if sock.write_all(hdr.as_bytes()).await.is_err() {
                    continue;
                }
                let chunk_size = 256 * 1024;
                let mut wire_chunk = format!("{chunk_size:x}\r\n").into_bytes();
                wire_chunk.extend(std::iter::repeat_n(b'D', chunk_size));
                wire_chunk.extend_from_slice(b"\r\n");

                let max_chunks = (40 * 1024 * 1024) / chunk_size;
                for _ in 0..max_chunks {
                    if sock.write_all(&wire_chunk).await.is_err() {
                        break;
                    }
                }
                let _ = sock.write_all(b"0\r\n\r\n").await;
            }
        }
    });

    let store = WorkspaceStore::open_in_memory()?;
    let policy = ScopePolicy::new(vec![upstream_addr.to_string()], vec![], true);

    // 1. Normal response succeeds.
    let ok_resp = replay_request(
        &ReplayRequest {
            method: "GET".to_string(),
            url: format!("http://{upstream_addr}/ok"),
            headers: BTreeMap::new(),
            body: Vec::new(),
        },
        &policy,
        &store,
        None,
        None,
    )
    .await?;
    assert_eq!(ok_resp.status_code, 200);
    assert_eq!(ok_resp.body_utf8, "replay-bounded-ok");

    // 2. Oversized Content-Length response fails fast with Transport error.
    match replay_request(
        &ReplayRequest {
            method: "GET".to_string(),
            url: format!("http://{upstream_addr}/oversized-cl"),
            headers: BTreeMap::new(),
            body: Vec::new(),
        },
        &policy,
        &store,
        None,
        None,
    )
    .await
    {
        Err(ReplayError::Transport(msg)) => assert!(
            msg.contains(&PROXY_BODY_CAP.to_string()),
            "expected cap in error message, got: {msg}"
        ),
        other => panic!("expected ReplayError::Transport for oversized CL, got: {other:?}"),
    }

    // 3. Oversized chunked response fails mid-stream with Transport error.
    match replay_request(
        &ReplayRequest {
            method: "GET".to_string(),
            url: format!("http://{upstream_addr}/oversized-chunked"),
            headers: BTreeMap::new(),
            body: Vec::new(),
        },
        &policy,
        &store,
        None,
        None,
    )
    .await
    {
        Err(ReplayError::Transport(msg)) => assert!(
            msg.contains(&PROXY_BODY_CAP.to_string()),
            "expected cap in error message, got: {msg}"
        ),
        other => panic!("expected ReplayError::Transport for oversized chunked, got: {other:?}"),
    }

    server.abort();
    Ok(())
}
