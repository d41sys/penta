use domain::HeaderList;
use std::collections::BTreeMap;
use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::{Duration, Instant};

use policy::{PinnedResolver, ScopePolicy};
use proxy::{
    MAX_WS_FRAME_PAYLOAD_BYTES, MAX_WS_HANDSHAKE_BYTES, MAX_WS_LOG_FRAMES,
    MAX_WS_REPLAY_RESPONSE_FRAMES, WsDirection, WsFrameDecoder, WsHandshakeAudit, WsLoggedFrame,
    WsOpcode, WsPayloadView, WsReplayRequest, WsSecurityCategory, WsSecuritySeverity,
    WsWorkbenchError, WsWorkbenchLog, analyze_ws_security, compute_ws_accept_key,
    encode_ws_client_frame, execute_ws_replay, execute_ws_replay_with_resolver,
};
use serde_json::json;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::oneshot;

type TestResult = Result<(), Box<dyn std::error::Error>>;

fn headers(pairs: &[(&str, &str)]) -> HeaderList {
    pairs.iter().copied().collect()
}

fn encode_server_frame(fin: bool, opcode: u8, payload: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(payload.len() + 10);
    out.push((if fin { 0x80 } else { 0 }) | (opcode & 0x0F));
    if payload.len() <= 125 {
        out.push(payload.len() as u8);
    } else if let Ok(len16) = u16::try_from(payload.len()) {
        out.push(126);
        out.extend_from_slice(&len16.to_be_bytes());
    } else {
        out.push(127);
        out.extend_from_slice(&(payload.len() as u64).to_be_bytes());
    }
    out.extend_from_slice(payload);
    out
}

async fn read_http_upgrade_request(
    stream: &mut TcpStream,
) -> Result<(String, BTreeMap<String, String>, Vec<u8>), std::io::Error> {
    let mut buf = Vec::new();
    let mut tmp = [0_u8; 1024];
    let header_end = loop {
        let n = stream.read(&mut tmp).await?;
        if n == 0 {
            return Err(std::io::Error::new(
                std::io::ErrorKind::UnexpectedEof,
                "EOF reading upgrade request",
            ));
        }
        buf.extend_from_slice(&tmp[..n]);
        if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
            break pos + 4;
        }
    };
    let head = String::from_utf8_lossy(&buf[..header_end]);
    let mut lines = head.split("\r\n");
    let req_line = lines.next().unwrap_or("").to_string();
    let mut hdrs = BTreeMap::new();
    for line in lines {
        if let Some((k, v)) = line.split_once(':') {
            hdrs.insert(k.trim().to_ascii_lowercase(), v.trim().to_string());
        }
    }
    Ok((req_line, hdrs, buf[header_end..].to_vec()))
}

async fn read_one_client_frame(
    stream: &mut TcpStream,
    initial: &[u8],
) -> Result<proxy::ParsedWsFrame, std::io::Error> {
    let mut dec =
        WsFrameDecoder::with_limits(MAX_WS_FRAME_PAYLOAD_BYTES, MAX_WS_FRAME_PAYLOAD_BYTES);
    if !initial.is_empty()
        && let Ok(mut frames) = dec.push_and_drain(initial)
        && let Some(first) = frames.drain(..).next()
    {
        return Ok(first);
    }
    let mut buf = [0_u8; 4096];
    loop {
        let n = stream.read(&mut buf).await?;
        if n == 0 {
            return Err(std::io::Error::new(
                std::io::ErrorKind::UnexpectedEof,
                "EOF waiting for client WS frame",
            ));
        }
        match dec.push_and_drain(&buf[..n]) {
            Ok(mut frames) => {
                if let Some(first) = frames.drain(..).next() {
                    return Ok(first);
                }
            }
            Err(err) => {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::InvalidData,
                    err.to_string(),
                ));
            }
        }
    }
}

async fn spawn_ws_server<F, Fut>(
    accept_counter: Arc<AtomicUsize>,
    handler: F,
) -> Result<(SocketAddr, oneshot::Sender<()>), std::io::Error>
where
    F: Fn(TcpStream) -> Fut + Send + Sync + 'static,
    Fut: std::future::Future<Output = ()> + Send + 'static,
{
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let addr = listener.local_addr()?;
    let handler = Arc::new(handler);
    let (shutdown_tx, mut shutdown_rx) = oneshot::channel();

    tokio::spawn(async move {
        loop {
            tokio::select! {
                _ = &mut shutdown_rx => break,
                accepted = listener.accept() => {
                    let Ok((stream, _)) = accepted else { break; };
                    accept_counter.fetch_add(1, Ordering::SeqCst);
                    let handler = Arc::clone(&handler);
                    tokio::spawn(async move {
                        handler(stream).await;
                    });
                }
            }
        }
    });

    Ok((addr, shutdown_tx))
}

// ============================================================================
// 1. RFC 6455 SHA-1 Accept Digest & Masked Client Frame Encoding
// ============================================================================

#[test]
fn rfc6455_accept_key_matches_section_1_3_test_vector() {
    assert_eq!(
        compute_ws_accept_key("dGhlIHNhbXBsZSBub25jZQ=="),
        "s3pPLMBiTxaQ9kYGzzhZRbK+xOo="
    );
    // Leading/trailing whitespace is trimmed per RFC 6455 §4.2.2
    assert_eq!(
        compute_ws_accept_key("  dGhlIHNhbXBsZSBub25jZQ==  "),
        "s3pPLMBiTxaQ9kYGzzhZRbK+xOo="
    );
}

#[test]
fn encode_ws_client_frame_roundtrips_small_medium_large_and_rejects_violations() -> TestResult {
    let mask = [0x37, 0xFA, 0x21, 0x3D];
    for len in [0_usize, 5, 125, 126, 2_048, 70_000] {
        let payload = vec![b'x'; len];
        let wire = encode_ws_client_frame(true, WsOpcode::Binary, mask, &payload)?;
        // Client frame MUST set MASK bit (bit 7 of byte 1)
        assert_ne!(wire[1] & 0x80, 0);

        let mut decoder =
            WsFrameDecoder::with_limits(MAX_WS_FRAME_PAYLOAD_BYTES, MAX_WS_FRAME_PAYLOAD_BYTES);
        let decoded = decoder.push_and_drain(&wire)?;
        assert_eq!(decoded.len(), 1);
        assert!(decoded[0].fin);
        assert!(decoded[0].masked);
        assert_eq!(decoded[0].opcode, 0x2);
        assert_eq!(decoded[0].payload, payload);
    }

    // Payload exceeding MAX_WS_FRAME_PAYLOAD_BYTES is rejected
    let oversized = vec![b'A'; MAX_WS_FRAME_PAYLOAD_BYTES + 1];
    assert_eq!(
        encode_ws_client_frame(true, WsOpcode::Text, mask, &oversized),
        Err(WsWorkbenchError::PayloadTooLarge {
            size: MAX_WS_FRAME_PAYLOAD_BYTES + 1,
            max: MAX_WS_FRAME_PAYLOAD_BYTES,
        })
    );

    // Fragmented control frame rejected
    assert!(matches!(
        encode_ws_client_frame(false, WsOpcode::Ping, mask, b"hi"),
        Err(WsWorkbenchError::ProtocolError(_))
    ));

    // Control frame > 125 bytes rejected
    assert_eq!(
        encode_ws_client_frame(true, WsOpcode::Ping, mask, &[b'p'; 126]),
        Err(WsWorkbenchError::PayloadTooLarge {
            size: 126,
            max: 125,
        })
    );
    Ok(())
}

// ============================================================================
// 2. Bounded Bidirectional Frame Log
// ============================================================================

#[test]
fn workbench_log_enforces_capacity_eviction_truncation_views_and_filtering() {
    assert_eq!(WsWorkbenchLog::new(0).capacity(), 1);
    assert_eq!(WsWorkbenchLog::new(999_999).capacity(), MAX_WS_LOG_FRAMES);

    let mut log = WsWorkbenchLog::new(3);
    log.record_frame(
        "conn-a",
        100,
        WsDirection::ClientToServer,
        WsOpcode::Text,
        b"hello world",
    );
    log.record_frame(
        "conn-a",
        101,
        WsDirection::ServerToClient,
        WsOpcode::Text,
        br#"{"event":"chat","msg":"welcome"}"#,
    );
    log.record_frame(
        "conn-b",
        102,
        WsDirection::ServerToClient,
        WsOpcode::Binary,
        &[0xDE, 0xAD, 0xBE, 0xEF],
    );
    assert_eq!(log.len(), 3);
    assert_eq!(log.evicted_count(), 0);

    // 4th frame triggers O(1) eviction of seq 1
    log.record_frame(
        "conn-b",
        103,
        WsDirection::ClientToServer,
        WsOpcode::Text,
        b"second client message",
    );
    assert_eq!(log.len(), 3);
    assert_eq!(log.evicted_count(), 1);
    let seqs: Vec<u64> = log.frames().iter().map(|f| f.seq).collect();
    assert_eq!(seqs, vec![2, 3, 4]);

    // Verify WsPayloadView variants
    assert_eq!(
        log.frames()[0].payload_view,
        WsPayloadView::Json(json!({"event": "chat", "msg": "welcome"}))
    );
    assert_eq!(
        log.frames()[1].payload_view,
        WsPayloadView::BinaryHex("deadbeef".to_string())
    );
    assert_eq!(
        log.frames()[2].payload_view,
        WsPayloadView::Text("second client message".to_string())
    );

    // Filtering by connection_id, direction, and case-insensitive query
    assert_eq!(log.filter_frames(Some("conn-b"), None, None).len(), 2);
    assert_eq!(
        log.filter_frames(Some("conn-b"), Some(WsDirection::ServerToClient), None)
            .len(),
        1
    );
    assert_eq!(log.filter_frames(None, None, Some("WELCOME")).len(), 1);
    assert_eq!(log.filter_frames(None, None, Some("DEADBE")).len(), 1);

    // Oversized UTF-8 frame with a 3-byte char straddling the 256 KiB boundary truncates cleanly
    let mut big = vec![b'a'; MAX_WS_FRAME_PAYLOAD_BYTES - 1];
    big.extend_from_slice("€€".as_bytes()); // 3-byte UTF-8 char straddles boundary
    let mut big_log = WsWorkbenchLog::new(2);
    let recorded = big_log.record_frame(
        "conn-big",
        200,
        WsDirection::ServerToClient,
        WsOpcode::Text,
        &big,
    );
    assert!(recorded.truncated);
    assert_eq!(recorded.original_len, big.len());
    assert_eq!(recorded.payload_bytes.len(), MAX_WS_FRAME_PAYLOAD_BYTES);
    match &recorded.payload_view {
        WsPayloadView::Text(text) => {
            assert_eq!(text.len(), MAX_WS_FRAME_PAYLOAD_BYTES - 1);
        }
        other => panic!("expected lossless truncated Text view, got {other:?}"),
    }
}

// ============================================================================
// 3. Debug Redaction Invariants
// ============================================================================

#[test]
fn debug_formatting_redacts_auth_cookies_api_keys_and_query_tokens() {
    let audit = WsHandshakeAudit {
        url: "wss://ws.example.test/stream?token=super-secret-qs-token&room=lobby".to_string(),
        request_headers: headers(&[
            ("Authorization", "Bearer top-secret-bearer"),
            ("Cookie", "sid=top-secret-cookie"),
            ("X-API-Key", "sk_live_top_secret"),
            ("Origin", "https://ws.example.test"),
            ("Sec-WebSocket-Key", "dGhlIHNhbXBsZSBub25jZQ=="),
        ]),
        response_status: 101,
        response_headers: headers(&[
            ("Upgrade", "websocket"),
            ("Set-Cookie", "ws_sid=secret-set-cookie; HttpOnly"),
        ]),
    };
    let audit_dbg = format!("{audit:?}");
    assert!(!audit_dbg.contains("super-secret-qs-token"));
    assert!(!audit_dbg.contains("top-secret-bearer"));
    assert!(!audit_dbg.contains("top-secret-cookie"));
    assert!(!audit_dbg.contains("sk_live_top_secret"));
    assert!(!audit_dbg.contains("secret-set-cookie"));
    assert!(audit_dbg.contains("[REDACTED]"));
    assert!(audit_dbg.contains("https://ws.example.test"));
    assert!(audit_dbg.contains("dGhlIHNhbXBsZSBub25jZQ=="));

    let mut req = WsReplayRequest::text(
        "wss://ws.example.test/stream?jwt=secret-jwt-val",
        r#"{"password":"raw-ws-payload-secret"}"#,
    );
    req.headers
        .push("Authorization".to_string(), "Bearer req-secret".to_string());
    req.headers
        .push("Cookie".to_string(), "sid=req-cookie-secret".to_string());
    let req_dbg = format!("{req:?}");
    assert!(!req_dbg.contains("secret-jwt-val"));
    assert!(!req_dbg.contains("req-secret"));
    assert!(!req_dbg.contains("req-cookie-secret"));
    assert!(!req_dbg.contains("raw-ws-payload-secret"));
    assert!(req_dbg.contains("[REDACTED]"));
}

// ============================================================================
// 4. Passive WebSocket Security Auditor
// ============================================================================

#[test]
fn passive_clean_wss_handshake_and_frames_produce_zero_findings() {
    let handshake = WsHandshakeAudit {
        url: "wss://app.example.test/ws/chat".to_string(),
        request_headers: headers(&[
            ("Origin", "https://app.example.test"),
            ("Cookie", "sid=valid-session"),
            ("Sec-WebSocket-Version", "13"),
        ]),
        response_status: 101,
        response_headers: headers(&[
            ("Upgrade", "websocket"),
            ("Connection", "Upgrade"),
            (
                "Sec-WebSocket-Extensions",
                "permessage-deflate; client_max_window_bits=12; server_max_window_bits=12",
            ),
        ]),
    };
    let frames = vec![
        WsLoggedFrame::from_raw(
            1,
            "c1",
            1000,
            WsDirection::ClientToServer,
            WsOpcode::Text,
            br#"{"passwordHash":"client-sent-ignored","msg":"hi"}"#,
        ),
        WsLoggedFrame::from_raw(
            2,
            "c1",
            1001,
            WsDirection::ServerToClient,
            WsOpcode::Text,
            br#"{"type":"ack","ok":true}"#,
        )
        .with_compression(100, 1_900),
        // A heartbeat sent again shrinks to a few bytes; that is no bomb.
        WsLoggedFrame::from_raw(
            3,
            "c1",
            1002,
            WsDirection::ServerToClient,
            WsOpcode::Text,
            br#"{"type":"heartbeat"}"#,
        )
        .with_compression(10, 500),
    ];

    let findings = analyze_ws_security(&handshake, &frames);
    assert!(findings.is_empty(), "unexpected findings: {findings:?}");
}

#[test]
fn passive_detects_cswsh_variants_and_respects_csrf_defenses() {
    // 1. Cookie + 101 + missing Origin -> CSWSH
    let missing_origin = WsHandshakeAudit {
        url: "wss://app.example.test/ws".to_string(),
        request_headers: headers(&[("Cookie", "sid=super-secret-sid-123")]),
        response_status: 101,
        response_headers: headers(&[("Upgrade", "websocket")]),
    };
    let findings = analyze_ws_security(&missing_origin, &[]);
    let cswsh = findings
        .iter()
        .find(|f| f.category == WsSecurityCategory::CrossSiteWebSocketHijacking);
    assert!(cswsh.is_some());
    if let Some(f) = cswsh {
        assert_eq!(f.cwe, "CWE-1385");
        assert_eq!(f.severity, WsSecuritySeverity::High);
        assert!(!f.evidence.contains("super-secret-sid-123"));
    }

    // 2. Cookie + 101 + cross-origin Origin -> CSWSH
    let cross_origin = WsHandshakeAudit {
        url: "wss://app.example.test/ws".to_string(),
        request_headers: headers(&[
            ("Cookie", "sid=secret-cookie"),
            ("Origin", "https://evil.example"),
        ]),
        response_status: 101,
        response_headers: headers(&[("Upgrade", "websocket")]),
    };
    let findings = analyze_ws_security(&cross_origin, &[]);
    assert!(
        findings
            .iter()
            .any(|f| f.category == WsSecurityCategory::CrossSiteWebSocketHijacking)
    );

    // 3. Cookie + 101 + same-origin Origin BUT wildcard ACAO -> CSWSH
    let wildcard_acao = WsHandshakeAudit {
        url: "wss://app.example.test/ws".to_string(),
        request_headers: headers(&[
            ("Cookie", "sid=secret-cookie"),
            ("Origin", "https://app.example.test"),
        ]),
        response_status: 101,
        response_headers: headers(&[
            ("Upgrade", "websocket"),
            ("Access-Control-Allow-Origin", "*"),
        ]),
    };
    let findings = analyze_ws_security(&wildcard_acao, &[]);
    assert!(
        findings
            .iter()
            .any(|f| f.category == WsSecurityCategory::CrossSiteWebSocketHijacking)
    );

    // 4. Cookie + 101 + cross-origin Origin WITH explicit X-CSRF-Token (no wildcard ACAO) -> clean
    let with_csrf = WsHandshakeAudit {
        url: "wss://app.example.test/ws".to_string(),
        request_headers: headers(&[
            ("Cookie", "sid=secret-cookie"),
            ("Origin", "https://partner.example"),
            ("X-CSRF-Token", "csrf-anti-hijack-token"),
        ]),
        response_status: 101,
        response_headers: headers(&[("Upgrade", "websocket")]),
    };
    assert!(analyze_ws_security(&with_csrf, &[]).is_empty());

    // 5. Cookie + 403 rejected upgrade -> clean
    let rejected = WsHandshakeAudit {
        url: "wss://app.example.test/ws".to_string(),
        request_headers: headers(&[
            ("Cookie", "sid=secret-cookie"),
            ("Origin", "https://evil.example"),
        ]),
        response_status: 403,
        response_headers: HeaderList::new(),
    };
    assert!(analyze_ws_security(&rejected, &[]).is_empty());
}

#[test]
fn passive_detects_query_tokens_cleartext_ws_deflate_bomb_and_server_leakage() {
    let handshake = WsHandshakeAudit {
        url: "ws://prod.example.test/live?access_token=tok_live_9999&api_key=key_secret_777&room=1"
            .to_string(),
        request_headers: headers(&[("Origin", "http://prod.example.test")]),
        response_status: 101,
        response_headers: headers(&[
            ("Upgrade", "websocket"),
            ("Sec-WebSocket-Extensions", "permessage-deflate"),
        ]),
    };

    let frames = vec![
        WsLoggedFrame::from_raw(
            1,
            "c-audit",
            10,
            WsDirection::ServerToClient,
            WsOpcode::Text,
            b"Internal error: SQLSTATE[42P01] at java.lang.RuntimeException: traceback line 42",
        )
        .with_compression(3_000, 75_000),
        WsLoggedFrame::from_raw(
            2,
            "c-audit",
            11,
            WsDirection::ServerToClient,
            WsOpcode::Text,
            br#"{"user":{"profile":{"passwordHash":"$2b$12$never_leak_this","totpSecret":"JBSWY3DPEHPK3PXP","resetToken":"rst_secret_888"}}}"#,
        ),
        // Client-to-server frame with goroutine & privateKey MUST NOT trigger server-leakage rules
        WsLoggedFrame::from_raw(
            3,
            "c-audit",
            12,
            WsDirection::ClientToServer,
            WsOpcode::Text,
            br#"{"privateKey":"client-only-key","note":"goroutine 1"}"#,
        ),
    ];

    let findings = analyze_ws_security(&handshake, &frames);

    // 1. Token in query string (CWE-598) - redacts raw token values
    let qs_finding = findings
        .iter()
        .find(|f| f.category == WsSecurityCategory::TokenInQueryString);
    assert!(qs_finding.is_some());
    if let Some(f) = qs_finding {
        assert_eq!(f.cwe, "CWE-598");
        assert!(f.evidence.contains("access_token"));
        assert!(f.evidence.contains("api_key"));
        assert!(!f.evidence.contains("tok_live_9999"));
        assert!(!f.evidence.contains("key_secret_777"));
    }

    // 2. Cleartext ws:// transport (CWE-319)
    assert!(
        findings.iter().any(|f| {
            f.category == WsSecurityCategory::CleartextTransport && f.cwe == "CWE-319"
        })
    );

    // 3. Compression bomb risk (CWE-409) - both unbounded header and >=20x frame ratio
    let deflate_findings: Vec<_> = findings
        .iter()
        .filter(|f| f.category == WsSecurityCategory::CompressionBombRisk && f.cwe == "CWE-409")
        .collect();
    assert_eq!(deflate_findings.len(), 2);

    // 4. Server debug leakage (CWE-209) - reports static markers only, ignores client goroutine
    let debug_finding = findings
        .iter()
        .find(|f| f.rule_id == "WS-SERVER-DEBUG-LEAKAGE");
    assert!(debug_finding.is_some());
    if let Some(f) = debug_finding {
        assert_eq!(f.cwe, "CWE-209");
        assert!(f.evidence.contains("SQLSTATE["));
        assert!(f.evidence.contains("at java."));
        assert!(f.evidence.contains("traceback"));
        assert!(!f.evidence.contains("goroutine "));
        assert!(!f.evidence.contains("42P01"));
    }

    // 5. Server sensitive JSON keys (CWE-200) - reports key names only, never raw values
    let json_finding = findings
        .iter()
        .find(|f| f.rule_id == "WS-SERVER-SENSITIVE-JSON-KEYS");
    assert!(json_finding.is_some());
    if let Some(f) = json_finding {
        assert_eq!(f.cwe, "CWE-200");
        assert!(f.evidence.contains("passwordHash"));
        assert!(f.evidence.contains("totpSecret"));
        assert!(f.evidence.contains("resetToken"));
        assert!(!f.evidence.contains("privateKey"));
        assert!(!f.evidence.contains("never_leak_this"));
        assert!(!f.evidence.contains("JBSWY3DPEHPK3PXP"));
        assert!(!f.evidence.contains("rst_secret_888"));
    }

    // Loopback ws:// exemptions (localhost, 127.0.0.1, ::1)
    for loopback_url in [
        "ws://localhost:8080/ws",
        "ws://127.0.0.1:8080/ws",
        "ws://[::1]:8080/ws",
    ] {
        let local_hs = WsHandshakeAudit {
            url: loopback_url.to_string(),
            request_headers: HeaderList::new(),
            response_status: 101,
            response_headers: HeaderList::new(),
        };
        assert!(
            analyze_ws_security(&local_hs, &[]).is_empty(),
            "loopback URL {loopback_url} should be exempt from cleartext ws:// finding"
        );
    }
}

#[test]
fn passive_json_traversal_respects_depth_bound_without_overflow() {
    // Build a 32-level deeply nested JSON object where `apiSecret` sits beyond depth 16
    let mut deep = json!({"apiSecret": "deep-secret-value"});
    for _ in 0..24 {
        deep = json!({"wrap": deep});
    }
    let payload = serde_json::to_vec(&deep).unwrap_or_default();
    let frame = WsLoggedFrame::from_raw(
        1,
        "c-deep",
        10,
        WsDirection::ServerToClient,
        WsOpcode::Text,
        &payload,
    );
    let hs = WsHandshakeAudit {
        url: "wss://app.example.test/ws".to_string(),
        request_headers: HeaderList::new(),
        response_status: 101,
        response_headers: HeaderList::new(),
    };
    let findings = analyze_ws_security(&hs, &[frame]);
    assert!(
        findings.is_empty(),
        "nested key beyond MAX_WS_JSON_DEPTH should stop cleanly: {findings:?}"
    );
}

// ============================================================================
// 5. Scope-Gated, SSRF-Pinned Live RFC 6455 Repeater Tests
// ============================================================================

#[tokio::test]
async fn replay_blocks_passive_only_lock_out_of_scope_ssrf_and_bad_headers_with_zero_dials()
-> TestResult {
    let accepts = Arc::new(AtomicUsize::new(0));
    let (addr, shutdown) = spawn_ws_server(Arc::clone(&accepts), |_stream| async {}).await?;
    let url = format!("ws://{addr}/socket");
    let resolver = PinnedResolver::from_system()?;

    // 1. passive_only_lock == true MUST fail closed with 0 dials
    let locked_policy =
        ScopePolicy::new(vec!["127.0.0.1".to_string()], vec![], true).with_passive_only_lock(true);
    let err = execute_ws_replay_with_resolver(
        &WsReplayRequest::text(&url, "ping"),
        &locked_policy,
        &proxy::Upstream::direct(),
        &resolver,
    )
    .await
    .err();
    assert!(matches!(err, Some(WsWorkbenchError::ScopeDenied { .. })));
    assert_eq!(accepts.load(Ordering::SeqCst), 0);

    // 2. Out-of-scope target fails closed with 0 dials
    let other_scope = ScopePolicy::new(vec!["allowed.example.test".to_string()], vec![], true);
    let err = execute_ws_replay_with_resolver(
        &WsReplayRequest::text(&url, "ping"),
        &other_scope,
        &proxy::Upstream::direct(),
        &resolver,
    )
    .await
    .err();
    assert!(matches!(err, Some(WsWorkbenchError::ScopeDenied { .. })));
    assert_eq!(accepts.load(Ordering::SeqCst), 0);

    // 3. Loopback disallowed by allow_loopback_lab=false fails closed at DNS pin with 0 dials
    let no_loopback = ScopePolicy::new(vec!["127.0.0.1".to_string()], vec![], false);
    let err = execute_ws_replay_with_resolver(
        &WsReplayRequest::text(&url, "ping"),
        &no_loopback,
        &proxy::Upstream::direct(),
        &resolver,
    )
    .await
    .err();
    assert!(matches!(err, Some(WsWorkbenchError::DnsPinFailed { .. })));
    assert_eq!(accepts.load(Ordering::SeqCst), 0);

    // 4. Cloud metadata / RFC 1918 / IPv4-mapped IPv6 SSRF targets blocked even if allowlisted
    for (ssrf_host, ssrf_url) in [
        ("169.254.169.254", "ws://169.254.169.254/latest/meta-data"),
        ("10.0.0.1", "ws://10.0.0.1:8080/ws"),
        (
            "[::ffff:a9fe:a9fe]:8080",
            "ws://[::ffff:169.254.169.254]:8080/ws",
        ),
    ] {
        let ssrf_scope = ScopePolicy::new(vec![ssrf_host.to_string()], vec![], false);
        let err = execute_ws_replay_with_resolver(
            &WsReplayRequest::text(ssrf_url, "hi"),
            &ssrf_scope,
            &proxy::Upstream::direct(),
            &resolver,
        )
        .await
        .err();
        assert!(
            matches!(err, Some(WsWorkbenchError::DnsPinFailed { .. })),
            "expected DnsPinFailed for {ssrf_url}, got {err:?}"
        );
    }

    // 5. Scheme, header smuggling, forbidden WS headers, and oversized payload blocked before dial
    let allow_local = ScopePolicy::new(vec!["127.0.0.1".to_string()], vec![], true);

    assert!(matches!(
        execute_ws_replay_with_resolver(
            &WsReplayRequest::text(format!("http://{addr}/socket"), "hi"),
            &allow_local,
            &proxy::Upstream::direct(),
            &resolver,
        )
        .await,
        Err(WsWorkbenchError::InvalidUrl { .. })
    ));

    let mut crlf_origin = WsReplayRequest::text(&url, "hi");
    crlf_origin.origin = Some("https://ok.test\r\nX-Injected: evil".to_string());
    assert_eq!(
        execute_ws_replay_with_resolver(
            &crlf_origin,
            &allow_local,
            &proxy::Upstream::direct(),
            &resolver
        )
        .await,
        Err(WsWorkbenchError::ForbiddenControlChars)
    );

    for forbidden in [
        "Host",
        "Upgrade",
        "Connection",
        "Sec-WebSocket-Key",
        "Sec-WebSocket-Version",
        "Sec-WebSocket-Accept",
        "Content-Length",
        "Transfer-Encoding",
    ] {
        let mut bad_req = WsReplayRequest::text(&url, "hi");
        bad_req
            .headers
            .push(forbidden.to_string(), "override".to_string());
        assert!(
            matches!(
                execute_ws_replay_with_resolver(
                    &bad_req,
                    &allow_local,
                    &proxy::Upstream::direct(),
                    &resolver
                )
                .await,
                Err(WsWorkbenchError::ForbiddenHeader(_))
            ),
            "expected ForbiddenHeader for {forbidden}"
        );
    }

    let mut bad_name = WsReplayRequest::text(&url, "hi");
    bad_name
        .headers
        .push("Bad Header Name".to_string(), "val".to_string());
    assert!(matches!(
        execute_ws_replay_with_resolver(
            &bad_name,
            &allow_local,
            &proxy::Upstream::direct(),
            &resolver
        )
        .await,
        Err(WsWorkbenchError::InvalidHeaderName(_))
    ));

    let too_big = WsReplayRequest::binary(&url, vec![0x41; MAX_WS_FRAME_PAYLOAD_BYTES + 1]);
    assert_eq!(
        execute_ws_replay_with_resolver(
            &too_big,
            &allow_local,
            &proxy::Upstream::direct(),
            &resolver
        )
        .await,
        Err(WsWorkbenchError::PayloadTooLarge {
            size: MAX_WS_FRAME_PAYLOAD_BYTES + 1,
            max: MAX_WS_FRAME_PAYLOAD_BYTES,
        })
    );
    assert_eq!(accepts.load(Ordering::SeqCst), 0);

    let _ = shutdown.send(());
    Ok(())
}

#[tokio::test]
async fn replay_live_loopback_rfc6455_text_json_ping_pong_and_audit() -> TestResult {
    let accepts = Arc::new(AtomicUsize::new(0));
    let (addr, shutdown) = spawn_ws_server(Arc::clone(&accepts), |mut stream| async move {
        let Ok((req_line, hdrs, leftover)) = read_http_upgrade_request(&mut stream).await else {
            return;
        };
        assert_eq!(req_line, "GET /chat?room=alpha HTTP/1.1");
        assert_eq!(hdrs.get("upgrade").map(String::as_str), Some("websocket"));
        assert_eq!(
            hdrs.get("sec-websocket-version").map(String::as_str),
            Some("13")
        );
        assert_eq!(
            hdrs.get("origin").map(String::as_str),
            Some("https://evil.example")
        );
        assert_eq!(hdrs.get("x-trace-id").map(String::as_str), Some("trace-42"));

        let key = hdrs.get("sec-websocket-key").cloned().unwrap_or_default();
        let accept = compute_ws_accept_key(&key);
        let resp = format!(
            "HTTP/1.1 101 Switching Protocols\r\n\
             Upgrade: websocket\r\n\
             Connection: Upgrade\r\n\
             Sec-WebSocket-Accept: {accept}\r\n\
             X-Server: penta-test-ws\r\n\r\n"
        );
        if stream.write_all(resp.as_bytes()).await.is_err() {
            return;
        }

        // Read masked client frame
        let Ok(client_frame) = read_one_client_frame(&mut stream, &leftover).await else {
            return;
        };
        assert!(
            client_frame.masked,
            "client frames must be masked per RFC 6455"
        );
        assert_eq!(client_frame.opcode, 0x1);
        assert_eq!(client_frame.payload, br#"{"action":"subscribe"}"#);

        // Send a Ping, a JSON response containing a sensitive field, a text echo, and Close
        let mut out = Vec::new();
        out.extend_from_slice(&encode_server_frame(true, 0x9, b"hb"));
        out.extend_from_slice(&encode_server_frame(
            true,
            0x1,
            br#"{"status":"ok","passwordHash":"$2b$12$leaked_in_ws"}"#,
        ));
        out.extend_from_slice(&encode_server_frame(true, 0x1, b"ack-plain"));
        out.extend_from_slice(&encode_server_frame(true, 0x8, &1000_u16.to_be_bytes()));
        let _ = stream.write_all(&out).await;
        let _ = stream.flush().await;
    })
    .await?;

    let scope = ScopePolicy::new(vec!["127.0.0.1".to_string()], vec![], true);
    let mut req = WsReplayRequest::text(
        format!("ws://{addr}/chat?room=alpha"),
        r#"{"action":"subscribe"}"#,
    );
    req.origin = Some("https://evil.example".to_string());
    req.headers.push(
        "Cookie".to_string(),
        "sid=session-cookie-secret".to_string(),
    );
    req.headers
        .push("X-Trace-Id".to_string(), "trace-42".to_string());

    let resp = execute_ws_replay(&req, &scope, &proxy::Upstream::direct()).await?;
    assert_eq!(accepts.load(Ordering::SeqCst), 1);
    assert_eq!(resp.handshake_status, 101);
    assert_eq!(
        resp.handshake_headers.get("X-Server"),
        Some("penta-test-ws")
    );
    assert_eq!(resp.sent_frame.opcode, WsOpcode::Text);
    assert!(resp.sent_frame.masked);

    // Expect Ping, Json text, plain Text, and Close
    assert_eq!(resp.received_frames.len(), 4);
    assert_eq!(resp.received_frames[0].opcode, WsOpcode::Ping);
    assert_eq!(
        resp.received_frames[1].payload_view,
        WsPayloadView::Json(json!({"status": "ok", "passwordHash": "$2b$12$leaked_in_ws"}))
    );
    assert_eq!(
        resp.received_frames[2].payload_view,
        WsPayloadView::Text("ack-plain".to_string())
    );
    assert_eq!(resp.received_frames[3].opcode, WsOpcode::Close);

    // Passive security findings automatically populated on replay response: CSWSH + sensitive JSON key
    assert!(
        resp.security_findings
            .iter()
            .any(|f| f.category == WsSecurityCategory::CrossSiteWebSocketHijacking)
    );
    assert!(
        resp.security_findings
            .iter()
            .any(|f| f.rule_id == "WS-SERVER-SENSITIVE-JSON-KEYS")
    );
    for finding in &resp.security_findings {
        assert!(!finding.evidence.contains("session-cookie-secret"));
        assert!(!finding.evidence.contains("leaked_in_ws"));
    }

    let _ = shutdown.send(());
    Ok(())
}

#[tokio::test]
async fn replay_live_loopback_binary_frame_and_max_response_frame_clamping() -> TestResult {
    let accepts = Arc::new(AtomicUsize::new(0));
    let (addr, shutdown) = spawn_ws_server(Arc::clone(&accepts), |mut stream| async move {
        let Ok((_req_line, hdrs, leftover)) = read_http_upgrade_request(&mut stream).await else {
            return;
        };
        let key = hdrs.get("sec-websocket-key").cloned().unwrap_or_default();
        let accept = compute_ws_accept_key(&key);
        let resp = format!(
            "HTTP/1.1 101 Switching Protocols\r\n\
             Upgrade: websocket\r\n\
             Connection: keep-alive, Upgrade\r\n\
             Sec-WebSocket-Accept: {accept}\r\n\r\n"
        );
        if stream.write_all(resp.as_bytes()).await.is_err() {
            return;
        }
        let Ok(client_frame) = read_one_client_frame(&mut stream, &leftover).await else {
            return;
        };
        assert_eq!(client_frame.opcode, 0x2);
        assert_eq!(client_frame.payload, vec![0xDE, 0xAD, 0xBE, 0xEF]);

        // Send 25 binary frames to prove MAX_WS_REPLAY_RESPONSE_FRAMES (16) hard cap
        let mut out = Vec::new();
        for idx in 0_u8..25 {
            out.extend_from_slice(&encode_server_frame(true, 0x2, &[0xDE, 0xAD, 0xBE, idx]));
        }
        let _ = stream.write_all(&out).await;
        let _ = stream.flush().await;
    })
    .await?;

    let scope = ScopePolicy::new(vec!["127.0.0.1".to_string()], vec![], true);
    let mut req = WsReplayRequest::binary(format!("ws://{addr}/bin"), vec![0xDE, 0xAD, 0xBE, 0xEF]);
    req.max_response_frames = 100; // Must clamp to MAX_WS_REPLAY_RESPONSE_FRAMES (16)

    let resp = execute_ws_replay(&req, &scope, &proxy::Upstream::direct()).await?;
    assert_eq!(resp.received_frames.len(), MAX_WS_REPLAY_RESPONSE_FRAMES);
    assert_eq!(resp.received_frames[0].opcode, WsOpcode::Binary);
    assert_eq!(
        resp.received_frames[0].payload_view,
        WsPayloadView::BinaryHex("deadbe00".to_string())
    );
    assert_eq!(
        resp.received_frames[15].payload_view,
        WsPayloadView::BinaryHex("deadbe0f".to_string())
    );

    let _ = shutdown.send(());
    Ok(())
}

#[tokio::test]
async fn replay_rejects_bad_accept_key_non_101_oversized_handshake_oversized_frame_and_timeout()
-> TestResult {
    let scope = ScopePolicy::new(vec!["127.0.0.1".to_string()], vec![], true);

    // 1. Bad Sec-WebSocket-Accept
    let (addr_bad_accept, sd1) =
        spawn_ws_server(Arc::new(AtomicUsize::new(0)), |mut stream| async move {
            let _ = read_http_upgrade_request(&mut stream).await;
            let _ = stream
                .write_all(
                    b"HTTP/1.1 101 Switching Protocols\r\n\
                      Upgrade: websocket\r\n\
                      Connection: Upgrade\r\n\
                      Sec-WebSocket-Accept: invalid-accept-key==\r\n\r\n",
                )
                .await;
        })
        .await?;
    assert!(matches!(
        execute_ws_replay(
            &WsReplayRequest::text(format!("ws://{addr_bad_accept}/"), "hi"),
            &scope,
            &proxy::Upstream::direct()
        )
        .await,
        Err(WsWorkbenchError::InvalidAcceptKey { .. })
    ));
    let _ = sd1.send(());

    // 2. HTTP 403 non-101 handshake refusal
    let (addr_403, sd2) = spawn_ws_server(Arc::new(AtomicUsize::new(0)), |mut stream| async move {
        let _ = read_http_upgrade_request(&mut stream).await;
        let _ = stream
            .write_all(b"HTTP/1.1 403 Forbidden\r\nContent-Length: 0\r\n\r\n")
            .await;
    })
    .await?;
    assert!(matches!(
        execute_ws_replay(
            &WsReplayRequest::text(format!("ws://{addr_403}/"), "hi"),
            &scope,
            &proxy::Upstream::direct()
        )
        .await,
        Err(WsWorkbenchError::HandshakeFailed { status: 403, .. })
    ));
    let _ = sd2.send(());

    // 3. Oversized handshake headers (> 16 KiB)
    let (addr_big_hs, sd3) =
        spawn_ws_server(Arc::new(AtomicUsize::new(0)), |mut stream| async move {
            let _ = read_http_upgrade_request(&mut stream).await;
            let mut blob = b"HTTP/1.1 101 Switching Protocols\r\nX-Pad: ".to_vec();
            blob.extend(std::iter::repeat_n(b'A', MAX_WS_HANDSHAKE_BYTES + 2_048));
            blob.extend_from_slice(b"\r\n\r\n");
            let _ = stream.write_all(&blob).await;
        })
        .await?;
    assert_eq!(
        execute_ws_replay(
            &WsReplayRequest::text(format!("ws://{addr_big_hs}/"), "hi"),
            &scope,
            &proxy::Upstream::direct()
        )
        .await,
        Err(WsWorkbenchError::HandshakeTooLarge {
            limit: MAX_WS_HANDSHAKE_BYTES,
        })
    );
    let _ = sd3.send(());

    // 4. Oversized server frame (> 256 KiB) rejected before allocation
    let (addr_big_frame, sd4) =
        spawn_ws_server(Arc::new(AtomicUsize::new(0)), |mut stream| async move {
            let Ok((_, hdrs, leftover)) = read_http_upgrade_request(&mut stream).await else {
                return;
            };
            let accept =
                compute_ws_accept_key(hdrs.get("sec-websocket-key").map_or("", String::as_str));
            let resp = format!(
                "HTTP/1.1 101 Switching Protocols\r\n\
                 Upgrade: websocket\r\n\
                 Connection: Upgrade\r\n\
                 Sec-WebSocket-Accept: {accept}\r\n\r\n"
            );
            let _ = stream.write_all(resp.as_bytes()).await;
            let _ = read_one_client_frame(&mut stream, &leftover).await;
            // Send header claiming 500 KiB payload
            let mut huge_hdr = vec![0x82, 127];
            huge_hdr.extend_from_slice(&((500 * 1024) as u64).to_be_bytes());
            let _ = stream.write_all(&huge_hdr).await;
        })
        .await?;
    assert!(matches!(
        execute_ws_replay(
            &WsReplayRequest::text(format!("ws://{addr_big_frame}/"), "hi"),
            &scope,
            &proxy::Upstream::direct()
        )
        .await,
        Err(WsWorkbenchError::PayloadTooLarge {
            max: MAX_WS_FRAME_PAYLOAD_BYTES,
            ..
        })
    ));
    let _ = sd4.send(());

    // 5. Shared wall-clock timeout enforcement on stalled server
    let (addr_stall, sd5) =
        spawn_ws_server(Arc::new(AtomicUsize::new(0)), |mut stream| async move {
            let Ok((_, hdrs, leftover)) = read_http_upgrade_request(&mut stream).await else {
                return;
            };
            let accept =
                compute_ws_accept_key(hdrs.get("sec-websocket-key").map_or("", String::as_str));
            let resp = format!(
                "HTTP/1.1 101 Switching Protocols\r\n\
                 Upgrade: websocket\r\n\
                 Connection: Upgrade\r\n\
                 Sec-WebSocket-Accept: {accept}\r\n\r\n"
            );
            let _ = stream.write_all(resp.as_bytes()).await;
            let _ = read_one_client_frame(&mut stream, &leftover).await;
            tokio::time::sleep(Duration::from_secs(5)).await;
        })
        .await?;
    let mut stall_req = WsReplayRequest::text(format!("ws://{addr_stall}/stall"), "hi");
    stall_req.timeout_ms = 150;
    let started = Instant::now();
    let res = execute_ws_replay(&stall_req, &scope, &proxy::Upstream::direct()).await;
    assert!(matches!(res, Err(WsWorkbenchError::Timeout { .. })));
    assert!(started.elapsed() < Duration::from_secs(2));
    let _ = sd5.send(());

    Ok(())
}
