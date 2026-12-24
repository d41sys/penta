use std::collections::BTreeMap;
use std::fs;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use bytes::Bytes;
use http_body_util::{BodyExt, Full};
use hyper::body::Incoming;
use hyper::server::conn::{http1, http2};
use hyper::service::service_fn;
use hyper::{HeaderMap, Request, Response, StatusCode, Version};
use hyper_util::rt::{TokioExecutor, TokioIo};
use penta_core::{BlobStore, EventBus, WorkspaceStore};
use penta_policy::ScopePolicy;
use penta_proxy::h2_transport::{
    ALPN_H2, ALPN_HTTP11, AlpnPolicy, DEFAULT_H2_MAX_FRAME_SIZE, H2OutboundRequest, H2Transport,
    H2TransportConfig, H2TransportError, MAX_H2_HEADERS_COUNT, MAX_H2_MAX_FRAME_SIZE_CAP,
    MAX_H2_MAX_HEADER_LIST_SIZE_CAP, MIN_H2_MAX_FRAME_SIZE, NegotiatedProtocol,
    PROTOCOL_METADATA_HEADER, alpn_protocols_for_policy, connect_upstream_tls_with_alpn_and_roots,
    is_valid_h2_status, is_websocket_upgrade_headers, resolve_negotiated_protocol,
    sanitize_h2_request, sanitize_h2_response_headers, select_alpn_policy,
};
use penta_proxy::intercept::{
    InterceptController, InterceptFilter, InterceptPhase, InterceptResolution,
};
use penta_proxy::rewrite::{
    RewriteAction, RewriteEngine, RewriteMatcher, RewritePhase, RewriteRule,
};
use rcgen::{
    BasicConstraints, CertificateParams, DistinguishedName, DnType, ExtendedKeyUsagePurpose, IsCa,
    KeyPair, KeyUsagePurpose, SanType,
};
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
use rustls::{RootCertStore, ServerConfig};
use tokio::net::TcpListener;
use tokio::sync::oneshot;
use tokio_rustls::TlsAcceptor;

type TestResult<T = ()> = Result<T, Box<dyn std::error::Error + Send + Sync>>;

fn temp_test_dir(prefix: &str) -> std::path::PathBuf {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_nanos());
    std::env::temp_dir().join(format!("penta-{prefix}-{}-{nanos}", std::process::id()))
}

struct LoopbackTlsFixture {
    server_config: Arc<ServerConfig>,
    root_store: RootCertStore,
}

fn build_loopback_tls_fixture(server_alpn: Vec<Vec<u8>>) -> TestResult<LoopbackTlsFixture> {
    let mut ca_params = CertificateParams::default();
    ca_params.is_ca = IsCa::Ca(BasicConstraints::Constrained(0));
    ca_params.key_usages = vec![KeyUsagePurpose::KeyCertSign, KeyUsagePurpose::CrlSign];
    let mut ca_dn = DistinguishedName::new();
    ca_dn.push(DnType::CommonName, "Penta H2 Test CA");
    ca_params.distinguished_name = ca_dn;
    let ca_key = KeyPair::generate()?;
    let ca_cert = ca_params.self_signed(&ca_key)?;

    let mut leaf_params = CertificateParams::new(vec!["localhost".to_string()])?;
    leaf_params
        .subject_alt_names
        .push(SanType::IpAddress(IpAddr::V4(Ipv4Addr::LOCALHOST)));
    leaf_params.is_ca = IsCa::NoCa;
    leaf_params.key_usages = vec![KeyUsagePurpose::DigitalSignature];
    leaf_params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ServerAuth];
    let leaf_key = KeyPair::generate()?;
    let leaf_cert = leaf_params.signed_by(&leaf_key, &ca_cert, &ca_key)?;

    let mut root_store = RootCertStore::empty();
    root_store.add(CertificateDer::from(ca_cert.der().to_vec()))?;

    let cert_chain = vec![
        CertificateDer::from(leaf_cert.der().to_vec()),
        CertificateDer::from(ca_cert.der().to_vec()),
    ];
    let private_key = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(leaf_key.serialize_der()));
    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let mut server_config = ServerConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()?
        .with_no_client_auth()
        .with_single_cert(cert_chain, private_key)?;
    server_config.alpn_protocols = server_alpn;

    Ok(LoopbackTlsFixture {
        server_config: Arc::new(server_config),
        root_store,
    })
}

#[test]
fn alpn_policy_selection_and_websocket_force_h1() {
    let regular_headers = BTreeMap::from([("accept".to_string(), "application/json".to_string())]);
    assert!(!is_websocket_upgrade_headers(&regular_headers));
    assert_eq!(
        select_alpn_policy(&regular_headers, true),
        AlpnPolicy::PreferH2WithH1Fallback
    );
    assert_eq!(
        alpn_protocols_for_policy(AlpnPolicy::PreferH2WithH1Fallback),
        vec![ALPN_H2.to_vec(), ALPN_HTTP11.to_vec()]
    );
    assert_eq!(
        resolve_negotiated_protocol(Some(ALPN_H2), AlpnPolicy::PreferH2WithH1Fallback),
        NegotiatedProtocol::Http2
    );
    assert_eq!(
        resolve_negotiated_protocol(Some(ALPN_HTTP11), AlpnPolicy::PreferH2WithH1Fallback),
        NegotiatedProtocol::Http11
    );
    assert_eq!(
        resolve_negotiated_protocol(None, AlpnPolicy::PreferH2WithH1Fallback),
        NegotiatedProtocol::Http11
    );
    assert_eq!(
        resolve_negotiated_protocol(Some(b"spdy/3.1"), AlpnPolicy::PreferH2WithH1Fallback),
        NegotiatedProtocol::Http11
    );

    // WebSocket upgrade MUST always force HTTP/1.1 even when enable_h2 is true.
    let ws_headers = BTreeMap::from([
        ("Connection".to_string(), "Upgrade".to_string()),
        ("Upgrade".to_string(), "WebSocket".to_string()),
    ]);
    assert!(is_websocket_upgrade_headers(&ws_headers));
    assert_eq!(
        select_alpn_policy(&ws_headers, true),
        AlpnPolicy::ForceHttp11
    );
    assert_eq!(
        alpn_protocols_for_policy(AlpnPolicy::ForceHttp11),
        vec![ALPN_HTTP11.to_vec()]
    );
    assert_eq!(
        resolve_negotiated_protocol(Some(ALPN_H2), AlpnPolicy::ForceHttp11),
        NegotiatedProtocol::Http11
    );

    // Multi-token Upgrade header containing websocket also forces HTTP/1.1.
    let multi_ws = BTreeMap::from([("upgrade".to_string(), "h2c, websocket".to_string())]);
    assert!(is_websocket_upgrade_headers(&multi_ws));
    assert_eq!(select_alpn_policy(&multi_ws, true), AlpnPolicy::ForceHttp11);

    // Explicit enable_h2 = false forces HTTP/1.1.
    assert_eq!(
        select_alpn_policy(&regular_headers, false),
        AlpnPolicy::ForceHttp11
    );
}

#[test]
fn rfc9113_strips_hop_by_hop_lowercases_and_maps_host_to_authority() -> TestResult {
    let headers = BTreeMap::from([
        ("Host".to_string(), "api.example.test:8443".to_string()),
        (
            "Connection".to_string(),
            "keep-alive, X-Custom-Hop".to_string(),
        ),
        ("Keep-Alive".to_string(), "timeout=5".to_string()),
        ("Proxy-Connection".to_string(), "keep-alive".to_string()),
        ("Transfer-Encoding".to_string(), "chunked".to_string()),
        ("Upgrade".to_string(), "h2c".to_string()),
        ("X-Custom-Hop".to_string(), "must-be-stripped".to_string()),
        ("TE".to_string(), "trailers".to_string()),
        ("X-Trace-ID".to_string(), "trace-42".to_string()),
        (PROTOCOL_METADATA_HEADER.to_string(), "HTTP/2".to_string()),
    ]);

    let sanitized = sanitize_h2_request(
        "POST",
        "fallback.local:443",
        "/v2/items?limit=10",
        &headers,
        Bytes::from_static(b"{\"ok\":true}"),
        64 * 1024,
    )?;

    assert_eq!(sanitized.method, "POST");
    assert_eq!(sanitized.scheme, "https");
    assert_eq!(sanitized.authority, "api.example.test:8443");
    assert_eq!(sanitized.path, "/v2/items?limit=10");
    assert!(!sanitized.headers.contains_key("host"));
    assert!(!sanitized.headers.contains_key("connection"));
    assert!(!sanitized.headers.contains_key("keep-alive"));
    assert!(!sanitized.headers.contains_key("proxy-connection"));
    assert!(!sanitized.headers.contains_key("transfer-encoding"));
    assert!(!sanitized.headers.contains_key("upgrade"));
    assert!(!sanitized.headers.contains_key("x-custom-hop"));
    assert!(!sanitized.headers.contains_key(PROTOCOL_METADATA_HEADER));
    assert_eq!(
        sanitized.headers.get("te").map(String::as_str),
        Some("trailers")
    );
    assert_eq!(
        sanitized.headers.get("x-trace-id").map(String::as_str),
        Some("trace-42")
    );

    // Non-trailers TE must be stripped.
    let bad_te = BTreeMap::from([("TE".to_string(), "gzip, trailers".to_string())]);
    let s2 = sanitize_h2_request(
        "GET",
        "no-host.local:443",
        "/health",
        &bad_te,
        Bytes::new(),
        64 * 1024,
    )?;
    assert_eq!(s2.authority, "no-host.local:443");
    assert!(!s2.headers.contains_key("te"));
    Ok(())
}

#[test]
fn rfc9113_rejects_pseudo_header_smuggling_crlf_and_malformed_inputs() {
    // Forbidden pseudo-header smuggling in regular header map.
    for pseudo in [":authority", ":method", ":path", ":scheme", ":status"] {
        let headers = BTreeMap::from([(pseudo.to_string(), "evil".to_string())]);
        let res = sanitize_h2_request("GET", "app.local:443", "/", &headers, Bytes::new(), 65_536);
        assert!(matches!(
            res,
            Err(H2TransportError::ForbiddenPseudoHeader(_))
        ));
    }

    // CRLF and NUL smuggling in header values and names.
    let crlf_val = BTreeMap::from([("x-a".to_string(), "ok\r\nX-Smuggled: 1".to_string())]);
    assert!(matches!(
        sanitize_h2_request("GET", "app.local:443", "/", &crlf_val, Bytes::new(), 65_536),
        Err(H2TransportError::InvalidHeader { .. })
    ));

    let nul_val = BTreeMap::from([("x-a".to_string(), "ok\0evil".to_string())]);
    assert!(matches!(
        sanitize_h2_request("GET", "app.local:443", "/", &nul_val, Bytes::new(), 65_536),
        Err(H2TransportError::InvalidHeader { .. })
    ));

    let bad_name = BTreeMap::from([("X-Bad Name".to_string(), "1".to_string())]);
    assert!(matches!(
        sanitize_h2_request("GET", "app.local:443", "/", &bad_name, Bytes::new(), 65_536),
        Err(H2TransportError::InvalidHeader { .. })
    ));

    // Host / authority smuggling and conflicting duplicate Host / Content-Length headers.
    let userinfo_host = BTreeMap::from([("Host".to_string(), "good@evil.test:443".to_string())]);
    assert!(matches!(
        sanitize_h2_request(
            "GET",
            "app.local:443",
            "/",
            &userinfo_host,
            Bytes::new(),
            65_536
        ),
        Err(H2TransportError::InvalidAuthority(_))
    ));

    let dup_host = BTreeMap::from([
        ("Host".to_string(), "a.example:443".to_string()),
        ("host".to_string(), "b.example:443".to_string()),
    ]);
    assert!(matches!(
        sanitize_h2_request("GET", "app.local:443", "/", &dup_host, Bytes::new(), 65_536),
        Err(H2TransportError::InvalidAuthority(_))
    ));

    let dup_cl = BTreeMap::from([
        ("Content-Length".to_string(), "5".to_string()),
        ("content-length".to_string(), "10".to_string()),
    ]);
    assert!(matches!(
        sanitize_h2_request("POST", "app.local:443", "/", &dup_cl, Bytes::new(), 65_536),
        Err(H2TransportError::InvalidHeader { .. })
    ));

    // Malformed path and method never panic and fail closed.
    assert!(matches!(
        sanitize_h2_request(
            "GET\r\n",
            "app.local:443",
            "/",
            &BTreeMap::new(),
            Bytes::new(),
            65_536
        ),
        Err(H2TransportError::InvalidMethod(_))
    ));
    assert!(matches!(
        sanitize_h2_request(
            "GET",
            "app.local:443",
            "/bad path\r\n",
            &BTreeMap::new(),
            Bytes::new(),
            65_536
        ),
        Err(H2TransportError::InvalidPath(_))
    ));
    assert!(matches!(
        sanitize_h2_request(
            "GET",
            "app.local:443",
            "",
            &BTreeMap::new(),
            Bytes::new(),
            65_536
        ),
        Err(H2TransportError::InvalidPath(_))
    ));

    // Response status 101 is forbidden on HTTP/2.
    assert!(matches!(
        sanitize_h2_response_headers(101, &HeaderMap::new(), 65_536),
        Err(H2TransportError::InvalidStatus(101))
    ));
}

#[test]
fn config_and_header_size_dos_bounds_are_enforced() {
    let default_cfg = H2TransportConfig::default();
    assert_eq!(default_cfg.max_frame_size, DEFAULT_H2_MAX_FRAME_SIZE);
    assert!(default_cfg.validate().is_ok());

    let too_small_frame = H2TransportConfig {
        max_frame_size: MIN_H2_MAX_FRAME_SIZE - 1,
        ..H2TransportConfig::default()
    };
    assert!(matches!(
        too_small_frame.validate(),
        Err(H2TransportError::InvalidConfig(_))
    ));

    let too_large_frame = H2TransportConfig {
        max_frame_size: MAX_H2_MAX_FRAME_SIZE_CAP + 1,
        ..H2TransportConfig::default()
    };
    assert!(matches!(
        too_large_frame.validate(),
        Err(H2TransportError::InvalidConfig(_))
    ));

    let too_large_headers = H2TransportConfig {
        max_header_list_size: MAX_H2_MAX_HEADER_LIST_SIZE_CAP + 1,
        ..H2TransportConfig::default()
    };
    assert!(matches!(
        too_large_headers.validate(),
        Err(H2TransportError::InvalidConfig(_))
    ));

    let zero_streams = H2TransportConfig {
        max_concurrent_streams: 0,
        ..H2TransportConfig::default()
    };
    assert!(matches!(
        zero_streams.validate(),
        Err(H2TransportError::InvalidConfig(_))
    ));

    // Header list byte cap enforcement.
    let big_hdr = BTreeMap::from([("x-pad".to_string(), "A".repeat(4096))]);
    assert!(matches!(
        sanitize_h2_request("GET", "app.local:443", "/", &big_hdr, Bytes::new(), 1024),
        Err(H2TransportError::HeaderListTooLarge { .. })
    ));

    // Header count cap enforcement.
    let mut too_many = BTreeMap::new();
    for i in 0..=MAX_H2_HEADERS_COUNT {
        too_many.insert(format!("x-hdr-{i}"), "1".to_string());
    }
    assert!(matches!(
        sanitize_h2_request(
            "GET",
            "app.local:443",
            "/",
            &too_many,
            Bytes::new(),
            256 * 1024
        ),
        Err(H2TransportError::TooManyHeaders { .. })
    ));
}

#[tokio::test]
async fn rewrite_and_intercept_handle_h2_pseudo_headers_and_missing_host_safely() -> TestResult {
    let rewrite = RewriteEngine::new();
    rewrite.upsert_rule(RewriteRule {
        id: "h2-req".to_string(),
        name: "H2 Req Rule".to_string(),
        enabled: true,
        priority: 10,
        phase: RewritePhase::Request,
        matcher: RewriteMatcher {
            host_regex: Some("api\\.h2\\.local:443".to_string()),
            ..RewriteMatcher::default()
        },
        actions: vec![
            RewriteAction::SetHeader {
                name: "X-Injected".to_string(),
                value: "ok".to_string(),
            },
            RewriteAction::SetHeader {
                name: "Connection".to_string(),
                value: "keep-alive".to_string(),
            },
            RewriteAction::RemoveHeader {
                name: ":authority".to_string(),
            },
        ],
    })?;
    rewrite.upsert_rule(RewriteRule {
        id: "h2-resp".to_string(),
        name: "H2 Resp 101 Guard".to_string(),
        enabled: true,
        priority: 10,
        phase: RewritePhase::Response,
        matcher: RewriteMatcher::default(),
        actions: vec![RewriteAction::SetStatus { code: 101 }],
    })?;

    // No Host header, and stray pseudo-header in map -> zero panics, sanitized output.
    let mut path = "/v2/check".to_string();
    let mut headers = BTreeMap::from([(":path".to_string(), "/smuggled".to_string())]);
    let mut body = Vec::new();
    let req_trace = rewrite.apply_h2_request(
        "GET",
        "api.h2.local:443",
        &mut path,
        &mut headers,
        &mut body,
    );
    assert!(!req_trace.is_empty());
    assert!(!headers.contains_key(":path"));
    assert!(!headers.contains_key("connection"));
    assert_eq!(headers.get("x-injected").map(String::as_str), Some("ok"));

    // Response rewrite trying to set HTTP/2 status to 101 is blocked cleanly.
    let mut status = 200;
    let mut resp_headers = BTreeMap::from([("Content-Type".to_string(), "text/plain".to_string())]);
    let mut resp_body = b"ok".to_vec();
    let _ = rewrite.apply_h2_response(
        "GET",
        "api.h2.local:443",
        &path,
        &mut status,
        &mut resp_headers,
        &mut resp_body,
    );
    assert_eq!(status, 200);
    assert_eq!(
        resp_headers.get("content-type").map(String::as_str),
        Some("text/plain")
    );

    // Intercept with HTTP/2 protocol strips pseudo-headers & hop-by-hop headers on Modify.
    let bus = EventBus::new();
    let intercept = InterceptController::new(bus);
    intercept.set_enabled(true);
    intercept.try_set_filter(InterceptFilter {
        host_regex: Some("api\\.h2\\.local".to_string()),
        ..InterceptFilter::default()
    })?;

    let ctrl_clone = intercept.clone();
    let pause_task = tokio::spawn(async move {
        ctrl_clone
            .maybe_pause_with_protocol(
                InterceptPhase::Request,
                "GET",
                "api.h2.local:443",
                "/v2/check",
                None,
                &BTreeMap::from([(":authority".to_string(), "bad".to_string())]),
                b"hello",
                Some("HTTP/2"),
            )
            .await
    });

    let pending = loop {
        let items = intercept.list_pending();
        if let Some(first) = items.into_iter().next() {
            break first;
        }
        tokio::time::sleep(Duration::from_millis(5)).await;
    };
    assert_eq!(pending.protocol.as_deref(), Some("HTTP/2"));
    assert!(!pending.headers.contains_key(":authority"));

    assert!(intercept.resolve(
        pending.id,
        InterceptResolution::Modify {
            path: Some("/v2/modified".to_string()),
            status_code: Some(101),
            headers: BTreeMap::from([
                ("X-Operator".to_string(), "edited".to_string()),
                (":path".to_string(), "/evil".to_string()),
                ("Connection".to_string(), "close".to_string()),
            ]),
            body_utf8: "edited-body".to_string(),
        },
    ));

    let res = pause_task.await?;
    match res {
        InterceptResolution::Modify {
            path,
            status_code,
            headers,
            body_utf8,
        } => {
            assert_eq!(path.as_deref(), Some("/v2/modified"));
            assert_eq!(status_code, None);
            assert_eq!(
                headers.get("x-operator").map(String::as_str),
                Some("edited")
            );
            assert!(!headers.contains_key(":path"));
            assert!(!headers.contains_key("connection"));
            assert_eq!(body_utf8, "edited-body");
        }
        other => return Err(format!("expected Modify resolution, got {other:?}").into()),
    }
    Ok(())
}

#[tokio::test]
async fn live_loopback_h2_multiplexing_rewrite_intercept_and_fts5_recording() -> TestResult {
    let fixture = build_loopback_tls_fixture(vec![ALPN_H2.to_vec(), ALPN_HTTP11.to_vec()])?;
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let server_addr = listener.local_addr()?;
    let acceptor = TlsAcceptor::from(Arc::clone(&fixture.server_config));
    let conn_count = Arc::new(AtomicUsize::new(0));
    let conn_count_srv = Arc::clone(&conn_count);
    let (shutdown_tx, mut shutdown_rx) = oneshot::channel::<()>();

    tokio::spawn(async move {
        loop {
            tokio::select! {
                _ = &mut shutdown_rx => break,
                accepted = listener.accept() => {
                    let Ok((tcp, _)) = accepted else { break; };
                    let acceptor = acceptor.clone();
                    let counter = Arc::clone(&conn_count_srv);
                    tokio::spawn(async move {
                        let Ok(tls) = acceptor.accept(tcp).await else { return; };
                        counter.fetch_add(1, Ordering::SeqCst);
                        let svc = service_fn(|req: Request<Incoming>| async move {
                            let version = req.version();
                            let path = req.uri().path().to_string();
                            let rewritten = req
                                .headers()
                                .get("x-penta-rewritten")
                                .and_then(|v| v.to_str().ok())
                                .unwrap_or("missing")
                                .to_string();
                            let intercepted = req
                                .headers()
                                .get("x-intercept-tag")
                                .and_then(|v| v.to_str().ok())
                                .unwrap_or("none")
                                .to_string();
                            let has_hop = req.headers().contains_key("connection")
                                || req.headers().contains_key("keep-alive")
                                || req.headers().contains_key("proxy-connection");
                            let req_body = req
                                .into_body()
                                .collect()
                                .await
                                .map(|c| String::from_utf8_lossy(&c.to_bytes()).into_owned())
                                .unwrap_or_default();
                            // Brief overlap window so concurrent streams genuinely multiplex.
                            tokio::time::sleep(Duration::from_millis(15)).await;
                            let payload = format!(
                                "proto={version:?};path={path};rw={rewritten};int={intercepted};hop={has_hop};body={req_body}"
                            );
                            let resp = Response::builder()
                                .status(StatusCode::OK)
                                .header("content-type", "text/plain")
                                .header("x-upstream-h2", "yes")
                                .body(Full::new(Bytes::from(payload)))
                                .unwrap_or_else(|_| Response::new(Full::new(Bytes::new())));
                            Ok::<_, hyper::Error>(resp)
                        });
                        let _ = http2::Builder::new(TokioExecutor::new())
                            .serve_connection(TokioIo::new(tls), svc)
                            .await;
                    });
                }
            }
        }
    });

    let dir = temp_test_dir("h2-live");
    fs::create_dir_all(&dir)?;
    let store = WorkspaceStore::open(dir.join("workspace.sqlite"))?;
    let blobs = BlobStore::open(dir.join("blobs"))?;
    let bus = EventBus::new();
    let policy = ScopePolicy::new(vec![server_addr.to_string()], vec![], true);

    let rewrite = RewriteEngine::new();
    rewrite.upsert_rule(RewriteRule {
        id: "h2-req-tag".to_string(),
        name: "Tag H2 requests".to_string(),
        enabled: true,
        priority: 10,
        phase: RewritePhase::Request,
        matcher: RewriteMatcher::default(),
        actions: vec![RewriteAction::SetHeader {
            name: "X-Penta-Rewritten".to_string(),
            value: "h2-active".to_string(),
        }],
    })?;
    rewrite.upsert_rule(RewriteRule {
        id: "h2-resp-tag".to_string(),
        name: "Tag H2 responses".to_string(),
        enabled: true,
        priority: 10,
        phase: RewritePhase::Response,
        matcher: RewriteMatcher::default(),
        actions: vec![RewriteAction::SetHeader {
            name: "X-Penta-Resp-Tag".to_string(),
            value: "ok".to_string(),
        }],
    })?;

    // Intercept only /stream/0 to prove live HTTP/2 breakpoint editing works alongside multiplexing.
    let intercept = InterceptController::new(bus.clone());
    intercept.set_enabled(true);
    intercept.try_set_filter(InterceptFilter {
        path_regex: Some("^/stream/0$".to_string()),
        ..InterceptFilter::default()
    })?;

    let intercept_resolver = intercept.clone();
    let resolver_task = tokio::spawn(async move {
        for _ in 0..200 {
            if let Some(item) = intercept_resolver.list_pending().into_iter().next() {
                let mut hdrs = item.headers;
                hdrs.insert(
                    "x-intercept-tag".to_string(),
                    "paused-and-edited".to_string(),
                );
                intercept_resolver.resolve(
                    item.id,
                    InterceptResolution::Modify {
                        path: Some(item.path),
                        status_code: None,
                        headers: hdrs,
                        body_utf8: item.body_utf8,
                    },
                );
                return true;
            }
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
        false
    });

    let transport = H2Transport::with_root_store(H2TransportConfig::default(), fixture.root_store)?;

    let mut handles = Vec::new();
    for i in 0..8_usize {
        let t = transport.clone();
        let p = policy.clone();
        let rw = rewrite.clone();
        let ic = intercept.clone();
        let st = store.clone();
        let bl = blobs.clone();
        let bs = bus.clone();
        handles.push(tokio::spawn(async move {
            let req = H2OutboundRequest {
                method: "POST".to_string(),
                host: "127.0.0.1".to_string(),
                port: server_addr.port(),
                path_and_query: format!("/stream/{i}"),
                headers: BTreeMap::from([
                    ("Connection".to_string(), "keep-alive".to_string()),
                    ("Keep-Alive".to_string(), "timeout=5".to_string()),
                    ("Proxy-Connection".to_string(), "keep-alive".to_string()),
                    ("X-Stream-Index".to_string(), i.to_string()),
                ]),
                body: format!("h2-payload-token-{i}").into_bytes(),
                target_addr: server_addr,
            };
            t.forward_mitm_exchange(req, &p, &rw, &ic, &st, &bl, &bs)
                .await
        }));
    }

    for (i, handle) in handles.into_iter().enumerate() {
        let result = handle.await??;
        assert_eq!(result.response.protocol, NegotiatedProtocol::Http2);
        assert_eq!(result.response.status_code, 200);
        assert!(result.traffic_id.is_some());
        assert_eq!(
            result
                .response
                .headers
                .get("x-penta-resp-tag")
                .map(String::as_str),
            Some("ok")
        );
        let body_text = String::from_utf8_lossy(&result.response.body);
        assert!(body_text.contains("proto=HTTP/2.0"), "body={body_text}");
        assert!(body_text.contains(&format!("path=/stream/{i}")));
        assert!(body_text.contains("rw=h2-active"));
        assert!(body_text.contains("hop=false"));
        assert!(body_text.contains(&format!("body=h2-payload-token-{i}")));
        if i == 0 {
            assert!(body_text.contains("int=paused-and-edited"));
        } else {
            assert!(body_text.contains("int=none"));
        }
    }

    assert!(resolver_task.await?, "expected /stream/0 intercept to fire");
    // All 8 concurrent streams MUST have multiplexed onto 1 single TLS/HTTP2 connection!
    assert_eq!(conn_count.load(Ordering::SeqCst), 1);
    assert_eq!(transport.pooled_h2_connections().await, 1);

    // Verify all 8 streams are persisted in SQLite with HTTP/2 protocol metadata and searchable via FTS5.
    let recorded = store.list_traffic(20)?;
    assert_eq!(recorded.len(), 8);
    for rec in &recorded {
        let resp_hdrs: BTreeMap<String, String> = serde_json::from_str(&rec.response_headers_json)?;
        assert_eq!(
            resp_hdrs.get(PROTOCOL_METADATA_HEADER).map(String::as_str),
            Some("HTTP/2")
        );
    }

    for i in 0..8_usize {
        let hits = store.search_traffic_fts(&format!("h2-payload-token-{i}"), 10)?;
        assert_eq!(hits.len(), 1, "expected FTS5 hit for stream {i}");
    }
    let proto_hits = store.search_traffic_fts("HTTP/2", 20)?;
    assert_eq!(proto_hits.len(), 8);

    let _ = shutdown_tx.send(());
    let _ = fs::remove_dir_all(&dir);
    Ok(())
}

#[tokio::test]
async fn live_loopback_http11_fallback_and_websocket_force_h1() -> TestResult {
    // 1. HTTP/1.1-only TLS server (ALPN = ["http/1.1"])
    let h1_fixture = build_loopback_tls_fixture(vec![ALPN_HTTP11.to_vec()])?;
    let h1_listener = TcpListener::bind("127.0.0.1:0").await?;
    let h1_addr = h1_listener.local_addr()?;
    let h1_acceptor = TlsAcceptor::from(Arc::clone(&h1_fixture.server_config));
    let (h1_stop_tx, mut h1_stop_rx) = oneshot::channel::<()>();

    tokio::spawn(async move {
        loop {
            tokio::select! {
                _ = &mut h1_stop_rx => break,
                accepted = h1_listener.accept() => {
                    let Ok((tcp, _)) = accepted else { break; };
                    let acceptor = h1_acceptor.clone();
                    tokio::spawn(async move {
                        let Ok(tls) = acceptor.accept(tcp).await else { return; };
                        let svc = service_fn(|req: Request<Incoming>| async move {
                            let body = format!("fallback-h1:{:?}:{}", req.version(), req.uri().path());
                            let resp = Response::builder()
                                .status(StatusCode::OK)
                                .body(Full::new(Bytes::from(body)))
                                .unwrap_or_else(|_| Response::new(Full::new(Bytes::new())));
                            Ok::<_, hyper::Error>(resp)
                        });
                        let _ = http1::Builder::new()
                            .serve_connection(TokioIo::new(tls), svc)
                            .await;
                    });
                }
            }
        }
    });

    let dir = temp_test_dir("h1-fallback");
    fs::create_dir_all(&dir)?;
    let store = WorkspaceStore::open(dir.join("workspace.sqlite"))?;
    let blobs = BlobStore::open(dir.join("blobs"))?;
    let bus = EventBus::new();
    let policy = ScopePolicy::new(vec![h1_addr.to_string()], vec![], true);
    let rewrite = RewriteEngine::new();
    let intercept = InterceptController::new(bus.clone());

    let transport =
        H2Transport::with_root_store(H2TransportConfig::default(), h1_fixture.root_store)?;
    let res = transport
        .forward_mitm_exchange(
            H2OutboundRequest {
                method: "GET".to_string(),
                host: "127.0.0.1".to_string(),
                port: h1_addr.port(),
                path_and_query: "/legacy-endpoint".to_string(),
                headers: BTreeMap::new(),
                body: Vec::new(),
                target_addr: h1_addr,
            },
            &policy,
            &rewrite,
            &intercept,
            &store,
            &blobs,
            &bus,
        )
        .await?;

    assert_eq!(res.response.protocol, NegotiatedProtocol::Http11);
    assert_eq!(res.response.status_code, 200);
    assert_eq!(
        String::from_utf8_lossy(&res.response.body),
        "fallback-h1:HTTP/1.1:/legacy-endpoint"
    );
    assert_eq!(transport.pooled_h2_connections().await, 0);
    assert_eq!(store.search_traffic_fts("fallback-h1", 10)?.len(), 1);
    let _ = h1_stop_tx.send(());

    // 2. Dual-ALPN server (h2 + http/1.1) receiving a WebSocket Upgrade request MUST negotiate HTTP/1.1
    let dual_fixture = build_loopback_tls_fixture(vec![ALPN_H2.to_vec(), ALPN_HTTP11.to_vec()])?;
    let dual_listener = TcpListener::bind("127.0.0.1:0").await?;
    let dual_addr = dual_listener.local_addr()?;
    let dual_acceptor = TlsAcceptor::from(Arc::clone(&dual_fixture.server_config));

    let server_task = tokio::spawn(async move {
        let (tcp, _) = dual_listener.accept().await?;
        let tls = dual_acceptor.accept(tcp).await?;
        let negotiated = tls.get_ref().1.alpn_protocol().map(<[u8]>::to_vec);
        let svc = service_fn(|req: Request<Incoming>| async move {
            let ver = req.version();
            let resp = Response::builder()
                .status(StatusCode::OK)
                .body(Full::new(Bytes::from(format!("ws-ver:{ver:?}"))))
                .unwrap_or_else(|_| Response::new(Full::new(Bytes::new())));
            Ok::<_, hyper::Error>(resp)
        });
        let _ = http1::Builder::new()
            .serve_connection(TokioIo::new(tls), svc)
            .await;
        Ok::<Option<Vec<u8>>, std::io::Error>(negotiated)
    });

    let dual_transport =
        H2Transport::with_root_store(H2TransportConfig::default(), dual_fixture.root_store)?;
    let ws_resp = dual_transport
        .send(H2OutboundRequest {
            method: "GET".to_string(),
            host: "127.0.0.1".to_string(),
            port: dual_addr.port(),
            path_and_query: "/ws".to_string(),
            headers: BTreeMap::from([
                ("Connection".to_string(), "Upgrade".to_string()),
                ("Upgrade".to_string(), "websocket".to_string()),
                ("Sec-WebSocket-Version".to_string(), "13".to_string()),
            ]),
            body: Vec::new(),
            target_addr: dual_addr,
        })
        .await?;

    assert_eq!(ws_resp.protocol, NegotiatedProtocol::Http11);
    assert_eq!(
        String::from_utf8_lossy(&ws_resp.body),
        format!("ws-ver:{:?}", Version::HTTP_11)
    );
    let negotiated_alpn = server_task.await??;
    assert_eq!(negotiated_alpn.as_deref(), Some(ALPN_HTTP11));

    // 3. No-ALPN TLS server (server_alpn = []) also falls back cleanly to HTTP/1.1.
    let no_alpn_fixture = build_loopback_tls_fixture(Vec::new())?;
    let no_alpn_listener = TcpListener::bind("127.0.0.1:0").await?;
    let no_alpn_addr = no_alpn_listener.local_addr()?;
    let no_alpn_acceptor = TlsAcceptor::from(Arc::clone(&no_alpn_fixture.server_config));
    tokio::spawn(async move {
        if let Ok((tcp, _)) = no_alpn_listener.accept().await
            && let Ok(tls) = no_alpn_acceptor.accept(tcp).await
        {
            let svc = service_fn(|req: Request<Incoming>| async move {
                let resp = Response::builder()
                    .status(StatusCode::OK)
                    .body(Full::new(Bytes::from(format!(
                        "no-alpn:{:?}",
                        req.version()
                    ))))
                    .unwrap_or_else(|_| Response::new(Full::new(Bytes::new())));
                Ok::<_, hyper::Error>(resp)
            });
            let _ = http1::Builder::new()
                .serve_connection(TokioIo::new(tls), svc)
                .await;
        }
    });

    let no_alpn_transport =
        H2Transport::with_root_store(H2TransportConfig::default(), no_alpn_fixture.root_store)?;
    let no_alpn_resp = no_alpn_transport
        .send(H2OutboundRequest {
            method: "GET".to_string(),
            host: "127.0.0.1".to_string(),
            port: no_alpn_addr.port(),
            path_and_query: "/no-alpn".to_string(),
            headers: BTreeMap::new(),
            body: Vec::new(),
            target_addr: no_alpn_addr,
        })
        .await?;
    assert_eq!(no_alpn_resp.protocol, NegotiatedProtocol::Http11);
    assert_eq!(
        String::from_utf8_lossy(&no_alpn_resp.body),
        "no-alpn:HTTP/1.1"
    );

    let _ = fs::remove_dir_all(&dir);
    Ok(())
}

#[tokio::test]
async fn live_loopback_h2_response_body_cap_enforced() -> TestResult {
    let fixture = build_loopback_tls_fixture(vec![ALPN_H2.to_vec()])?;
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let server_addr: SocketAddr = listener.local_addr()?;
    let acceptor = TlsAcceptor::from(Arc::clone(&fixture.server_config));

    tokio::spawn(async move {
        if let Ok((tcp, _)) = listener.accept().await
            && let Ok(tls) = acceptor.accept(tcp).await
        {
            let svc = service_fn(|_req: Request<Incoming>| async move {
                let huge = vec![b'X'; 32 * 1024];
                let resp = Response::builder()
                    .status(StatusCode::OK)
                    .body(Full::new(Bytes::from(huge)))
                    .unwrap_or_else(|_| Response::new(Full::new(Bytes::new())));
                Ok::<_, hyper::Error>(resp)
            });
            let _ = http2::Builder::new(TokioExecutor::new())
                .serve_connection(TokioIo::new(tls), svc)
                .await;
        }
    });

    let cfg = H2TransportConfig {
        max_response_body_bytes: 4096,
        ..H2TransportConfig::default()
    };
    let transport = H2Transport::with_root_store(cfg, fixture.root_store)?;
    let err = transport
        .send(H2OutboundRequest {
            method: "GET".to_string(),
            host: "127.0.0.1".to_string(),
            port: server_addr.port(),
            path_and_query: "/oversized".to_string(),
            headers: BTreeMap::new(),
            body: Vec::new(),
            target_addr: server_addr,
        })
        .await;

    assert!(matches!(
        err,
        Err(H2TransportError::ResponseBodyTooLarge { limit_bytes: 4096 })
    ));
    Ok(())
}

#[tokio::test]
async fn live_send_over_negotiated_tls_dispatches_h2_and_h1_cleanly() -> TestResult {
    let fixture = build_loopback_tls_fixture(vec![ALPN_H2.to_vec()])?;
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let server_addr = listener.local_addr()?;
    let acceptor = TlsAcceptor::from(Arc::clone(&fixture.server_config));

    tokio::spawn(async move {
        if let Ok((tcp, _)) = listener.accept().await
            && let Ok(tls) = acceptor.accept(tcp).await
        {
            let svc = service_fn(|req: Request<Incoming>| async move {
                let body = format!("hook-ver:{:?}:{}", req.version(), req.uri().path());
                let resp = Response::builder()
                    .status(StatusCode::OK)
                    .body(Full::new(Bytes::from(body)))
                    .unwrap_or_else(|_| Response::new(Full::new(Bytes::new())));
                Ok::<_, hyper::Error>(resp)
            });
            let _ = http2::Builder::new(TokioExecutor::new())
                .serve_connection(TokioIo::new(tls), svc)
                .await;
        }
    });

    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let mut client_cfg = rustls::ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()?
        .with_root_certificates(fixture.root_store)
        .with_no_client_auth();
    client_cfg.alpn_protocols = vec![ALPN_H2.to_vec(), ALPN_HTTP11.to_vec()];
    let connector = tokio_rustls::TlsConnector::from(Arc::new(client_cfg));
    let tcp = tokio::net::TcpStream::connect(server_addr).await?;
    let sni = rustls::pki_types::ServerName::try_from("127.0.0.1".to_string())?;
    let tls = connector.connect(sni, tcp).await?;

    let req = Request::builder()
        .method("GET")
        .uri("/via-hook")
        .header("Host", server_addr.to_string())
        .header("Connection", "keep-alive")
        .body(Full::new(Bytes::new()))?;

    let (resp, proto) = penta_proxy::send_over_negotiated_tls(
        tls,
        &server_addr.to_string(),
        req,
        &H2TransportConfig::default(),
    )
    .await?;
    assert_eq!(proto, NegotiatedProtocol::Http2);
    assert_eq!(resp.status(), StatusCode::OK);
    let body = resp.into_body().collect().await?.to_bytes();
    assert_eq!(
        String::from_utf8_lossy(&body),
        "hook-ver:HTTP/2.0:/via-hook"
    );
    Ok(())
}

#[tokio::test]
async fn connect_upstream_tls_with_alpn_negotiates_h2_and_force_h1() -> TestResult {
    // 1. Dual-ALPN server advertising ["h2", "http/1.1"]
    let dual_fixture = build_loopback_tls_fixture(vec![ALPN_H2.to_vec(), ALPN_HTTP11.to_vec()])?;
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let addr = listener.local_addr()?;
    let acceptor = TlsAcceptor::from(Arc::clone(&dual_fixture.server_config));
    let server_task = tokio::spawn(async move {
        let mut server_seen = Vec::new();
        for _ in 0..2 {
            let (tcp, _) = listener.accept().await?;
            let tls = acceptor.accept(tcp).await?;
            server_seen.push(tls.get_ref().1.alpn_protocol().map(<[u8]>::to_vec));
        }
        Ok::<Vec<Option<Vec<u8>>>, std::io::Error>(server_seen)
    });

    let tcp_h2 = tokio::net::TcpStream::connect(addr).await?;
    let tls_h2 = connect_upstream_tls_with_alpn_and_roots(
        tcp_h2,
        "127.0.0.1",
        AlpnPolicy::PreferH2WithH1Fallback,
        dual_fixture.root_store.clone(),
    )
    .await?;
    assert_eq!(tls_h2.get_ref().1.alpn_protocol(), Some(ALPN_H2));
    drop(tls_h2);

    let tcp_h1 = tokio::net::TcpStream::connect(addr).await?;
    let tls_h1 = connect_upstream_tls_with_alpn_and_roots(
        tcp_h1,
        "127.0.0.1",
        AlpnPolicy::ForceHttp11,
        dual_fixture.root_store,
    )
    .await?;
    assert_eq!(tls_h1.get_ref().1.alpn_protocol(), Some(ALPN_HTTP11));
    drop(tls_h1);

    let server_seen = server_task.await??;
    assert_eq!(
        server_seen,
        vec![Some(ALPN_H2.to_vec()), Some(ALPN_HTTP11.to_vec())]
    );

    // 2. HTTP/1.1-only server falls back cleanly when PreferH2WithH1Fallback is requested
    let h1_fixture = build_loopback_tls_fixture(vec![ALPN_HTTP11.to_vec()])?;
    let h1_listener = TcpListener::bind("127.0.0.1:0").await?;
    let h1_addr = h1_listener.local_addr()?;
    let h1_acceptor = TlsAcceptor::from(Arc::clone(&h1_fixture.server_config));
    tokio::spawn(async move {
        if let Ok((tcp, _)) = h1_listener.accept().await {
            let _ = h1_acceptor.accept(tcp).await;
        }
    });

    let tcp_fallback = tokio::net::TcpStream::connect(h1_addr).await?;
    let tls_fallback = connect_upstream_tls_with_alpn_and_roots(
        tcp_fallback,
        "127.0.0.1",
        AlpnPolicy::PreferH2WithH1Fallback,
        h1_fixture.root_store,
    )
    .await?;
    assert_eq!(tls_fallback.get_ref().1.alpn_protocol(), Some(ALPN_HTTP11));
    Ok(())
}

#[tokio::test]
async fn h2_mitm_preserves_multi_set_cookie_through_rewrite_and_intercept() -> TestResult {
    let fixture = build_loopback_tls_fixture(vec![ALPN_H2.to_vec()])?;
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let server_addr = listener.local_addr()?;
    let acceptor = TlsAcceptor::from(Arc::clone(&fixture.server_config));
    let (stop_tx, mut stop_rx) = oneshot::channel::<()>();

    tokio::spawn(async move {
        loop {
            tokio::select! {
                _ = &mut stop_rx => break,
                accepted = listener.accept() => {
                    let Ok((tcp, _)) = accepted else { break; };
                    let acceptor = acceptor.clone();
                    tokio::spawn(async move {
                        let Ok(tls) = acceptor.accept(tcp).await else { return; };
                        let svc = service_fn(|_req: Request<Incoming>| async move {
                            let resp = Response::builder()
                                .status(StatusCode::OK)
                                .header("set-cookie", "a=1; Path=/")
                                .header("set-cookie", "b=2; HttpOnly")
                                .header("content-type", "text/plain")
                                .body(Full::new(Bytes::from_static(b"cookies-ok")))
                                .unwrap_or_else(|_| Response::new(Full::new(Bytes::new())));
                            Ok::<_, hyper::Error>(resp)
                        });
                        let _ = http2::Builder::new(TokioExecutor::new())
                            .serve_connection(TokioIo::new(tls), svc)
                            .await;
                    });
                }
            }
        }
    });

    let dir = temp_test_dir("h2-cookies");
    fs::create_dir_all(&dir)?;
    let store = WorkspaceStore::open(dir.join("workspace.sqlite"))?;
    let blobs = BlobStore::open(dir.join("blobs"))?;
    let bus = EventBus::new();
    let policy = ScopePolicy::new(vec![server_addr.to_string()], vec![], true);
    let rewrite = RewriteEngine::new();
    let intercept = InterceptController::new(bus.clone());
    let transport = H2Transport::with_root_store(H2TransportConfig::default(), fixture.root_store)?;

    // Pass 1: forward_mitm_exchange with RewriteEngine::new() preserves both Set-Cookie headers.
    let res = transport
        .forward_mitm_exchange(
            H2OutboundRequest {
                method: "GET".to_string(),
                host: "127.0.0.1".to_string(),
                port: server_addr.port(),
                path_and_query: "/login".to_string(),
                headers: BTreeMap::new(),
                body: Vec::new(),
                target_addr: server_addr,
            },
            &policy,
            &rewrite,
            &intercept,
            &store,
            &blobs,
            &bus,
        )
        .await?;
    assert_eq!(res.response.protocol, NegotiatedProtocol::Http2);
    assert_eq!(
        res.response.headers.get("set-cookie").map(String::as_str),
        Some("a=1; Path=/\nb=2; HttpOnly")
    );

    // Pass 2: response intercept snapshot and Modify also preserve multi-Set-Cookie lines.
    intercept.set_enabled(true);
    intercept.try_set_filter(InterceptFilter {
        intercept_responses: true,
        ..InterceptFilter::default()
    })?;
    let ic_clone = intercept.clone();
    let resolver = tokio::spawn(async move {
        for _ in 0..400 {
            if let Some(item) = ic_clone.list_pending().into_iter().next() {
                if item.phase == InterceptPhase::Request {
                    ic_clone.resolve(item.id, InterceptResolution::Forward);
                    continue;
                }
                let seen_cookie = item.headers.get("set-cookie").cloned();
                let mut hdrs = item.headers;
                hdrs.insert("x-checked".to_string(), "1".to_string());
                ic_clone.resolve(
                    item.id,
                    InterceptResolution::Modify {
                        path: None,
                        status_code: Some(200),
                        headers: hdrs,
                        body_utf8: item.body_utf8,
                    },
                );
                return seen_cookie;
            }
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
        None
    });

    let res2 = transport
        .forward_mitm_exchange(
            H2OutboundRequest {
                method: "GET".to_string(),
                host: "127.0.0.1".to_string(),
                port: server_addr.port(),
                path_and_query: "/login-intercept".to_string(),
                headers: BTreeMap::new(),
                body: Vec::new(),
                target_addr: server_addr,
            },
            &policy,
            &rewrite,
            &intercept,
            &store,
            &blobs,
            &bus,
        )
        .await?;
    assert_eq!(
        resolver.await?.as_deref(),
        Some("a=1; Path=/\nb=2; HttpOnly")
    );
    assert_eq!(
        res2.response.headers.get("set-cookie").map(String::as_str),
        Some("a=1; Path=/\nb=2; HttpOnly")
    );

    // CRLF-injected Set-Cookie must still be dropped cleanly.
    let mut bad_status = 200;
    let mut bad_headers = BTreeMap::from([(
        "set-cookie".to_string(),
        "a=1\r\nX-Injected: evil".to_string(),
    )]);
    let mut bad_body = Vec::new();
    let _ = rewrite.apply_h2_response(
        "GET",
        "127.0.0.1:443",
        "/login",
        &mut bad_status,
        &mut bad_headers,
        &mut bad_body,
    );
    assert!(!bad_headers.contains_key("set-cookie"));

    let _ = stop_tx.send(());
    let _ = fs::remove_dir_all(&dir);
    Ok(())
}

#[tokio::test]
async fn h2_mitm_strips_connection_nominated_hop_by_hop_headers() -> TestResult {
    let fixture = build_loopback_tls_fixture(vec![ALPN_H2.to_vec()])?;
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let server_addr = listener.local_addr()?;
    let acceptor = TlsAcceptor::from(Arc::clone(&fixture.server_config));
    let (stop_tx, mut stop_rx) = oneshot::channel::<()>();

    tokio::spawn(async move {
        loop {
            tokio::select! {
                _ = &mut stop_rx => break,
                accepted = listener.accept() => {
                    let Ok((tcp, _)) = accepted else { break; };
                    let acceptor = acceptor.clone();
                    tokio::spawn(async move {
                        let Ok(tls) = acceptor.accept(tcp).await else { return; };
                        let svc = service_fn(|req: Request<Incoming>| async move {
                            let leaked_custom = req.headers().contains_key("x-custom-hop");
                            let leaked_intercept = req.headers().contains_key("x-intercept-hop");
                            let leaked_conn = req.headers().contains_key("connection");
                            let kept = req
                                .headers()
                                .get("x-keep")
                                .and_then(|v| v.to_str().ok())
                                .unwrap_or("missing");
                            let payload = format!(
                                "custom={leaked_custom};intercept={leaked_intercept};conn={leaked_conn};keep={kept}"
                            );
                            let resp = Response::builder()
                                .status(StatusCode::OK)
                                .body(Full::new(Bytes::from(payload)))
                                .unwrap_or_else(|_| Response::new(Full::new(Bytes::new())));
                            Ok::<_, hyper::Error>(resp)
                        });
                        let _ = http2::Builder::new(TokioExecutor::new())
                            .serve_connection(TokioIo::new(tls), svc)
                            .await;
                    });
                }
            }
        }
    });

    // Direct rewrite.apply_h2_request strips Connection-nominated headers before transport.
    let rewrite = RewriteEngine::new();
    let mut rw_path = "/hop".to_string();
    let mut rw_headers = BTreeMap::from([
        (
            "Connection".to_string(),
            "keep-alive, X-Custom-Hop".to_string(),
        ),
        ("X-Custom-Hop".to_string(), "leak".to_string()),
        ("X-Keep".to_string(), "ok".to_string()),
    ]);
    let mut rw_body = Vec::new();
    let _ = rewrite.apply_h2_request(
        "GET",
        "127.0.0.1:443",
        &mut rw_path,
        &mut rw_headers,
        &mut rw_body,
    );
    assert!(!rw_headers.contains_key("connection"));
    assert!(!rw_headers.contains_key("x-custom-hop"));
    assert_eq!(rw_headers.get("x-keep").map(String::as_str), Some("ok"));

    // End-to-end forward_mitm_exchange with intercept also attempting to inject Connection-nominated header.
    let dir = temp_test_dir("h2-conn-hop");
    fs::create_dir_all(&dir)?;
    let store = WorkspaceStore::open(dir.join("workspace.sqlite"))?;
    let blobs = BlobStore::open(dir.join("blobs"))?;
    let bus = EventBus::new();
    let policy = ScopePolicy::new(vec![server_addr.to_string()], vec![], true);
    let intercept = InterceptController::new(bus.clone());
    intercept.set_enabled(true);
    intercept.try_set_filter(InterceptFilter {
        intercept_responses: false,
        ..InterceptFilter::default()
    })?;

    let ic_clone = intercept.clone();
    let resolver = tokio::spawn(async move {
        for _ in 0..200 {
            if let Some(item) = ic_clone.list_pending().into_iter().next() {
                let mut hdrs = item.headers;
                hdrs.insert("Connection".to_string(), "X-Intercept-Hop".to_string());
                hdrs.insert("X-Intercept-Hop".to_string(), "leak".to_string());
                ic_clone.resolve(
                    item.id,
                    InterceptResolution::Modify {
                        path: Some(item.path),
                        status_code: None,
                        headers: hdrs,
                        body_utf8: item.body_utf8,
                    },
                );
                return true;
            }
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
        false
    });

    let transport = H2Transport::with_root_store(H2TransportConfig::default(), fixture.root_store)?;
    let res = transport
        .forward_mitm_exchange(
            H2OutboundRequest {
                method: "GET".to_string(),
                host: "127.0.0.1".to_string(),
                port: server_addr.port(),
                path_and_query: "/hop-test".to_string(),
                headers: BTreeMap::from([
                    (
                        "Connection".to_string(),
                        "keep-alive, X-Custom-Hop".to_string(),
                    ),
                    ("X-Custom-Hop".to_string(), "leak".to_string()),
                    ("X-Keep".to_string(), "yes".to_string()),
                ]),
                body: Vec::new(),
                target_addr: server_addr,
            },
            &policy,
            &rewrite,
            &intercept,
            &store,
            &blobs,
            &bus,
        )
        .await?;
    assert!(resolver.await?);
    assert_eq!(
        String::from_utf8_lossy(&res.response.body),
        "custom=false;intercept=false;conn=false;keep=yes"
    );

    let _ = stop_tx.send(());
    let _ = fs::remove_dir_all(&dir);
    Ok(())
}

#[tokio::test]
async fn send_over_negotiated_tls_handles_duplicate_headermap_entries_and_status_101() -> TestResult
{
    let fixture = build_loopback_tls_fixture(vec![ALPN_H2.to_vec()])?;
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let server_addr = listener.local_addr()?;
    let acceptor = TlsAcceptor::from(Arc::clone(&fixture.server_config));
    let (stop_tx, mut stop_rx) = oneshot::channel::<()>();

    tokio::spawn(async move {
        loop {
            tokio::select! {
                _ = &mut stop_rx => break,
                accepted = listener.accept() => {
                    let Ok((tcp, _)) = accepted else { break; };
                    let acceptor = acceptor.clone();
                    tokio::spawn(async move {
                        let Ok(tls) = acceptor.accept(tcp).await else { return; };
                        let svc = service_fn(|req: Request<Incoming>| async move {
                            let cookies: Vec<&str> = req
                                .headers()
                                .get_all("cookie")
                                .iter()
                                .filter_map(|v| v.to_str().ok())
                                .collect();
                            let cookie_joined = cookies.join("; ");
                            let leaked_hop = req.headers().contains_key("x-hop-two")
                                || req.headers().contains_key("connection");
                            let payload = format!("cookies={cookie_joined};hop={leaked_hop}");
                            let resp = Response::builder()
                                .status(StatusCode::OK)
                                .body(Full::new(Bytes::from(payload)))
                                .unwrap_or_else(|_| Response::new(Full::new(Bytes::new())));
                            Ok::<_, hyper::Error>(resp)
                        });
                        let _ = http2::Builder::new(TokioExecutor::new())
                            .serve_connection(TokioIo::new(tls), svc)
                            .await;
                    });
                }
            }
        }
    });

    let connect_h2 = |root_store: RootCertStore| async move {
        let tcp = tokio::net::TcpStream::connect(server_addr).await?;
        connect_upstream_tls_with_alpn_and_roots(
            tcp,
            "127.0.0.1",
            AlpnPolicy::PreferH2WithH1Fallback,
            root_store,
        )
        .await
        .map_err(|e| -> Box<dyn std::error::Error + Send + Sync> { e.into() })
    };

    // 1. Conflicting duplicate Content-Length headers in hyper::HeaderMap are rejected.
    let tls = connect_h2(fixture.root_store.clone()).await?;
    let dup_cl_req = Request::builder()
        .method("POST")
        .uri("/dup-cl")
        .header("content-length", "5")
        .header("content-length", "10")
        .body(Full::new(Bytes::from_static(b"hello")))?;
    let cl_err = penta_proxy::send_over_negotiated_tls(
        tls,
        &server_addr.to_string(),
        dup_cl_req,
        &H2TransportConfig::default(),
    )
    .await;
    assert!(matches!(
        cl_err,
        Err(H2TransportError::InvalidHeader { .. })
    ));

    // 2. Conflicting duplicate Host headers in hyper::HeaderMap are rejected.
    let tls = connect_h2(fixture.root_store.clone()).await?;
    let dup_host_req = Request::builder()
        .method("GET")
        .uri("/dup-host")
        .header("host", "a.example:443")
        .header("host", "b.example:443")
        .body(Full::new(Bytes::new()))?;
    let host_err = penta_proxy::send_over_negotiated_tls(
        tls,
        &server_addr.to_string(),
        dup_host_req,
        &H2TransportConfig::default(),
    )
    .await;
    assert!(matches!(
        host_err,
        Err(H2TransportError::InvalidAuthority(_))
    ));

    // 3. Non-UTF-8 / invalid header value bytes in hyper::HeaderMap are rejected.
    let tls = connect_h2(fixture.root_store.clone()).await?;
    let mut bad_bytes_req = Request::builder()
        .method("GET")
        .uri("/bad-bytes")
        .body(Full::new(Bytes::new()))?;
    bad_bytes_req.headers_mut().insert(
        hyper::header::HeaderName::from_static("x-bin"),
        hyper::header::HeaderValue::from_bytes(&[0xff])?,
    );
    let bin_err = penta_proxy::send_over_negotiated_tls(
        tls,
        &server_addr.to_string(),
        bad_bytes_req,
        &H2TransportConfig::default(),
    )
    .await;
    assert!(matches!(
        bin_err,
        Err(H2TransportError::InvalidHeader { .. })
    ));

    // 4. Multiple Cookie headers merge with "; " and multiple Connection headers union nominated tokens.
    let tls = connect_h2(fixture.root_store.clone()).await?;
    let multi_req = Request::builder()
        .method("GET")
        .uri("/multi")
        .header("cookie", "sid=abc")
        .header("cookie", "theme=dark")
        .header("connection", "keep-alive")
        .header("connection", "X-Hop-Two")
        .header("x-hop-two", "dropme")
        .body(Full::new(Bytes::new()))?;
    let (resp, proto) = penta_proxy::send_over_negotiated_tls(
        tls,
        &server_addr.to_string(),
        multi_req,
        &H2TransportConfig::default(),
    )
    .await?;
    assert_eq!(proto, NegotiatedProtocol::Http2);
    assert_eq!(resp.status(), StatusCode::OK);
    let body = resp.into_body().collect().await?.to_bytes();
    assert_eq!(
        String::from_utf8_lossy(&body),
        "cookies=sid=abc; theme=dark;hop=false"
    );

    // 5. Status 101 is invalid on HTTP/2 and rejected by send_over_negotiated_tls.
    assert!(!is_valid_h2_status(101));
    assert!(is_valid_h2_status(200));

    let raw_listener = TcpListener::bind("127.0.0.1:0").await?;
    let raw_addr = raw_listener.local_addr()?;
    let raw_acceptor = TlsAcceptor::from(Arc::clone(&fixture.server_config));
    tokio::spawn(async move {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        if let Ok((tcp, _)) = raw_listener.accept().await
            && let Ok(mut tls) = raw_acceptor.accept(tcp).await
        {
            // Send server SETTINGS frame (empty)
            let _ = tls.write_all(&[0, 0, 0, 0x04, 0x00, 0, 0, 0, 0]).await;
            let _ = tls.flush().await;
            // Read 24-byte client preface
            let mut preface = [0u8; 24];
            if tls.read_exact(&mut preface).await.is_err() {
                return;
            }
            // Read frames until we receive the client's HEADERS frame (type 0x01) on stream 1
            loop {
                let mut hdr = [0u8; 9];
                if tls.read_exact(&mut hdr).await.is_err() {
                    return;
                }
                let len = ((hdr[0] as usize) << 16) | ((hdr[1] as usize) << 8) | (hdr[2] as usize);
                let frame_type = hdr[3];
                let flags = hdr[4];
                let mut payload = vec![0u8; len];
                if len > 0 && tls.read_exact(&mut payload).await.is_err() {
                    return;
                }
                if frame_type == 0x04 && (flags & 0x01) == 0 {
                    // ACK client's SETTINGS frame
                    let _ = tls.write_all(&[0, 0, 0, 0x04, 0x01, 0, 0, 0, 0]).await;
                    let _ = tls.flush().await;
                }
                if frame_type == 0x01 {
                    break;
                }
            }
            // Send HEADERS frame on stream 1 with END_STREAM|END_HEADERS and HPACK `:status: 101`
            let mut frame = vec![0, 0, 5, 0x01, 0x05, 0, 0, 0, 1];
            frame.extend_from_slice(&[0x08, 0x03, b'1', b'0', b'1']);
            let _ = tls.write_all(&frame).await;
            let _ = tls.flush().await;
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    });

    let raw_tcp = tokio::net::TcpStream::connect(raw_addr).await?;
    let raw_tls = connect_upstream_tls_with_alpn_and_roots(
        raw_tcp,
        "127.0.0.1",
        AlpnPolicy::PreferH2WithH1Fallback,
        fixture.root_store,
    )
    .await?;
    let req_101 = Request::builder()
        .method("GET")
        .uri("/upgrade-101")
        .body(Full::new(Bytes::new()))?;
    let err_101 = penta_proxy::send_over_negotiated_tls(
        raw_tls,
        &raw_addr.to_string(),
        req_101,
        &H2TransportConfig::default(),
    )
    .await;
    assert!(
        matches!(
            err_101,
            Err(H2TransportError::InvalidStatus(101)) | Err(H2TransportError::Http(_))
        ),
        "expected HTTP/2 :status 101 rejection, got {err_101:?}"
    );

    let _ = stop_tx.send(());
    Ok(())
}

#[tokio::test]
async fn forward_mitm_exchange_updates_content_length_on_intercept_body_modify() -> TestResult {
    let fixture = build_loopback_tls_fixture(vec![ALPN_H2.to_vec()])?;
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let server_addr = listener.local_addr()?;
    let acceptor = TlsAcceptor::from(Arc::clone(&fixture.server_config));
    let (stop_tx, mut stop_rx) = oneshot::channel::<()>();

    tokio::spawn(async move {
        loop {
            tokio::select! {
                _ = &mut stop_rx => break,
                accepted = listener.accept() => {
                    let Ok((tcp, _)) = accepted else { break; };
                    let acceptor = acceptor.clone();
                    tokio::spawn(async move {
                        let Ok(tls) = acceptor.accept(tcp).await else { return; };
                        let svc = service_fn(|req: Request<Incoming>| async move {
                            let cl = req
                                .headers()
                                .get("content-length")
                                .and_then(|v| v.to_str().ok())
                                .unwrap_or("none")
                                .to_string();
                            let body = req
                                .into_body()
                                .collect()
                                .await
                                .map(|c| String::from_utf8_lossy(&c.to_bytes()).into_owned())
                                .unwrap_or_default();
                            let payload = format!("cl={cl};body={body}");
                            let resp = Response::builder()
                                .status(StatusCode::OK)
                                .header("content-length", payload.len().to_string())
                                .body(Full::new(Bytes::from(payload)))
                                .unwrap_or_else(|_| Response::new(Full::new(Bytes::new())));
                            Ok::<_, hyper::Error>(resp)
                        });
                        let _ = http2::Builder::new(TokioExecutor::new())
                            .serve_connection(TokioIo::new(tls), svc)
                            .await;
                    });
                }
            }
        }
    });

    let dir = temp_test_dir("h2-cl-sync");
    fs::create_dir_all(&dir)?;
    let store = WorkspaceStore::open(dir.join("workspace.sqlite"))?;
    let blobs = BlobStore::open(dir.join("blobs"))?;
    let bus = EventBus::new();
    let policy = ScopePolicy::new(vec![server_addr.to_string()], vec![], true);
    let rewrite = RewriteEngine::new();
    let intercept = InterceptController::new(bus.clone());
    intercept.set_enabled(true);
    intercept.try_set_filter(InterceptFilter {
        intercept_responses: true,
        ..InterceptFilter::default()
    })?;

    let ic_clone = intercept.clone();
    let resolver = tokio::spawn(async move {
        let mut resolved = 0usize;
        for _ in 0..400 {
            if let Some(item) = ic_clone.list_pending().into_iter().next() {
                match item.phase {
                    InterceptPhase::Request => {
                        ic_clone.resolve(
                            item.id,
                            InterceptResolution::Modify {
                                path: Some(item.path),
                                status_code: None,
                                headers: item.headers,
                                body_utf8: "hello-modified-body".to_string(),
                            },
                        );
                    }
                    InterceptPhase::Response => {
                        ic_clone.resolve(
                            item.id,
                            InterceptResolution::Modify {
                                path: None,
                                status_code: Some(200),
                                headers: item.headers,
                                body_utf8: format!("{}|resp-mod", item.body_utf8),
                            },
                        );
                    }
                }
                resolved += 1;
                if resolved == 2 {
                    return true;
                }
            }
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
        false
    });

    let transport = H2Transport::with_root_store(H2TransportConfig::default(), fixture.root_store)?;
    let res = transport
        .forward_mitm_exchange(
            H2OutboundRequest {
                method: "POST".to_string(),
                host: "127.0.0.1".to_string(),
                port: server_addr.port(),
                path_and_query: "/cl-sync".to_string(),
                headers: BTreeMap::from([("Content-Length".to_string(), "5".to_string())]),
                body: b"hello".to_vec(),
                target_addr: server_addr,
            },
            &policy,
            &rewrite,
            &intercept,
            &store,
            &blobs,
            &bus,
        )
        .await?;

    assert!(resolver.await?);
    let expected_body = "cl=19;body=hello-modified-body|resp-mod";
    assert_eq!(String::from_utf8_lossy(&res.response.body), expected_body);
    assert_eq!(
        res.response
            .headers
            .get("content-length")
            .map(String::as_str),
        Some(expected_body.len().to_string().as_str())
    );

    let _ = stop_tx.send(());
    let _ = fs::remove_dir_all(&dir);
    Ok(())
}
