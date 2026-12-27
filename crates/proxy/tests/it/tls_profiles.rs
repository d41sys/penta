//! Unit and live loopback wire-inspection tests for selectable browser TLS profiles (`caido#523`),
//! JA3/JA4 self-inspection, `SessionClientProfile` composition, certificate verification, and
//! `PinnedResolver` / `ScopePolicy` SSRF enforcement.

use std::collections::{BTreeMap, HashSet};
use std::io::Cursor;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};

use policy::{ActionRisk, AssessmentIdentity, DnsPinError, PinnedResolver, ScopePolicy};
use proxy::{
    BrowserTlsProfile, MAX_CLIENT_HELLO_BYTES, PinnedTlsConnector, SessionClientProfile,
    TlsCipherSuite, TlsProfileError, TlsProfileSpec, TlsProtocolVersion, capture_wire_client_hello,
    inspect_client_hello_bytes, inspect_profile_client_hello, parse_client_hello, parse_set_cookie,
};
use rcgen::{
    BasicConstraints, CertificateParams, DistinguishedName, DnType, ExtendedKeyUsagePurpose, IsCa,
    KeyPair, KeyUsagePurpose,
};
use rustls::ServerConfig;
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};
use tokio::net::{TcpListener, TcpStream};
use tokio_rustls::TlsAcceptor;

/// Minimal stream wrapper that replays already-sniffed ClientHello bytes back into
/// `tokio_rustls::TlsAcceptor` so a real loopback TLS 1.3 handshake completes on the
/// exact bytes observed on the wire.
struct PrefixedStream {
    prefix: Cursor<Vec<u8>>,
    inner: TcpStream,
}

impl PrefixedStream {
    fn new(prefix: Vec<u8>, inner: TcpStream) -> Self {
        Self {
            prefix: Cursor::new(prefix),
            inner,
        }
    }
}

impl AsyncRead for PrefixedStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        let pos = usize::try_from(self.prefix.position()).unwrap_or(usize::MAX);
        let remaining = self.prefix.get_ref().len().saturating_sub(pos);
        if remaining > 0 {
            let take = remaining.min(buf.remaining());
            if let Some(slice) = self.prefix.get_ref().get(pos..pos + take) {
                buf.put_slice(slice);
                self.prefix.set_position((pos + take) as u64);
                return Poll::Ready(Ok(()));
            }
        }
        Pin::new(&mut self.inner).poll_read(cx, buf)
    }
}

impl AsyncWrite for PrefixedStream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        Pin::new(&mut self.inner).poll_write(cx, buf)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.inner).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

/// Build an ephemeral root CA + leaf cert valid for `127.0.0.1` and `localhost`, returning
/// `(ca_der, ServerConfig)` with ALPN `["h2", "http/1.1"]`.
fn build_loopback_tls_server_config()
-> Result<(CertificateDer<'static>, Arc<ServerConfig>), Box<dyn std::error::Error>> {
    let mut ca_params = CertificateParams::default();
    ca_params.is_ca = IsCa::Ca(BasicConstraints::Constrained(0));
    ca_params.key_usages = vec![KeyUsagePurpose::KeyCertSign, KeyUsagePurpose::CrlSign];
    let mut ca_dn = DistinguishedName::new();
    ca_dn.push(DnType::CommonName, "Penta TLS Profile Test CA");
    ca_params.distinguished_name = ca_dn;

    let ca_key = KeyPair::generate()?;
    let ca_cert = ca_params.self_signed(&ca_key)?;
    let ca_der = CertificateDer::from(ca_cert.der().to_vec());

    let mut leaf_params =
        CertificateParams::new(vec!["127.0.0.1".to_string(), "localhost".to_string()])?;
    leaf_params.is_ca = IsCa::NoCa;
    leaf_params.key_usages = vec![KeyUsagePurpose::DigitalSignature];
    leaf_params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ServerAuth];
    let leaf_key = KeyPair::generate()?;
    let leaf_cert = leaf_params.signed_by(&leaf_key, &ca_cert, &ca_key)?;

    let cert_chain = vec![
        CertificateDer::from(leaf_cert.der().to_vec()),
        ca_der.clone(),
    ];
    let private_key = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(leaf_key.serialize_der()));
    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let mut server_cfg = ServerConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()?
        .with_no_client_auth()
        .with_single_cert(cert_chain, private_key)?;
    server_cfg.alpn_protocols = vec![b"h2".to_vec(), b"http/1.1".to_vec()];

    Ok((ca_der, Arc::new(server_cfg)))
}

#[test]
fn serde_round_trip_and_distinct_preset_metadata() -> Result<(), Box<dyn std::error::Error>> {
    let expected_names = [
        (BrowserTlsProfile::Default, "\"default\""),
        (BrowserTlsProfile::ChromeLatest, "\"chrome_latest\""),
        (BrowserTlsProfile::FirefoxLatest, "\"firefox_latest\""),
        (BrowserTlsProfile::SafariLatest, "\"safari_latest\""),
    ];

    let mut cipher_orders = HashSet::new();
    let mut user_agents = HashSet::new();

    for (profile, expected_json) in expected_names {
        let json = serde_json::to_string(&profile)?;
        assert_eq!(json, expected_json);
        let decoded: BrowserTlsProfile = serde_json::from_str(&json)?;
        assert_eq!(decoded, profile);

        let spec = profile.spec();
        spec.validate()?;
        let spec_json = serde_json::to_string(&spec)?;
        let spec_decoded: TlsProfileSpec = serde_json::from_str(&spec_json)?;
        assert_eq!(spec_decoded, spec);

        cipher_orders.insert(spec.cipher_suites.clone());
        user_agents.insert(spec.user_agent.clone());
    }

    assert_eq!(
        cipher_orders.len(),
        4,
        "all 4 presets must have distinct cipher suite orderings"
    );
    assert_eq!(
        user_agents.len(),
        4,
        "all 4 presets must have distinct User-Agent strings"
    );

    // Verify ALPN and browser-specific header characteristics
    assert_eq!(
        BrowserTlsProfile::Default.spec().alpn_protocols,
        vec!["http/1.1".to_string()]
    );
    for browser in [
        BrowserTlsProfile::ChromeLatest,
        BrowserTlsProfile::FirefoxLatest,
        BrowserTlsProfile::SafariLatest,
    ] {
        assert_eq!(
            browser.spec().alpn_protocols,
            vec!["h2".to_string(), "http/1.1".to_string()]
        );
    }

    let chrome_hdrs = BrowserTlsProfile::ChromeLatest.default_headers();
    assert!(chrome_hdrs.contains_key("Sec-CH-UA"));
    assert!(chrome_hdrs.contains_key("Sec-CH-UA-Platform"));
    assert!(
        !BrowserTlsProfile::FirefoxLatest
            .default_headers()
            .contains_key("Sec-CH-UA")
    );
    assert!(
        !BrowserTlsProfile::SafariLatest
            .default_headers()
            .contains_key("Sec-CH-UA")
    );
    assert!(
        !BrowserTlsProfile::Default
            .default_headers()
            .contains_key("Sec-CH-UA")
    );

    // Boundary validation rejects empty/malformed profile fields
    let empty_ciphers = BrowserTlsProfile::ChromeLatest
        .spec()
        .with_cipher_suites(Vec::new());
    assert!(matches!(
        empty_ciphers.build_client_config(&[]),
        Err(TlsProfileError::InvalidProfile(_))
    ));

    let empty_versions = BrowserTlsProfile::ChromeLatest
        .spec()
        .with_tls_versions(Vec::new());
    assert!(matches!(
        empty_versions.build_client_config(&[]),
        Err(TlsProfileError::InvalidProfile(_))
    ));

    let bad_alpn = BrowserTlsProfile::ChromeLatest
        .spec()
        .with_alpn_protocols(vec!["h2\r\n".to_string()]);
    assert!(matches!(
        bad_alpn.build_client_config(&[]),
        Err(TlsProfileError::InvalidProfile(_))
    ));

    Ok(())
}

#[tokio::test]
async fn deterministic_ja3_and_ja4_wire_inspection_differs_per_profile()
-> Result<(), Box<dyn std::error::Error>> {
    let mut ja3_set = HashSet::new();
    let mut ja4_set = HashSet::new();

    for profile in BrowserTlsProfile::all() {
        let report_a = inspect_profile_client_hello(profile, "app.example.com").await?;
        let report_b = inspect_profile_client_hello(profile, "app.example.com").await?;

        // rustls 0.23 randomizes ClientHello TLS extension order per handshake (matching Chrome
        // 110+ anti-fingerprinting behavior), so JA4 (which sorts extensions) and all ordered
        // cipher/ALPN/group fields MUST be 100% invariant across handshakes while JA3 reflects
        // the exact wire extension order for each captured record.
        assert_eq!(report_a.profile, Some(profile));
        assert_eq!(report_a.ja4, report_b.ja4);
        assert_eq!(report_a.ja4_raw, report_b.ja4_raw);
        assert_eq!(report_a.cipher_suites, report_b.cipher_suites);
        assert_eq!(report_a.cipher_suite_names, report_b.cipher_suite_names);
        assert_eq!(report_a.supported_groups, report_b.supported_groups);
        assert_eq!(report_a.alpn_protocols, report_b.alpn_protocols);
        assert_eq!(report_a.sni.as_deref(), Some("app.example.com"));
        assert_eq!(report_a.sni, report_b.sni);
        assert_eq!(report_a.tls_version, "TLS 1.3");
        assert_eq!(report_a.ja3_md5.len(), 32);
        assert_eq!(report_a.ja4.len(), 36);
        assert_eq!(report_a.alpn_protocols, profile.spec().alpn_protocols);

        let mut exts_a = report_a.extensions.clone();
        let mut exts_b = report_b.extensions.clone();
        exts_a.sort_unstable();
        exts_b.sort_unstable();
        assert_eq!(exts_a, exts_b);

        // Verify the exact configured cipher suite wire IDs appear in the ClientHello in order
        let expected_ids: Vec<u16> = profile
            .spec()
            .cipher_suites
            .iter()
            .map(|c| c.wire_id())
            .collect();
        assert!(
            report_a.cipher_suites.len() >= expected_ids.len(),
            "ClientHello must include all configured suites"
        );
        assert_eq!(
            &report_a.cipher_suites[..expected_ids.len()],
            expected_ids.as_slice(),
            "ClientHello cipher preference order must match {profile:?}"
        );

        if profile == BrowserTlsProfile::Default {
            assert!(
                report_a.ja4.starts_with("t13d") && report_a.ja4[8..10] == *"h1",
                "expected Default JA4 to encode TLS 1.3 + domain SNI + h1 ALPN, got {}",
                report_a.ja4
            );
        } else {
            assert!(
                report_a.ja4.starts_with("t13d") && report_a.ja4[8..10] == *"h2",
                "expected {profile:?} JA4 to encode TLS 1.3 + domain SNI + h2 ALPN, got {}",
                report_a.ja4
            );
        }

        ja3_set.insert(report_a.ja3_md5);
        ja4_set.insert(report_a.ja4);
    }

    assert_eq!(
        ja3_set.len(),
        4,
        "all 4 presets must yield distinct JA3 MD5 digests"
    );
    assert_eq!(
        ja4_set.len(),
        4,
        "all 4 presets must yield distinct JA4 fingerprints"
    );
    Ok(())
}

#[tokio::test]
async fn malformed_client_hello_inputs_return_typed_errors_with_zero_panics()
-> Result<(), Box<dyn std::error::Error>> {
    // Capture a valid ClientHello from ChromeLatest so we can fuzz-truncate every prefix
    let (client_io, mut server_io) = tokio::io::duplex(MAX_CLIENT_HELLO_BYTES);
    let cfg = BrowserTlsProfile::ChromeLatest.build_client_config(&[])?;
    let connector = tokio_rustls::TlsConnector::from(Arc::new(cfg));
    let sni = rustls::pki_types::ServerName::try_from("fuzz.example.com".to_string())?;
    let task = tokio::spawn(async move {
        let _ = connector.connect(sni, client_io).await;
    });
    let valid_hello = capture_wire_client_hello(&mut server_io).await?;
    drop(server_io);
    let _ = task.await;

    // Sanity check: full record parses cleanly
    assert!(parse_client_hello(&valid_hello).is_ok());

    // Every single strict truncation prefix must return MalformedClientHello without panicking
    for cut in 0..valid_hello.len() {
        let res = parse_client_hello(&valid_hello[..cut]);
        assert!(
            matches!(res, Err(TlsProfileError::MalformedClientHello(_))),
            "expected MalformedClientHello for truncation at byte {cut}"
        );
    }

    // Oversized input (> MAX_CLIENT_HELLO_BYTES) rejected immediately
    let oversized = vec![0x16u8; MAX_CLIENT_HELLO_BYTES + 1];
    assert!(matches!(
        parse_client_hello(&oversized),
        Err(TlsProfileError::MalformedClientHello(_))
    ));

    // Wrong record content type (0x17 ApplicationData)
    let mut wrong_record = valid_hello.clone();
    wrong_record[0] = 0x17;
    assert!(matches!(
        parse_client_hello(&wrong_record),
        Err(TlsProfileError::MalformedClientHello(_))
    ));

    // Wrong handshake type (0x02 ServerHello)
    let mut wrong_hs = valid_hello.clone();
    wrong_hs[5] = 0x02;
    assert!(matches!(
        parse_client_hello(&wrong_hs),
        Err(TlsProfileError::MalformedClientHello(_))
    ));

    // Oversized session_id length (> 32)
    let mut bad_sid = vec![
        0x16, 0x03, 0x01, 0x00, 0x45, // TLS record header (69 bytes payload)
        0x01, 0x00, 0x00, 0x41, // Handshake ClientHello (65 bytes body)
        0x03, 0x03, // legacy version
    ];
    bad_sid.extend_from_slice(&[0u8; 32]); // random
    bad_sid.push(33); // invalid session_id_len > 32
    bad_sid.extend_from_slice(&[0u8; 33]);
    assert!(matches!(
        parse_client_hello(&bad_sid),
        Err(TlsProfileError::MalformedClientHello(_))
    ));

    // Zero-length cipher suites list
    let mut zero_ciphers = vec![
        0x16, 0x03, 0x01, 0x00, 0x2a, // TLS record header
        0x01, 0x00, 0x00, 0x26, // Handshake ClientHello
        0x03, 0x03, // legacy version
    ];
    zero_ciphers.extend_from_slice(&[0u8; 32]); // random
    zero_ciphers.push(0); // session_id_len = 0
    zero_ciphers.extend_from_slice(&[0x00, 0x00]); // cipher_suites_len = 0
    zero_ciphers.extend_from_slice(&[0x01, 0x00]); // compression
    assert!(matches!(
        parse_client_hello(&zero_ciphers),
        Err(TlsProfileError::MalformedClientHello(_))
    ));

    // Odd cipher suite length (3 bytes)
    let mut odd_ciphers = vec![
        0x16, 0x03, 0x01, 0x00, 0x2d, // TLS record header
        0x01, 0x00, 0x00, 0x29, // Handshake ClientHello
        0x03, 0x03,
    ];
    odd_ciphers.extend_from_slice(&[0u8; 32]);
    odd_ciphers.push(0);
    odd_ciphers.extend_from_slice(&[0x00, 0x03, 0x13, 0x01, 0xff]);
    odd_ciphers.extend_from_slice(&[0x01, 0x00]);
    assert!(matches!(
        parse_client_hello(&odd_ciphers),
        Err(TlsProfileError::MalformedClientHello(_))
    ));

    Ok(())
}

#[test]
fn session_client_profile_composes_browser_tls_assessment_identity_and_cookies()
-> Result<(), Box<dyn std::error::Error>> {
    let identity = AssessmentIdentity {
        enabled: true,
        engagement_ref: "ENG-2026-TLS".to_string(),
        allowed_origins: vec!["https://api.lab.local:443".to_string()],
    };
    let profile = SessionClientProfile::new(BrowserTlsProfile::ChromeLatest)
        .with_identity_rules(vec![identity])
        .with_header("X-Session-Tag", "red-team-1")?;

    // Round-trip serde persistence for SessionClientProfile
    let serialized = serde_json::to_string(&profile)?;
    let deserialized: SessionClientProfile = serde_json::from_str(&serialized)?;
    assert_eq!(deserialized, profile);

    let cookie = parse_set_cookie(
        "api.lab.local",
        "sid=tok-123; Path=/api; Secure; HttpOnly",
        1000,
    )
    .ok_or("failed to parse valid Set-Cookie")?;

    // 1. Origin WITHOUT AssessmentIdentity match keeps Chrome UA + Sec-CH-UA hints
    let third_party = profile.resolve_headers_for_url(
        "https://cdn.other.example/app.js",
        &BTreeMap::new(),
        std::slice::from_ref(&cookie),
    )?;
    assert_eq!(
        third_party.get("User-Agent").map(String::as_str),
        Some(BrowserTlsProfile::ChromeLatest.spec().user_agent.as_str())
    );
    assert!(third_party.contains_key("Sec-CH-UA"));
    assert_eq!(
        third_party.get("X-Session-Tag").map(String::as_str),
        Some("red-team-1")
    );
    assert!(!third_party.contains_key("Cookie"));

    // 2. Origin WITH AssessmentIdentity match overrides UA cleanly, clears Sec-CH-UA*, and attaches scoped cookie
    let mut base = BTreeMap::new();
    base.insert("Cookie".to_string(), "pref=dark".to_string());
    let scoped = profile.resolve_headers_for_url(
        "https://api.lab.local/api/profile",
        &base,
        std::slice::from_ref(&cookie),
    )?;
    assert_eq!(
        scoped.get("User-Agent").map(String::as_str),
        Some("Penta-Assessment/1.0 (engagement=ENG-2026-TLS)")
    );
    assert!(!scoped.contains_key("Sec-CH-UA"));
    assert!(!scoped.contains_key("Sec-CH-UA-Mobile"));
    assert!(!scoped.contains_key("Sec-CH-UA-Platform"));
    assert_eq!(
        scoped.get("Cookie").map(String::as_str),
        Some("pref=dark; sid=tok-123")
    );

    // 3. Rejects CRLF injection in session header
    assert!(
        SessionClientProfile::new(BrowserTlsProfile::FirefoxLatest)
            .with_header("X-Bad", "val\r\nX-Injected: 1")
            .is_err()
    );

    Ok(())
}

#[tokio::test]
async fn live_loopback_tls_handshake_matches_profile_wire_client_hello_and_enforces_cert_and_ssrf()
-> Result<(), Box<dyn std::error::Error>> {
    let (ca_der, server_cfg) = build_loopback_tls_server_config()?;
    let resolver = PinnedResolver::from_system()?;

    for profile in BrowserTlsProfile::all() {
        let listener = TcpListener::bind("127.0.0.1:0").await?;
        let port = listener.local_addr()?.port();
        let acceptor = TlsAcceptor::from(Arc::clone(&server_cfg));

        let server_handle = tokio::spawn(async move {
            let (mut tcp, _peer) = listener.accept().await.map_err(|e| e.to_string())?;
            let raw_client_hello = capture_wire_client_hello(&mut tcp)
                .await
                .map_err(|e| e.to_string())?;
            let prefixed = PrefixedStream::new(raw_client_hello.clone(), tcp);
            let mut tls_stream = acceptor
                .accept(prefixed)
                .await
                .map_err(|e| format!("server TLS accept failed: {e}"))?;

            let mut req_buf = [0u8; 4];
            tls_stream
                .read_exact(&mut req_buf)
                .await
                .map_err(|e| e.to_string())?;
            if &req_buf != b"ping" {
                return Err(format!("unexpected payload: {req_buf:?}"));
            }
            tls_stream
                .write_all(b"pong")
                .await
                .map_err(|e| e.to_string())?;
            tls_stream.shutdown().await.map_err(|e| e.to_string())?;
            Ok::<Vec<u8>, String>(raw_client_hello)
        });

        let lab_policy = ScopePolicy::new(vec![format!("127.0.0.1:{port}")], vec![], true);
        let connector =
            profile.build_pinned_connector(resolver.clone(), std::slice::from_ref(&ca_der))?;
        let mut conn = connector
            .connect(
                &lab_policy,
                &proxy::Upstream::direct(),
                "127.0.0.1",
                port,
                ActionRisk::Passive,
            )
            .await?;

        assert_eq!(conn.profile, profile);
        assert_eq!(conn.negotiated_version, Some(TlsProtocolVersion::Tls13));
        let expected_alpn = if profile == BrowserTlsProfile::Default {
            "http/1.1"
        } else {
            "h2"
        };
        assert_eq!(conn.negotiated_alpn.as_deref(), Some(expected_alpn));

        conn.stream.write_all(b"ping").await?;
        let mut resp = [0u8; 4];
        conn.stream.read_exact(&mut resp).await?;
        assert_eq!(&resp, b"pong");
        drop(conn);

        let sniffed_bytes = server_handle
            .await
            .map_err(|e| format!("server task join failed: {e}"))?
            .map_err(|e| format!("server handshake failed: {e}"))?;

        let wire_report = inspect_client_hello_bytes(&sniffed_bytes, Some(profile))?;
        // Re-inspecting the exact captured wire bytes is 100% deterministic for BOTH JA3 and JA4
        let wire_report_again = inspect_client_hello_bytes(&sniffed_bytes, Some(profile))?;
        assert_eq!(wire_report, wire_report_again);

        let expected_report = inspect_profile_client_hello(profile, "127.0.0.1").await?;
        assert_eq!(wire_report.ja4, expected_report.ja4);
        assert_eq!(wire_report.ja4_raw, expected_report.ja4_raw);
        assert_eq!(wire_report.cipher_suites, expected_report.cipher_suites);
        assert_eq!(wire_report.alpn_protocols, profile.spec().alpn_protocols);
        assert_eq!(
            wire_report.supported_groups,
            expected_report.supported_groups
        );
        let mut wire_exts = wire_report.extensions.clone();
        let mut expected_exts = expected_report.extensions.clone();
        wire_exts.sort_unstable();
        expected_exts.sort_unstable();
        assert_eq!(wire_exts, expected_exts);

        let expected_suites: Vec<u16> = profile
            .spec()
            .cipher_suites
            .into_iter()
            .map(TlsCipherSuite::wire_id)
            .collect();
        assert_eq!(
            &wire_report.cipher_suites[..expected_suites.len()],
            expected_suites.as_slice()
        );
    }

    // Certificate verification MUST remain strictly enabled: connecting without the test CA in
    // `extra_roots` must fail the TLS handshake.
    {
        let listener = TcpListener::bind("127.0.0.1:0").await?;
        let port = listener.local_addr()?.port();
        let acceptor = TlsAcceptor::from(Arc::clone(&server_cfg));
        let server_task = tokio::spawn(async move {
            if let Ok((tcp, _)) = listener.accept().await {
                let _ = acceptor.accept(tcp).await;
            }
        });
        let lab_policy = ScopePolicy::new(vec![format!("127.0.0.1:{port}")], vec![], true);
        let default_roots_connector =
            PinnedTlsConnector::new(BrowserTlsProfile::ChromeLatest, resolver.clone())?;
        let res = default_roots_connector
            .connect(
                &lab_policy,
                &proxy::Upstream::direct(),
                "127.0.0.1",
                port,
                ActionRisk::Passive,
            )
            .await;
        assert!(
            matches!(res, Err(TlsProfileError::Io(_))),
            "untrusted self-signed cert must be rejected by full TLS verification"
        );
        let _ = server_task.await;
    }

    // SSRF & ScopePolicy hard-block verification across every BrowserTlsProfile
    let adversarial_policy = ScopePolicy::new(
        vec![
            "169.254.169.254:443".to_string(),
            "10.0.0.1:443".to_string(),
            "127.0.0.1:8443".to_string(),
        ],
        vec![],
        false, // loopback disabled
    );

    for profile in BrowserTlsProfile::all() {
        let connector = PinnedTlsConnector::new(profile, resolver.clone())?;

        // Cloud metadata IP hard-blocked even if allowlisted
        let meta_res = connector
            .connect(
                &adversarial_policy,
                &proxy::Upstream::direct(),
                "169.254.169.254",
                443,
                ActionRisk::Passive,
            )
            .await;
        assert!(
            matches!(
                meta_res,
                Err(TlsProfileError::DnsPin(DnsPinError::ForbiddenIp { .. }))
            ),
            "{profile:?} must block 169.254.169.254 metadata IP via PinnedResolver"
        );

        // RFC 1918 private IP hard-blocked even if allowlisted
        let rfc1918_res = connector
            .connect(
                &adversarial_policy,
                &proxy::Upstream::direct(),
                "10.0.0.1",
                443,
                ActionRisk::Passive,
            )
            .await;
        assert!(
            matches!(
                rfc1918_res,
                Err(TlsProfileError::DnsPin(DnsPinError::ForbiddenIp { .. }))
            ),
            "{profile:?} must block RFC 1918 IP via PinnedResolver"
        );

        // Loopback hard-blocked when allow_loopback_lab = false
        let loopback_res = connector
            .connect(
                &adversarial_policy,
                &proxy::Upstream::direct(),
                "127.0.0.1",
                8443,
                ActionRisk::Passive,
            )
            .await;
        assert!(
            matches!(
                loopback_res,
                Err(TlsProfileError::DnsPin(DnsPinError::ForbiddenIp { .. }))
            ),
            "{profile:?} must block loopback when allow_loopback_lab is false"
        );

        // Out-of-scope host denied fail-closed before DNS/dial
        let oos_res = connector
            .connect(
                &adversarial_policy,
                &proxy::Upstream::direct(),
                "out-of-scope.example",
                443,
                ActionRisk::Passive,
            )
            .await;
        assert!(
            matches!(oos_res, Err(TlsProfileError::PolicyDenied { .. })),
            "{profile:?} must deny out-of-scope host via ScopePolicy"
        );

        // Intrusive action requiring operator approval fails closed
        let intrusive_res = connector
            .connect(
                &adversarial_policy,
                &proxy::Upstream::direct(),
                "127.0.0.1",
                8443,
                ActionRisk::Intrusive,
            )
            .await;
        assert!(
            matches!(intrusive_res, Err(TlsProfileError::PolicyDenied { .. })),
            "{profile:?} must fail closed on RequireApproval risk"
        );
    }

    Ok(())
}
