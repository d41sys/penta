//! Unit and live loopback wire-inspection tests for selectable browser TLS profiles (`caido#523`),
//! JA3/JA4 self-inspection, `SessionClientProfile` composition, certificate verification, and
//! `PinnedResolver` / `ScopePolicy` SSRF enforcement.

use std::io::Cursor;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};

use policy::{ActionRisk, DnsPinError, PinnedResolver, ScopePolicy};
use proxy::{
    BrowserTlsProfile, PinnedTlsConnector, TlsCipherSuite, TlsProfileError, TlsProtocolVersion,
    capture_wire_client_hello, inspect_client_hello_bytes, inspect_profile_client_hello,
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
