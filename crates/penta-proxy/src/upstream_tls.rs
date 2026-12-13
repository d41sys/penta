//! Upstream TLS for the proxy, Repeater, raw HTTP tools and the WebSocket workbench.
//!
//! Like Burp, Penta talks to targets whose certificates fail verification (self-signed,
//! internal CA, wrong name, expired) and records why the certificate was not trusted. Strict
//! checking against the Mozilla roots is opt-in through [`set_verify_upstream_tls`].

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, OnceLock};

use penta_core::{Actor, EventBus, EventKind, TrafficAnnotationRecord, WorkspaceStore};
use rustls::client::WebPkiServerVerifier;
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use rustls::{DigitallySignedStruct, SignatureScheme};
use tokio::net::TcpStream;
use tokio_rustls::TlsConnector;
use tokio_rustls::client::TlsStream;

use crate::ca::UpstreamTlsConfig;

/// Tag put on History items whose upstream certificate failed verification.
pub const TLS_UNVERIFIED_TAG: &str = "tls-unverified";

static VERIFY_UPSTREAM_TLS: AtomicBool = AtomicBool::new(false);

/// Refuse upstream certificates that fail verification (`true`) or accept them and record the
/// error (`false`, the default). Applies to every later upstream TLS connection in the process.
pub fn set_verify_upstream_tls(strict: bool) {
    VERIFY_UPSTREAM_TLS.store(strict, Ordering::Relaxed);
}

/// Whether upstream certificates are verified strictly; see [`set_verify_upstream_tls`].
#[must_use]
pub fn verify_upstream_tls() -> bool {
    VERIFY_UPSTREAM_TLS.load(Ordering::Relaxed)
}

/// An upstream TLS connection and, when it was accepted anyway, why its certificate failed.
#[derive(Debug)]
pub struct UpstreamTls {
    pub stream: TlsStream<TcpStream>,
    pub cert_error: Option<String>,
}

/// TLS to `host` over `tcp` without ALPN; see [`connect_upstream_tls_alpn`].
pub async fn connect_upstream_tls(
    tcp: TcpStream,
    host: &str,
) -> Result<UpstreamTls, std::io::Error> {
    connect_upstream_tls_alpn(tcp, host, &[]).await
}

/// TLS to `host` over `tcp` offering `alpn` protocols (e.g. `h2`, `http/1.1`). The certificate
/// is checked against the Mozilla roots; a failure is fatal only when strict verification is on.
pub async fn connect_upstream_tls_alpn(
    tcp: TcpStream,
    host: &str,
    alpn: &[&[u8]],
) -> Result<UpstreamTls, std::io::Error> {
    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let mut roots = rustls::RootCertStore::empty();
    roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
    let webpki =
        WebPkiServerVerifier::builder_with_provider(Arc::new(roots), Arc::clone(&provider))
            .build()
            .map_err(std::io::Error::other)?;
    let builder = rustls::ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .map_err(std::io::Error::other)?;
    let cert_error = Arc::new(OnceLock::new());
    let mut config = if verify_upstream_tls() {
        builder.with_webpki_verifier(webpki).with_no_client_auth()
    } else {
        builder
            .dangerous()
            .with_custom_certificate_verifier(Arc::new(RecordingVerifier {
                inner: webpki,
                error: Arc::clone(&cert_error),
            }))
            .with_no_client_auth()
    };
    config.alpn_protocols = alpn.iter().map(|p| p.to_vec()).collect();
    let server_name = ServerName::try_from(host.to_string())
        .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidInput, e.to_string()))?;
    let stream = TlsConnector::from(Arc::new(config))
        .connect(server_name, tcp)
        .await?;
    Ok(UpstreamTls {
        stream,
        cert_error: cert_error.get().cloned(),
    })
}

/// Establish a rustls TLS client stream with optional mTLS client certificate and extra trusted CAs.
pub async fn connect_upstream_tls_with_config(
    tcp: TcpStream,
    host: &str,
    tls_config: &UpstreamTlsConfig,
) -> Result<UpstreamTls, std::io::Error> {
    connect_upstream_tls_with_config_alpn(tcp, host, &[], tls_config).await
}

/// Establish a rustls TLS client stream with optional mTLS client certificate, extra trusted CAs,
/// and ALPN protocols.
pub async fn connect_upstream_tls_with_config_alpn(
    tcp: TcpStream,
    host: &str,
    alpn: &[&[u8]],
    tls_config: &UpstreamTlsConfig,
) -> Result<UpstreamTls, std::io::Error> {
    let config = tls_config
        .build_rustls_client_config_alpn(alpn)
        .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidInput, e.to_string()))?;
    let clean_host = host
        .strip_prefix('[')
        .and_then(|s| s.strip_suffix(']'))
        .unwrap_or(host);
    let server_name = ServerName::try_from(clean_host.to_string())
        .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidInput, e.to_string()))?;
    let stream = TlsConnector::from(config).connect(server_name, tcp).await?;
    Ok(UpstreamTls {
        stream,
        cert_error: None,
    })
}

/// Mark the History item `traffic_id` as reached over an unverified upstream certificate.
pub fn note_unverified_tls(store: &WorkspaceStore, traffic_id: i64, error: &str) {
    let _ = store.upsert_traffic_annotation(&TrafficAnnotationRecord {
        traffic_id,
        color: "orange".to_string(),
        bookmarked: false,
        tags: vec![TLS_UNVERIFIED_TAG.to_string()],
        note: format!("Upstream TLS certificate not verified: {error}"),
        updated_at_ms: crate::now_ms(),
    });
}

/// Refuses to send injected vault secrets over a connection whose certificate was not
/// verified: whoever presented it may be an interceptor. Publishes the refusal on `bus` and
/// returns the reason; the caller must not write the request.
pub(crate) fn guard_secrets_on_unverified_tls(
    cert_error: Option<&str>,
    injected_handles: &[String],
    target: &str,
    bus: Option<&EventBus>,
) -> Result<(), String> {
    let Some(cert_error) = cert_error else {
        return Ok(());
    };
    if injected_handles.is_empty() {
        return Ok(());
    }
    let reason = format!(
        "refused to send vault secrets ({}) to {target}: upstream TLS certificate not verified \
         ({cert_error}); vault secrets only travel over verified TLS",
        injected_handles.join(", ")
    );
    if let Some(bus) = bus {
        bus.publish(
            Actor::System,
            EventKind::SecretBindingBlocked,
            reason.clone(),
        );
    }
    Err(reason)
}

/// Accepts every certificate, keeping the verification error; handshake signatures are still
/// checked so the session is bound to the presented key.
#[derive(Debug)]
struct RecordingVerifier {
    inner: Arc<WebPkiServerVerifier>,
    error: Arc<OnceLock<String>>,
}

impl ServerCertVerifier for RecordingVerifier {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        intermediates: &[CertificateDer<'_>],
        server_name: &ServerName<'_>,
        ocsp_response: &[u8],
        now: UnixTime,
    ) -> Result<ServerCertVerified, rustls::Error> {
        if let Err(err) = self.inner.verify_server_cert(
            end_entity,
            intermediates,
            server_name,
            ocsp_response,
            now,
        ) {
            let _ = self.error.set(err.to_string());
        }
        Ok(ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        self.inner.verify_tls12_signature(message, cert, dss)
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        self.inner.verify_tls13_signature(message, cert, dss)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.inner.supported_verify_schemes()
    }
}
