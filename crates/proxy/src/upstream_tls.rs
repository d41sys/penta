//! Upstream TLS for the proxy, Repeater, raw HTTP tools and the WebSocket workbench.
//!
//! Like Burp, Penta talks to targets whose certificates fail verification (self-signed,
//! internal CA, wrong name, expired) and records why the certificate was not trusted. Strict
//! checking against the Mozilla roots is opt-in: the workspace's "verify upstream TLS" setting.

use std::sync::{Arc, OnceLock};

use domain::{Actor, EventBus, EventKind, TrafficAnnotationRecord, WorkspaceStore};
use rustls::client::WebPkiServerVerifier;
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::crypto::CryptoProvider;
use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use rustls::{DigitallySignedStruct, SignatureScheme};
use tokio::net::TcpStream;
use tokio_rustls::TlsConnector;
use tokio_rustls::client::TlsStream;

use crate::ca::ClientIdentity;
use crate::reach::TlsVersions;
use crate::routing::RouteStream;

/// Tag put on History items whose upstream certificate failed verification.
pub const TLS_UNVERIFIED_TAG: &str = "tls-unverified";

/// An upstream TLS connection and, when it was accepted anyway, why its certificate failed.
#[derive(Debug)]
pub struct UpstreamTls {
    pub stream: TlsStream<RouteStream>,
    pub cert_error: Option<String>,
}

/// TLS to `host` over `tcp` offering `alpn` protocols (e.g. `h2`, `http/1.1`), presenting
/// `identity` when the server asks for a client certificate. The server's certificate is checked
/// against the Mozilla roots; a failure is fatal only when `strict`. Only `versions` are offered.
pub(crate) async fn connect_upstream_tls(
    tcp: RouteStream,
    host: &str,
    alpn: &[&[u8]],
    identity: Option<&ClientIdentity>,
    strict: bool,
    versions: TlsVersions,
) -> Result<UpstreamTls, std::io::Error> {
    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let webpki = verifier(public_roots(), &provider)?;
    let builder = rustls::ClientConfig::builder_with_provider(provider)
        .with_protocol_versions(versions.offered())
        .map_err(std::io::Error::other)?;
    let cert_error = Arc::new(OnceLock::new());
    let builder = if strict {
        builder.with_webpki_verifier(webpki)
    } else {
        builder
            .dangerous()
            .with_custom_certificate_verifier(Arc::new(RecordingVerifier {
                inner: webpki,
                error: Arc::clone(&cert_error),
            }))
    };
    let mut config = match identity {
        Some(identity) => builder
            .with_client_auth_cert(
                identity.cert_chain().to_vec(),
                identity.to_private_key_der(),
            )
            .map_err(std::io::Error::other)?,
        None => builder.with_no_client_auth(),
    };
    config.alpn_protocols = alpn.iter().map(|p| p.to_vec()).collect();
    let stream = TlsConnector::from(Arc::new(config))
        .connect(server_name(host)?, tcp)
        .await?;
    Ok(UpstreamTls {
        stream,
        cert_error: cert_error.get().cloned(),
    })
}

fn public_roots() -> rustls::RootCertStore {
    let mut roots = rustls::RootCertStore::empty();
    roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
    roots
}

/// The Mozilla roots and `ca`: what an HTTPS upstream proxy's certificate is checked against.
pub(crate) fn proxy_roots(
    ca: &[CertificateDer<'static>],
) -> Result<rustls::RootCertStore, rustls::Error> {
    let mut roots = public_roots();
    for cert in ca {
        roots.add(cert.clone())?;
    }
    Ok(roots)
}

fn verifier(
    roots: rustls::RootCertStore,
    provider: &Arc<CryptoProvider>,
) -> std::io::Result<Arc<WebPkiServerVerifier>> {
    WebPkiServerVerifier::builder_with_provider(Arc::new(roots), Arc::clone(provider))
        .build()
        .map_err(std::io::Error::other)
}

fn server_name(host: &str) -> std::io::Result<ServerName<'static>> {
    ServerName::try_from(host.trim_matches(['[', ']']).to_string())
        .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidInput, e.to_string()))
}

/// TLS to the upstream proxy `host` itself. Its certificate must verify whatever the workspace
/// setting for targets says: it is sent the proxy password and the traffic. No client
/// certificate is presented to it.
pub(crate) async fn connect_proxy_tls(
    tcp: TcpStream,
    host: &str,
    ca: &[CertificateDer<'static>],
) -> std::io::Result<TlsStream<TcpStream>> {
    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let webpki = verifier(proxy_roots(ca).map_err(std::io::Error::other)?, &provider)?;
    let mut config = rustls::ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .map_err(std::io::Error::other)?
        .with_webpki_verifier(webpki)
        .with_no_client_auth();
    config.alpn_protocols = vec![b"http/1.1".to_vec()];
    TlsConnector::from(Arc::new(config))
        .connect(server_name(host)?, tcp)
        .await
}

/// A client config that verifies every server, and trusts `ca` for the name `proxy_host` alone:
/// for an HTTP client that shares one config between the proxy and `target` behind it.
///
/// # Errors
/// `target` has the proxy's own name: the CA would vouch for it too.
pub(crate) fn config_trusting_proxy_ca(
    proxy_host: &str,
    ca: &[CertificateDer<'static>],
    target: &str,
) -> std::io::Result<rustls::ClientConfig> {
    let name = |host: &str| server_name(host.trim_end_matches('.'));
    if name(proxy_host)? == name(target)? {
        return Err(std::io::Error::other(format!(
            "its CA certificate must not vouch for {target}, which has the proxy's own name"
        )));
    }
    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let checks = ProxyCaVerifier {
        proxy: server_name(proxy_host)?,
        for_proxy: verifier(proxy_roots(ca).map_err(std::io::Error::other)?, &provider)?,
        for_targets: verifier(public_roots(), &provider)?,
    };
    Ok(rustls::ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .map_err(std::io::Error::other)?
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(checks))
        .with_no_client_auth())
}

#[derive(Debug)]
struct ProxyCaVerifier {
    proxy: ServerName<'static>,
    for_proxy: Arc<WebPkiServerVerifier>,
    for_targets: Arc<WebPkiServerVerifier>,
}

impl ServerCertVerifier for ProxyCaVerifier {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        intermediates: &[CertificateDer<'_>],
        server_name: &ServerName<'_>,
        ocsp_response: &[u8],
        now: UnixTime,
    ) -> Result<ServerCertVerified, rustls::Error> {
        let checks = if *server_name == self.proxy {
            &self.for_proxy
        } else {
            &self.for_targets
        };
        checks.verify_server_cert(end_entity, intermediates, server_name, ocsp_response, now)
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        self.for_targets.verify_tls12_signature(message, cert, dss)
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        self.for_targets.verify_tls13_signature(message, cert, dss)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.for_targets.supported_verify_schemes()
    }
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
