//! TLS assessment of one `host:port`: which protocol versions, cipher suites and key exchange
//! groups the server accepts, what ALPN protocol it picks, and the certificate chain it sends.
//!
//! The probe is a client built on rustls, so it can only offer what rustls implements: TLS 1.2
//! and 1.3, AEAD suites with ECDHE, and the groups of the aws-lc-rs provider. Everything else
//! (SSL 3, TLS 1.0 and 1.1, CBC, static RSA, RC4, 3DES, export suites) is listed as *not
//! tested*, never as absent. A handshake that ends in a refusal is *declined*; one that times
//! out or breaks is *failed* and says nothing about what the server supports.
//!
//! The probe goes through the same gates as the scanners: [`ScopePolicy::evaluate_url`] at
//! `ActionRisk::Active` (it makes about 25 handshakes, so a passive-only lock refuses it), [`PinnedResolver::resolve_and_pin`] (scope, SSRF and rebinding checks),
//! and one [`EgressPacer`] token per connection. No HTTP request is sent. A connection is
//! closed as soon as its handshake is done. Every connect and handshake has its own timeout and
//! the whole assessment has a time budget.
//!
//! Certificates are checked with a verifier that accepts any chain (so an expired, mismatched
//! or self-signed certificate is reported rather than refused) and records what the normal
//! WebPKI verification against the Mozilla roots said.
//!
//! [`grade`] and [`GRADING_RULES`] hold the grading rules. The grade is modelled on the public
//! SSL Labs rating guide and is not an SSL Labs grade.

use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use policy::{ActionRisk, DnsPinError, EgressPacer, PinnedResolver, PolicyDecision, ScopePolicy};
use rustls::client::WebPkiServerVerifier;
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::crypto::aws_lc_rs::kx_group as provider_kx;
use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use rustls::{ClientConfig, DigitallySignedStruct, SignatureScheme};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use thiserror::Error;
use tokio_rustls::TlsConnector;
use x509_parser::extensions::GeneralName;
use x509_parser::prelude::{FromDer, X509Certificate};
use x509_parser::public_key::PublicKey;

use crate::crypto_audit::CryptoAuditSeverity;
use crate::dial::{self, Route, RouteError};
use crate::tls_profile::{TlsCipherSuite, TlsProtocolVersion};
use crate::upstream::Upstream;

/// Most certificates read from one chain; a longer chain is cut and the cut is reported.
pub const MAX_CHAIN_CERTS: usize = 10;
/// Most bytes of one certificate that are parsed.
pub const MAX_CERT_BYTES: usize = 64 * 1024;

/// Most characters kept of one text a server controls (certificate names, the trust failure
/// text, the negotiated ALPN protocol); a longer one is cut and ends in `…`.
pub const MAX_SERVER_TEXT_CHARS: usize = 512;
/// Most characters of a finding's title or detail, which can quote two such texts.
const MAX_FINDING_TEXT_CHARS: usize = 2 * MAX_SERVER_TEXT_CHARS;

/// `text` as safe to store and show: every control character (newline and tab included) and
/// every invisible format character (`policy::is_invisible_format_char`) becomes U+FFFD, and the
/// result is cut to `cap` characters. Server-controlled text goes through this where it is
/// built, because findings built from it reach History, reports and exports that do not run a
/// display sanitiser.
#[must_use]
pub fn clean_server_text(text: &str, cap: usize) -> String {
    let mut out = String::with_capacity(text.len().min(cap.saturating_mul(4)));
    for (n, c) in text.chars().enumerate() {
        if n == cap {
            out.push('…');
            break;
        }
        out.push(if c.is_control() || policy::is_invisible_format_char(c) {
            '\u{fffd}'
        } else {
            c
        });
    }
    out
}

/// Time limits of an assessment.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TlsAssessLimits {
    /// One TCP connect.
    pub connect: Duration,
    /// One handshake, after the connect.
    pub handshake: Duration,
    /// The whole assessment: probes still waiting when it runs out are "not tested".
    pub total: Duration,
}

impl Default for TlsAssessLimits {
    fn default() -> Self {
        Self {
            connect: Duration::from_secs(5),
            handshake: Duration::from_secs(8),
            total: Duration::from_secs(90),
        }
    }
}

/// Why an assessment did not produce a result at all.
#[derive(Debug, Error)]
pub enum TlsAssessError {
    #[error("invalid target: {0}")]
    InvalidTarget(String),
    #[error("scope policy denied {host}: {reason}")]
    PolicyDenied { host: String, reason: String },
    #[error("address check refused the target: {0}")]
    Address(#[from] DnsPinError),
    #[error("the pacer stopped the probe: {0}")]
    Pacer(String),
    #[error(
        "no TLS 1.2 or 1.3 handshake with {address} completed ({reason}); older protocols are not tested"
    )]
    NoHandshake { address: String, reason: String },
}

/// What one probe found.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "state", content = "detail", rename_all = "snake_case")]
pub enum Probe {
    /// The server completed a handshake with exactly what was offered.
    Accepted,
    /// The server answered with an alert or closed the connection: it does not take the offer.
    Declined(String),
    /// The probe broke (timeout, reset, garbage): nothing is known.
    Failed(String),
    /// Not probed, with the reason.
    NotTested(String),
}

impl Probe {
    #[must_use]
    pub const fn accepted(&self) -> bool {
        matches!(self, Self::Accepted)
    }
}

/// A protocol version and whether the server takes it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProtocolResult {
    pub version: String,
    pub outcome: Probe,
}

/// One cipher suite, offered alone.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SuiteResult {
    pub version: String,
    pub suite: String,
    pub wire_id: u16,
    pub forward_secrecy: bool,
    pub outcome: Probe,
}

/// One key exchange group, offered alone.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GroupResult {
    pub version: String,
    pub group: String,
    pub outcome: Probe,
}

/// What the default handshake (everything rustls offers, ALPN `h2` and `http/1.1`) agreed on.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Negotiated {
    pub version: String,
    pub suite: String,
    pub group: Option<String>,
    pub alpn_offered: Vec<String>,
    pub alpn_selected: Option<String>,
}

/// Facts of one certificate of the chain.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CertFacts {
    pub subject: String,
    pub issuer: String,
    pub serial_hex: String,
    /// DNS names and IP addresses of the subject alternative name extension.
    pub sans: Vec<String>,
    /// Seconds since the Unix epoch.
    pub not_before: i64,
    pub not_after: i64,
    pub signature_algorithm: String,
    /// `RSA`, `EC P-256`, `Ed25519` and the like.
    pub key_algorithm: String,
    /// Modulus bits for RSA, curve bits for EC and EdDSA; 0 when unknown.
    pub key_bits: u32,
    pub is_ca: bool,
    pub self_signed: bool,
    pub sha256: String,
}

/// How the chain checks out against the Mozilla roots (the normal WebPKI verification).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Trust {
    pub trusted: bool,
    /// What the verification said when it failed.
    pub reason: Option<String>,
}

/// A thing the probe cannot test, and why.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NotTested {
    pub what: String,
    pub reason: String,
}

/// One result worth acting on.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TlsFinding {
    pub id: String,
    pub severity: CryptoAuditSeverity,
    pub cwe: String,
    pub title: String,
    pub detail: String,
    pub remediation: String,
}

/// A grading rule and whether it changed this grade.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GradeStep {
    pub rule: String,
    pub effect: String,
}

/// Penta's grade of the assessment: modelled on the public SSL Labs rating guide, not theirs.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TlsGrade {
    /// `A` to `F`, `M` (name mismatch), `T` (not trusted) or `-` when nothing was graded.
    pub letter: String,
    /// Weighted score before caps, when it could be computed.
    pub score: Option<u8>,
    /// The scores that went in and the caps that applied.
    pub steps: Vec<GradeStep>,
}

/// Everything one assessment found.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TlsAssessment {
    pub host: String,
    pub port: u16,
    /// The address that was dialled.
    pub address: String,
    pub assessed_at_ms: i64,
    pub negotiated: Negotiated,
    pub protocols: Vec<ProtocolResult>,
    pub suites: Vec<SuiteResult>,
    pub groups: Vec<GroupResult>,
    pub chain: Vec<CertFacts>,
    /// The chain had more certificates than [`MAX_CHAIN_CERTS`].
    pub chain_cut: bool,
    /// The certificate names `host` (subject alternative names; the common name is not used).
    pub name_matches: Option<bool>,
    pub trust: Trust,
    /// A stapled OCSP response came with the certificate. `None` when no certificate was seen.
    pub ocsp_stapled: Option<bool>,
    pub not_tested: Vec<NotTested>,
    pub findings: Vec<TlsFinding>,
    pub grade: TlsGrade,
}

impl TlsAssessment {
    /// `host:port`, the key results are stored under.
    #[must_use]
    pub fn target(&self) -> String {
        target_key(&self.host, self.port)
    }
}

/// `host:port` with the host lower-cased.
#[must_use]
pub fn target_key(host: &str, port: u16) -> String {
    let host = host.trim().trim_matches(['[', ']']).to_ascii_lowercase();
    if host.contains(':') {
        format!("[{host}]:{port}")
    } else {
        format!("{host}:{port}")
    }
}

/// The probed key exchange groups.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Group {
    X25519,
    Secp256r1,
    Secp384r1,
    X25519MlKem768,
}

impl Group {
    const ALL: [Group; 4] = [
        Self::X25519,
        Self::Secp256r1,
        Self::Secp384r1,
        Self::X25519MlKem768,
    ];

    const fn label(self) -> &'static str {
        match self {
            Self::X25519 => "x25519",
            Self::Secp256r1 => "secp256r1",
            Self::Secp384r1 => "secp384r1",
            Self::X25519MlKem768 => "X25519MLKEM768",
        }
    }

    fn rustls(self) -> &'static dyn rustls::crypto::SupportedKxGroup {
        match self {
            Self::X25519 => provider_kx::X25519,
            Self::Secp256r1 => provider_kx::SECP256R1,
            Self::Secp384r1 => provider_kx::SECP384R1,
            Self::X25519MlKem768 => provider_kx::X25519MLKEM768,
        }
    }

    /// The hybrid group exists in TLS 1.3 only.
    const fn in_version(self, v: TlsProtocolVersion) -> bool {
        !matches!(self, Self::X25519MlKem768) || matches!(v, TlsProtocolVersion::Tls13)
    }
}

fn suite_version(s: TlsCipherSuite) -> TlsProtocolVersion {
    if s.iana_name().starts_with("TLS_ECDHE_") {
        TlsProtocolVersion::Tls12
    } else {
        TlsProtocolVersion::Tls13
    }
}

const SUITES: [TlsCipherSuite; 9] = [
    TlsCipherSuite::Tls13Aes256GcmSha384,
    TlsCipherSuite::Tls13Aes128GcmSha256,
    TlsCipherSuite::Tls13Chacha20Poly1305Sha256,
    TlsCipherSuite::TlsEcdheEcdsaWithAes256GcmSha384,
    TlsCipherSuite::TlsEcdheEcdsaWithAes128GcmSha256,
    TlsCipherSuite::TlsEcdheEcdsaWithChacha20Poly1305Sha256,
    TlsCipherSuite::TlsEcdheRsaWithAes256GcmSha384,
    TlsCipherSuite::TlsEcdheRsaWithAes128GcmSha256,
    TlsCipherSuite::TlsEcdheRsaWithChacha20Poly1305Sha256,
];

const ALPN_OFFERED: [&str; 2] = ["h2", "http/1.1"];

/// What the verifier saw during one handshake.
#[derive(Default)]
struct Seen {
    chain: Vec<Vec<u8>>,
    ocsp_len: Option<usize>,
    trust_error: Option<String>,
}

/// Accepts every chain and records it with what the WebPKI verification said. Handshake
/// signatures are still verified, so the session is bound to the presented key, unless that is
/// an RSA key too short for a signature to be verified with here: such a key is a finding, and
/// the probe sends nothing that depends on the peer.
#[derive(Debug)]
struct ProbeVerifier {
    inner: Arc<WebPkiServerVerifier>,
    seen: Arc<Mutex<Seen>>,
}

/// Whether the key of `cert` is RSA too short for aws-lc-rs, which reports every signature of
/// such a key as bad.
fn unverifiable_rsa_key(cert: &CertificateDer<'_>) -> bool {
    cert_facts(cert).is_some_and(|c| c.key_algorithm == "RSA" && (1..2048).contains(&c.key_bits))
}

impl std::fmt::Debug for Seen {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Seen").finish_non_exhaustive()
    }
}

impl ServerCertVerifier for ProbeVerifier {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        intermediates: &[CertificateDer<'_>],
        server_name: &ServerName<'_>,
        ocsp_response: &[u8],
        now: UnixTime,
    ) -> Result<ServerCertVerified, rustls::Error> {
        let verdict = self.inner.verify_server_cert(
            end_entity,
            intermediates,
            server_name,
            ocsp_response,
            now,
        );
        let mut seen = self
            .seen
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        seen.chain = std::iter::once(end_entity)
            .chain(intermediates)
            .take(MAX_CHAIN_CERTS + 1)
            .map(|c| c.as_ref().to_vec())
            .collect();
        seen.ocsp_len = Some(ocsp_response.len());
        seen.trust_error = verdict.err().map(|e| e.to_string());
        Ok(ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        self.inner
            .verify_tls12_signature(message, cert, dss)
            .or_else(|err| {
                unverifiable_rsa_key(cert)
                    .then(HandshakeSignatureValid::assertion)
                    .ok_or(err)
            })
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        self.inner
            .verify_tls13_signature(message, cert, dss)
            .or_else(|err| {
                unverifiable_rsa_key(cert)
                    .then(HandshakeSignatureValid::assertion)
                    .ok_or(err)
            })
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.inner.supported_verify_schemes()
    }
}

/// What a completed handshake agreed on.
struct Completed {
    version: Option<TlsProtocolVersion>,
    suite: Option<String>,
    group: Option<String>,
    alpn: Option<String>,
}

enum Attempt {
    Done(Completed),
    Declined(String),
    Failed(String),
}

struct Prober {
    route: Route,
    name: ServerName<'static>,
    verifier: Arc<ProbeVerifier>,
    pacer: EgressPacer,
    pace_host: String,
    limits: TlsAssessLimits,
    deadline: Instant,
}

impl Prober {
    fn config(
        &self,
        versions: &[&'static rustls::SupportedProtocolVersion],
        suites: Vec<rustls::SupportedCipherSuite>,
        groups: Vec<&'static dyn rustls::crypto::SupportedKxGroup>,
        alpn: &[&str],
    ) -> Result<Arc<ClientConfig>, rustls::Error> {
        let verifier: Arc<dyn ServerCertVerifier> = self.verifier.clone();
        let mut provider = rustls::crypto::aws_lc_rs::default_provider();
        provider.cipher_suites = suites;
        provider.kx_groups = groups;
        let config = ClientConfig::builder_with_provider(Arc::new(provider))
            .with_protocol_versions(versions)?
            .dangerous()
            .with_custom_certificate_verifier(verifier);
        let mut config = match self.route.identity() {
            Some(identity) => config.with_client_auth_cert(
                identity.cert_chain().to_vec(),
                identity.to_private_key_der(),
            )?,
            None => config.with_no_client_auth(),
        };
        config.alpn_protocols = alpn.iter().map(|p| p.as_bytes().to_vec()).collect();
        Ok(Arc::new(config))
    }

    fn out_of_time(&self) -> bool {
        Instant::now() >= self.deadline
    }

    /// `limit`, or what is left of the assessment's time if that is less.
    fn within(&self, limit: Duration) -> Duration {
        limit.min(self.deadline.saturating_duration_since(Instant::now()))
    }

    /// One paced connection and handshake.
    async fn attempt(&self, config: Arc<ClientConfig>) -> Result<Attempt, TlsAssessError> {
        let _slot = self
            .pacer
            .acquire_checked(&self.pace_host)
            .await
            .map_err(|e| TlsAssessError::Pacer(e.to_string()))?;
        if self.out_of_time() {
            return Ok(Attempt::Failed(
                "the time budget of the assessment ran out".to_string(),
            ));
        }
        let started = Instant::now();
        let tcp =
            match tokio::time::timeout(self.within(self.limits.connect), self.route.connect(true))
                .await
            {
                Ok(Ok(tcp)) => tcp,
                Ok(Err(e)) => {
                    self.pacer
                        .record_outcome(&self.pace_host, 503, elapsed_ms(started));
                    return Ok(Attempt::Failed(format!("connect failed: {e}")));
                }
                Err(_) => {
                    self.pacer
                        .record_outcome(&self.pace_host, 504, elapsed_ms(started));
                    return Ok(Attempt::Failed("connect timed out".to_string()));
                }
            };
        let shake = tokio::time::timeout(
            self.within(self.limits.handshake),
            TlsConnector::from(config).connect(self.name.clone(), tcp),
        )
        .await;
        match shake {
            Ok(Ok(stream)) => {
                self.pacer
                    .record_outcome(&self.pace_host, 200, elapsed_ms(started));
                let (_, conn) = stream.get_ref();
                Ok(Attempt::Done(Completed {
                    version: conn
                        .protocol_version()
                        .and_then(TlsProtocolVersion::from_rustls_version),
                    suite: conn.negotiated_cipher_suite().map(|s| {
                        TlsCipherSuite::from_wire_id(u16::from(s.suite())).map_or_else(
                            || format!("{:?}", s.suite()),
                            |k| k.iana_name().to_string(),
                        )
                    }),
                    group: conn
                        .negotiated_key_exchange_group()
                        .map(|g| format!("{:?}", g.name())),
                    alpn: conn.alpn_protocol().map(|p| {
                        clean_server_text(&String::from_utf8_lossy(p), MAX_SERVER_TEXT_CHARS)
                    }),
                }))
            }
            Ok(Err(e)) => {
                self.pacer
                    .record_outcome(&self.pace_host, 200, elapsed_ms(started));
                Ok(classify(&e))
            }
            Err(_) => {
                self.pacer
                    .record_outcome(&self.pace_host, 504, elapsed_ms(started));
                Ok(Attempt::Failed("handshake timed out".to_string()))
            }
        }
    }

    /// Probes one offer and says what the server did.
    async fn probe(
        &self,
        config: Result<Arc<ClientConfig>, rustls::Error>,
    ) -> Result<Probe, TlsAssessError> {
        if self.out_of_time() {
            return Ok(Probe::NotTested(
                "the time budget of the assessment ran out".to_string(),
            ));
        }
        let config = match config {
            Ok(c) => c,
            Err(e) => return Ok(Probe::NotTested(format!("rustls cannot offer it: {e}"))),
        };
        Ok(match self.attempt(config).await? {
            Attempt::Done(_) => Probe::Accepted,
            Attempt::Declined(why) => Probe::Declined(why),
            Attempt::Failed(why) => Probe::Failed(why),
        })
    }
}

fn elapsed_ms(started: Instant) -> u64 {
    u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX)
}

/// A refusal (alert, incompatible offer, closed connection) is "declined"; anything else is a
/// broken probe.
fn classify(e: &std::io::Error) -> Attempt {
    if let Some(tls) = e.get_ref().and_then(|s| s.downcast_ref::<rustls::Error>()) {
        return match tls {
            rustls::Error::AlertReceived(alert) => {
                Attempt::Declined(format!("the server sent the alert {alert:?}"))
            }
            rustls::Error::PeerIncompatible(why) => {
                Attempt::Declined(format!("the server is not compatible: {why:?}"))
            }
            other => Attempt::Failed(other.to_string()),
        };
    }
    if e.kind() == std::io::ErrorKind::UnexpectedEof {
        return Attempt::Declined("the server closed the connection without an alert".to_string());
    }
    Attempt::Failed(e.to_string())
}

fn webpki(
    provider: &Arc<rustls::crypto::CryptoProvider>,
) -> Result<Arc<WebPkiServerVerifier>, String> {
    let mut roots = rustls::RootCertStore::empty();
    roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
    WebPkiServerVerifier::builder_with_provider(Arc::new(roots), Arc::clone(provider))
        .build()
        .map_err(|e| e.to_string())
}

fn now_ms() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .ok()
        .and_then(|d| i64::try_from(d.as_millis()).ok())
        .unwrap_or(0)
}

/// Assesses `host:port` through the workspace scope and pacer with the default time limits,
/// reaching it the way `upstream` says.
pub async fn assess_tls(
    host: &str,
    port: u16,
    policy: &ScopePolicy,
    upstream: &Upstream,
    pacer: &EgressPacer,
) -> Result<TlsAssessment, TlsAssessError> {
    let resolver =
        PinnedResolver::from_system().map_err(|e| TlsAssessError::InvalidTarget(e.to_string()))?;
    assess_tls_with(
        host,
        port,
        policy,
        upstream,
        pacer,
        &resolver,
        TlsAssessLimits::default(),
    )
    .await
}

/// [`assess_tls`] with an explicit resolver and time limits.
pub async fn assess_tls_with(
    host: &str,
    port: u16,
    policy: &ScopePolicy,
    upstream: &Upstream,
    pacer: &EgressPacer,
    resolver: &PinnedResolver,
    limits: TlsAssessLimits,
) -> Result<TlsAssessment, TlsAssessError> {
    let bare = host.trim().trim_matches(['[', ']']);
    if bare.is_empty() || port == 0 || bare.len() > 253 || bare.chars().any(char::is_whitespace) {
        return Err(TlsAssessError::InvalidTarget(format!(
            "'{host}:{port}' is not a host and port"
        )));
    }
    let name = ServerName::try_from(bare.to_string())
        .map_err(|e| TlsAssessError::InvalidTarget(format!("'{bare}': {e}")))?;
    let display = target_key(bare, port);
    let url_host = if bare.contains(':') {
        format!("[{bare}]")
    } else {
        bare.to_string()
    };
    if let PolicyDecision::Deny { reason } =
        policy.evaluate_url(&format!("https://{url_host}:{port}/"), ActionRisk::Active)
    {
        return Err(TlsAssessError::PolicyDenied {
            host: display,
            reason,
        });
    }
    let route = dial::route(
        policy,
        resolver,
        None,
        upstream,
        bare,
        port,
        ActionRisk::Active,
    )
    .await
    .map_err(|err| match err {
        RouteError::Target(err) => TlsAssessError::from(err),
        RouteError::Refused(reason) | RouteError::Own(reason) => TlsAssessError::PolicyDenied {
            host: display.clone(),
            reason,
        },
    })?;
    // Only an upstream proxy knows the address of a name that does not resolve here.
    let address = route
        .addr()
        .map_or_else(|| display.clone(), |addr| addr.to_string());

    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let inner = webpki(&provider).map_err(TlsAssessError::InvalidTarget)?;
    let seen = Arc::new(Mutex::new(Seen::default()));
    let prober = Prober {
        route,
        name,
        verifier: Arc::new(ProbeVerifier {
            inner,
            seen: Arc::clone(&seen),
        }),
        pacer: pacer.clone(),
        pace_host: bare.to_string(),
        limits,
        deadline: Instant::now() + limits.total,
    };

    // The default handshake: everything rustls offers. It must work for anything to follow.
    let all_suites: Vec<_> = SUITES.iter().map(|s| s.to_rustls_suite()).collect();
    let all_groups: Vec<_> = Group::ALL.iter().map(|g| g.rustls()).collect();
    let full = prober
        .config(
            &[&rustls::version::TLS13, &rustls::version::TLS12],
            all_suites,
            all_groups,
            &ALPN_OFFERED,
        )
        .map_err(|e| TlsAssessError::InvalidTarget(e.to_string()))?;
    let done = match prober.attempt(full).await? {
        Attempt::Done(d) => d,
        Attempt::Declined(reason) | Attempt::Failed(reason) => {
            return Err(TlsAssessError::NoHandshake {
                address: address.clone(),
                reason,
            });
        }
    };
    let (chain_der, ocsp_len, trust_error) = {
        let s = seen
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        (s.chain.clone(), s.ocsp_len, s.trust_error.clone())
    };
    let negotiated = Negotiated {
        version: done
            .version
            .map_or_else(|| "unknown".to_string(), |v| v.label().to_string()),
        suite: done.suite.unwrap_or_else(|| "unknown".to_string()),
        group: done.group,
        alpn_offered: ALPN_OFFERED.iter().map(|s| (*s).to_string()).collect(),
        alpn_selected: done.alpn,
    };

    // Protocol versions: each offered alone.
    let mut protocols = Vec::new();
    let mut accepted = std::collections::BTreeSet::new();
    for v in [TlsProtocolVersion::Tls13, TlsProtocolVersion::Tls12] {
        let suites = SUITES
            .iter()
            .filter(|s| suite_version(**s) == v)
            .map(|s| s.to_rustls_suite())
            .collect();
        let groups = Group::ALL
            .iter()
            .filter(|g| g.in_version(v))
            .map(|g| g.rustls())
            .collect();
        let config = prober.config(&[v.to_rustls_version()], suites, groups, &[]);
        let outcome = prober.probe(config).await?;
        if outcome.accepted() {
            accepted.insert(v.wire_id());
        }
        protocols.push(ProtocolResult {
            version: v.label().to_string(),
            outcome,
        });
    }
    for old in ["TLS 1.1", "TLS 1.0", "SSL 3"] {
        protocols.push(ProtocolResult {
            version: old.to_string(),
            outcome: Probe::NotTested(
                "rustls does not implement it, so it cannot be offered".to_string(),
            ),
        });
    }

    // Suites and groups, for the versions the server accepts.
    let mut suites = Vec::new();
    let mut groups = Vec::new();
    for v in [TlsProtocolVersion::Tls13, TlsProtocolVersion::Tls12] {
        let on = accepted.contains(&v.wire_id());
        for s in SUITES.iter().filter(|s| suite_version(**s) == v) {
            let outcome = if on {
                let config = prober.config(
                    &[v.to_rustls_version()],
                    vec![s.to_rustls_suite()],
                    Group::ALL
                        .iter()
                        .filter(|g| g.in_version(v))
                        .map(|g| g.rustls())
                        .collect(),
                    &[],
                );
                prober.probe(config).await?
            } else {
                Probe::NotTested(format!("the server does not accept {}", v.label()))
            };
            suites.push(SuiteResult {
                version: v.label().to_string(),
                suite: s.iana_name().to_string(),
                wire_id: s.wire_id(),
                forward_secrecy: true,
                outcome,
            });
        }
        for g in Group::ALL.iter().filter(|g| g.in_version(v)) {
            let outcome = if on {
                let suites_v = SUITES
                    .iter()
                    .filter(|s| suite_version(**s) == v)
                    .map(|s| s.to_rustls_suite())
                    .collect();
                let config =
                    prober.config(&[v.to_rustls_version()], suites_v, vec![g.rustls()], &[]);
                prober.probe(config).await?
            } else {
                Probe::NotTested(format!("the server does not accept {}", v.label()))
            };
            groups.push(GroupResult {
                version: v.label().to_string(),
                group: g.label().to_string(),
                outcome,
            });
        }
    }

    let now_secs = now_ms() / 1000;
    let chain_cut = chain_der.len() > MAX_CHAIN_CERTS;
    let chain: Vec<CertFacts> = chain_der
        .iter()
        .take(MAX_CHAIN_CERTS)
        .filter_map(|der| cert_facts(der))
        .collect();
    let name_matches = chain.first().map(|leaf| name_matches(leaf, bare));
    let trust = Trust {
        trusted: ocsp_len.is_some() && trust_error.is_none(),
        reason: trust_error.map(|e| clean_server_text(&e, MAX_SERVER_TEXT_CHARS)),
    };
    let mut assessment = TlsAssessment {
        host: bare.to_ascii_lowercase(),
        port,
        address,
        assessed_at_ms: now_ms(),
        negotiated,
        protocols,
        suites,
        groups,
        chain,
        chain_cut,
        name_matches,
        trust,
        ocsp_stapled: ocsp_len.map(|n| n > 0),
        not_tested: standard_not_tested(),
        findings: Vec::new(),
        grade: TlsGrade {
            letter: "-".to_string(),
            score: None,
            steps: Vec::new(),
        },
    };
    assessment.findings = findings(&assessment, now_secs);
    assessment.grade = grade(&assessment, now_secs);
    Ok(assessment)
}

/// What no probe of this module covers, whatever the server is.
#[must_use]
pub fn standard_not_tested() -> Vec<NotTested> {
    let item = |what: &str, reason: &str| NotTested {
        what: what.to_string(),
        reason: reason.to_string(),
    };
    vec![
        item(
            "SSL 3, TLS 1.0 and TLS 1.1",
            "rustls does not implement them, so they cannot be offered. A server that still takes them is not seen.",
        ),
        item(
            "CBC, static RSA, RC4, 3DES and export cipher suites",
            "rustls offers AEAD suites with ECDHE only.",
        ),
        item(
            "Known implementation flaws (Heartbleed, ROBOT, renegotiation)",
            "the probe completes handshakes only and sends no crafted records.",
        ),
        item(
            "HSTS and other HTTP headers",
            "the probe sends no HTTP request.",
        ),
        item(
            "Revocation status",
            "only the presence of a stapled OCSP response is read; no OCSP or CRL request is made.",
        ),
        item(
            "Client certificate (mutual TLS) requirements",
            "the probe offers no client certificate.",
        ),
    ]
}

// ---- certificates ----------------------------------------------------------------------------

fn oid_name(oid: &str) -> String {
    match oid {
        "1.2.840.113549.1.1.4" => "md5WithRSAEncryption",
        "1.2.840.113549.1.1.5" => "sha1WithRSAEncryption",
        "1.2.840.113549.1.1.11" => "sha256WithRSAEncryption",
        "1.2.840.113549.1.1.12" => "sha384WithRSAEncryption",
        "1.2.840.113549.1.1.13" => "sha512WithRSAEncryption",
        "1.2.840.113549.1.1.10" => "RSASSA-PSS",
        "1.2.840.10045.4.1" => "ecdsa-with-SHA1",
        "1.2.840.10045.4.3.2" => "ecdsa-with-SHA256",
        "1.2.840.10045.4.3.3" => "ecdsa-with-SHA384",
        "1.2.840.10045.4.3.4" => "ecdsa-with-SHA512",
        "1.3.101.112" => "Ed25519",
        "1.3.101.113" => "Ed448",
        other => return other.to_string(),
    }
    .to_string()
}

/// Whether a signature algorithm name is built on SHA-1 or MD5.
#[must_use]
pub fn weak_signature(name: &str) -> bool {
    let low = name.to_ascii_lowercase();
    low.contains("sha1") || low.contains("md5")
}

fn key_facts(cert: &X509Certificate<'_>) -> (String, u32) {
    let spki = cert.public_key();
    let oid = spki.algorithm.algorithm.to_id_string();
    match spki.parsed() {
        Ok(PublicKey::RSA(rsa)) => {
            return (
                "RSA".to_string(),
                u32::try_from(rsa.key_size()).unwrap_or(0),
            );
        }
        Ok(PublicKey::EC(_)) => {
            let curve = spki
                .algorithm
                .parameters
                .as_ref()
                .and_then(|p| p.as_oid().ok())
                .map(|o| o.to_id_string());
            return match curve.as_deref() {
                Some("1.2.840.10045.3.1.7") => ("EC P-256".to_string(), 256),
                Some("1.3.132.0.34") => ("EC P-384".to_string(), 384),
                Some("1.3.132.0.35") => ("EC P-521".to_string(), 521),
                _ => ("EC".to_string(), 0),
            };
        }
        Ok(PublicKey::DSA(_)) => return ("DSA".to_string(), 0),
        _ => {}
    }
    match oid.as_str() {
        "1.3.101.112" => ("Ed25519".to_string(), 256),
        "1.3.101.113" => ("Ed448".to_string(), 448),
        "1.2.840.113549.1.1.10" => ("RSA-PSS".to_string(), 0),
        other => (other.to_string(), 0),
    }
}

/// The facts of one DER certificate, or `None` when it does not parse or is oversized.
#[must_use]
pub fn cert_facts(der: &[u8]) -> Option<CertFacts> {
    if der.len() > MAX_CERT_BYTES {
        return None;
    }
    let (_, cert) = X509Certificate::from_der(der).ok()?;
    let mut sans = Vec::new();
    if let Ok(Some(ext)) = cert.subject_alternative_name() {
        for name in &ext.value.general_names {
            match name {
                GeneralName::DNSName(d) => sans.push(clean_server_text(d, MAX_SERVER_TEXT_CHARS)),
                GeneralName::IPAddress(bytes) => {
                    if let Ok(v4) = <[u8; 4]>::try_from(*bytes) {
                        sans.push(std::net::Ipv4Addr::from(v4).to_string());
                    } else if let Ok(v6) = <[u8; 16]>::try_from(*bytes) {
                        sans.push(std::net::Ipv6Addr::from(v6).to_string());
                    }
                }
                _ => {}
            }
        }
    }
    let (key_algorithm, key_bits) = key_facts(&cert);
    let subject = cert.subject().to_string();
    let issuer = cert.issuer().to_string();
    Some(CertFacts {
        // Names only: the signature is not verified, so this is what the certificate says.
        self_signed: subject == issuer,
        subject: clean_server_text(&subject, MAX_SERVER_TEXT_CHARS),
        issuer: clean_server_text(&issuer, MAX_SERVER_TEXT_CHARS),
        serial_hex: cert.raw_serial_as_string(),
        sans,
        not_before: cert.validity().not_before.timestamp(),
        not_after: cert.validity().not_after.timestamp(),
        signature_algorithm: oid_name(&cert.signature_algorithm.algorithm.to_id_string()),
        key_algorithm,
        key_bits,
        is_ca: cert.is_ca(),
        sha256: hex::encode(Sha256::digest(der)),
    })
}

/// Whether the subject alternative names of `leaf` name `host`: exact, or a wildcard in the
/// leftmost label standing for exactly one label. An IP address matches an IP entry only. The
/// common name is not consulted.
#[must_use]
pub fn name_matches(leaf: &CertFacts, host: &str) -> bool {
    let host = host.trim().trim_matches(['[', ']']).to_ascii_lowercase();
    if let Ok(ip) = host.parse::<std::net::IpAddr>() {
        return leaf
            .sans
            .iter()
            .any(|s| s.parse::<std::net::IpAddr>().is_ok_and(|p| p == ip));
    }
    leaf.sans.iter().any(|san| {
        let san = san.to_ascii_lowercase();
        if let Some(rest) = san.strip_prefix("*.") {
            host.split_once('.')
                .is_some_and(|(first, tail)| !first.is_empty() && tail == rest)
        } else {
            san == host
        }
    })
}

// ---- findings and grade ----------------------------------------------------------------------

/// The findings of an assessment, `now_secs` being the time it is read at.
#[must_use]
pub fn findings(a: &TlsAssessment, now_secs: i64) -> Vec<TlsFinding> {
    let mut out = Vec::new();
    let mut push = |id: &str,
                    severity: CryptoAuditSeverity,
                    cwe: &str,
                    title: String,
                    detail: String,
                    remediation: &str| {
        out.push(TlsFinding {
            id: id.to_string(),
            severity,
            cwe: cwe.to_string(),
            title: clean_server_text(&title, MAX_FINDING_TEXT_CHARS),
            detail: clean_server_text(&detail, MAX_FINDING_TEXT_CHARS),
            remediation: remediation.to_string(),
        });
    };
    if let Some(leaf) = a.chain.first() {
        if leaf.not_after < now_secs {
            push(
                "tls-cert-expired",
                CryptoAuditSeverity::High,
                "CWE-298",
                "The certificate has expired".to_string(),
                format!(
                    "The certificate of {} expired {} day(s) ago.",
                    leaf.subject,
                    (now_secs - leaf.not_after) / 86_400
                ),
                "Renew the certificate and install the new chain.",
            );
        } else if leaf.not_before > now_secs {
            push(
                "tls-cert-not-yet-valid",
                CryptoAuditSeverity::High,
                "CWE-298",
                "The certificate is not valid yet".to_string(),
                format!(
                    "The certificate of {} starts {} day(s) from now.",
                    leaf.subject,
                    (leaf.not_before - now_secs) / 86_400
                ),
                "Check the server clock and the certificate that is installed.",
            );
        } else if leaf.not_after - now_secs < 30 * 86_400 {
            push(
                "tls-cert-expiring-soon",
                CryptoAuditSeverity::Low,
                "CWE-298",
                "The certificate expires within 30 days".to_string(),
                format!(
                    "The certificate of {} expires in {} day(s).",
                    leaf.subject,
                    (leaf.not_after - now_secs) / 86_400
                ),
                "Renew the certificate before it expires.",
            );
        }
        if leaf.key_algorithm == "RSA" && leaf.key_bits > 0 && leaf.key_bits < 2048 {
            push(
                "tls-weak-rsa-key",
                if leaf.key_bits < 1024 {
                    CryptoAuditSeverity::Critical
                } else {
                    CryptoAuditSeverity::High
                },
                "CWE-326",
                format!("The certificate has a {}-bit RSA key", leaf.key_bits),
                "RSA keys under 2048 bits can be factored with modest resources. The handshake signature was not checked: no signature of a key this short can be verified here.".to_string(),
                "Issue a certificate with an RSA key of 2048 bits or more, or an ECDSA P-256 key.",
            );
        }
    }
    for cert in &a.chain {
        if weak_signature(&cert.signature_algorithm) {
            push(
                "tls-weak-signature",
                CryptoAuditSeverity::Medium,
                "CWE-328",
                format!("A certificate is signed with {}", cert.signature_algorithm),
                format!(
                    "The certificate of {} uses a SHA-1 or MD5 signature, which allows forged certificates.",
                    cert.subject
                ),
                "Reissue the certificate with a SHA-256 or stronger signature.",
            );
            break;
        }
    }
    if a.name_matches == Some(false) {
        push(
            "tls-name-mismatch",
            CryptoAuditSeverity::High,
            "CWE-297",
            format!("The certificate does not name {}", a.host),
            "None of the subject alternative names matches the host the probe asked for."
                .to_string(),
            "Issue a certificate whose subject alternative names include the host.",
        );
    }
    if !a.trust.trusted {
        let reason = a.trust.reason.clone().unwrap_or_default();
        let self_signed = a.chain.len() == 1 && a.chain.first().is_some_and(|c| c.self_signed);
        push(
            "tls-cert-untrusted",
            if self_signed {
                CryptoAuditSeverity::Medium
            } else {
                CryptoAuditSeverity::High
            },
            "CWE-295",
            if self_signed {
                "The certificate names itself as its issuer (self-signed)".to_string()
            } else {
                "The chain does not lead to a trusted root".to_string()
            },
            format!("WebPKI verification against the Mozilla roots said: {reason}."),
            "Serve a chain from a public CA, with its intermediates.",
        );
    }
    if !a
        .protocols
        .iter()
        .any(|p| p.version == "TLS 1.3" && p.outcome.accepted())
    {
        push(
            "tls-no-tls13",
            CryptoAuditSeverity::Info,
            "CWE-327",
            "TLS 1.3 is not accepted".to_string(),
            "The server accepted no TLS 1.3 handshake.".to_string(),
            "Enable TLS 1.3.",
        );
    }
    if a.ocsp_stapled == Some(false) {
        push(
            "tls-no-ocsp-staple",
            CryptoAuditSeverity::Info,
            "CWE-299",
            "No OCSP response is stapled".to_string(),
            "The server sent no stapled OCSP response with its certificate.".to_string(),
            "Enable OCSP stapling.",
        );
    }
    out
}

/// The stated grading rules, shown with a grade.
pub const GRADING_RULES: [&str; 8] = [
    "Score = 30% protocol + 30% key exchange + 40% cipher strength, the weights of the SSL Labs rating guide. Each part is 0 to 100.",
    "Protocol: TLS 1.3 accepted 100; TLS 1.2 only 90. A server that accepts neither is not graded.",
    "Key exchange: RSA 4096 bits or more 100, 2048 bits 90, 1024 bits 40, less 0; EC P-384 or more 100, P-256 and Ed25519 90; unknown 50.",
    "Cipher strength: the mean of the strongest and the weakest accepted bulk cipher: 256-bit 100, 128-bit 80.",
    "Letters: 80 and up A, 65 B, 50 C, 35 D, 20 E, below F.",
    "Caps: an RSA key under 2048 bits caps at C (under 1024 bits F); a SHA-1 or MD5 signature in the chain caps at C.",
    "A certificate that does not name the host gives M; a chain that is not trusted, or a certificate that is expired or not yet valid, gives T.",
    "No A+: it needs HSTS, which the probe does not test. Older protocols and legacy suites are not tested, so the grade is for what was tested.",
];

fn letter_rank(l: &str) -> u8 {
    match l {
        "A" => 5,
        "B" => 4,
        "C" => 3,
        "D" => 2,
        "E" => 1,
        _ => 0,
    }
}

fn letter_of(score: u8) -> &'static str {
    match score {
        80.. => "A",
        65..=79 => "B",
        50..=64 => "C",
        35..=49 => "D",
        20..=34 => "E",
        _ => "F",
    }
}

fn bulk_bits(suite: &str) -> u32 {
    if suite.contains("AES_256") || suite.contains("CHACHA20") {
        256
    } else if suite.contains("AES_128") {
        128
    } else {
        0
    }
}

fn cipher_score(bits: u32) -> u32 {
    match bits {
        256.. => 100,
        128..=255 => 80,
        1..=127 => 20,
        0 => 0,
    }
}

/// Grades an assessment by [`GRADING_RULES`].
#[must_use]
pub fn grade(a: &TlsAssessment, now_secs: i64) -> TlsGrade {
    let mut steps = Vec::new();
    let mut step = |rule: &str, effect: String| {
        steps.push(GradeStep {
            rule: rule.to_string(),
            effect,
        });
    };
    let has = |v: &str| {
        a.protocols
            .iter()
            .any(|p| p.version == v && p.outcome.accepted())
    };
    let protocol = if has("TLS 1.3") {
        100
    } else if has("TLS 1.2") {
        90
    } else {
        step(
            "Protocol",
            "no TLS 1.2 or 1.3 handshake succeeded in the per-version probes".to_string(),
        );
        return TlsGrade {
            letter: "-".to_string(),
            score: None,
            steps,
        };
    };
    step("Protocol", format!("{protocol}"));

    let leaf = a.chain.first();
    let key = match leaf {
        Some(l) if l.key_algorithm == "RSA" => match l.key_bits {
            4096.. => 100,
            2048..=4095 => 90,
            1024..=2047 => 40,
            _ => 0,
        },
        Some(l) if l.key_algorithm.starts_with("EC P-") || l.key_algorithm == "Ed448" => {
            if l.key_bits >= 384 { 100 } else { 90 }
        }
        Some(l) if l.key_algorithm == "Ed25519" => 90,
        _ => 50,
    };
    step("Key exchange", format!("{key}"));

    let bits: Vec<u32> = a
        .suites
        .iter()
        .filter(|s| s.outcome.accepted())
        .map(|s| bulk_bits(&s.suite))
        .collect();
    let (best, worst) = (
        bits.iter().copied().max().unwrap_or(0),
        bits.iter().copied().min().unwrap_or(0),
    );
    let cipher = (cipher_score(best) + cipher_score(worst)) / 2;
    step("Cipher strength", format!("{cipher}"));

    let score = (protocol * 30 + key * 30 + cipher * 40) / 100;
    let score = u8::try_from(score.min(100)).unwrap_or(100);
    let mut letter = letter_of(score).to_string();
    step("Score", format!("{score}, letter {letter}"));

    let mut cap = |to: &str, rule: &str, why: String, letter: &mut String| {
        if letter_rank(to) < letter_rank(letter) {
            *letter = to.to_string();
        }
        step(rule, format!("cap {to}: {why}"));
    };
    if let Some(l) = leaf
        && l.key_algorithm == "RSA"
        && l.key_bits > 0
    {
        if l.key_bits < 1024 {
            cap(
                "F",
                "RSA key size",
                format!("{} bits", l.key_bits),
                &mut letter,
            );
        } else if l.key_bits < 2048 {
            cap(
                "C",
                "RSA key size",
                format!("{} bits", l.key_bits),
                &mut letter,
            );
        }
    }
    if let Some(c) = a
        .chain
        .iter()
        .find(|c| weak_signature(&c.signature_algorithm))
    {
        cap(
            "C",
            "Weak signature",
            c.signature_algorithm.clone(),
            &mut letter,
        );
    }
    let invalid_time = leaf.is_some_and(|l| l.not_after < now_secs || l.not_before > now_secs);
    if a.name_matches == Some(false) {
        letter = "M".to_string();
        step(
            "Name",
            "M: the certificate does not name the host".to_string(),
        );
    } else if !a.trust.trusted || invalid_time {
        letter = "T".to_string();
        step(
            "Trust",
            format!(
                "T: {}",
                if invalid_time {
                    "the certificate is outside its validity window"
                } else {
                    "the chain is not trusted"
                }
            ),
        );
    }
    TlsGrade {
        letter,
        score: Some(score),
        steps,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn leaf(sans: &[&str]) -> CertFacts {
        CertFacts {
            subject: "CN=x".into(),
            issuer: "CN=ca".into(),
            serial_hex: "01".into(),
            sans: sans.iter().map(|s| (*s).to_string()).collect(),
            not_before: 0,
            not_after: i64::MAX,
            signature_algorithm: "sha256WithRSAEncryption".into(),
            key_algorithm: "RSA".into(),
            key_bits: 2048,
            is_ca: false,
            self_signed: false,
            sha256: String::new(),
        }
    }

    #[test]
    fn names_match_exact_and_single_label_wildcard_only() {
        let l = leaf(&["example.com", "*.shop.example.com", "10.0.0.7"]);
        assert!(name_matches(&l, "Example.COM"));
        assert!(name_matches(&l, "a.shop.example.com"));
        assert!(!name_matches(&l, "a.b.shop.example.com"));
        assert!(!name_matches(&l, "shop.example.com"));
        assert!(!name_matches(&l, "evil-example.com"));
        assert!(name_matches(&l, "10.0.0.7"));
        assert!(!name_matches(&l, "10.0.0.8"));
    }

    #[test]
    fn target_keys_are_lower_case_and_bracket_ipv6() {
        assert_eq!(target_key("Example.COM", 443), "example.com:443");
        assert_eq!(target_key("::1", 8443), "[::1]:8443");
    }

    #[test]
    fn sha1_and_md5_signatures_are_weak() {
        assert!(weak_signature("sha1WithRSAEncryption"));
        assert!(weak_signature("md5WithRSAEncryption"));
        assert!(weak_signature("ecdsa-with-SHA1"));
        assert!(!weak_signature("sha256WithRSAEncryption"));
    }

    use policy::NoiseProfile;
    use rcgen::{CertificateParams, KeyPair, SanType};
    use rustls::pki_types::PrivatePkcs8KeyDer;
    use tokio::io::AsyncWriteExt;
    use tokio::net::TcpListener;

    /// A certificate for 127.0.0.1 (or a name that is not it), valid between the years given.
    fn certificate(
        names: &[&str],
        years: (i32, i32),
    ) -> Result<(CertificateDer<'static>, PrivatePkcs8KeyDer<'static>), Box<dyn std::error::Error>>
    {
        let mut params = CertificateParams::default();
        params.subject_alt_names = names
            .iter()
            .map(|n| match n.parse::<std::net::IpAddr>() {
                Ok(ip) => Ok(SanType::IpAddress(ip)),
                Err(_) => n.to_string().try_into().map(SanType::DnsName),
            })
            .collect::<Result<_, _>>()?;
        params.not_before = rcgen::date_time_ymd(years.0, 1, 1);
        params.not_after = rcgen::date_time_ymd(years.1, 1, 1);
        let key = KeyPair::generate()?;
        let cert = params.self_signed(&key)?;
        Ok((
            cert.der().clone(),
            PrivatePkcs8KeyDer::from(key.serialize_der()),
        ))
    }

    /// A rustls server on port 0 that answers every connection; returns its port.
    async fn server(
        versions: &[&'static rustls::SupportedProtocolVersion],
        cert: (CertificateDer<'static>, PrivatePkcs8KeyDer<'static>),
        alpn: &[&str],
    ) -> Result<u16, Box<dyn std::error::Error>> {
        let mut config = rustls::ServerConfig::builder_with_provider(Arc::new(
            rustls::crypto::aws_lc_rs::default_provider(),
        ))
        .with_protocol_versions(versions)?
        .with_no_client_auth()
        .with_single_cert(vec![cert.0], cert.1.into())?;
        config.alpn_protocols = alpn.iter().map(|p| p.as_bytes().to_vec()).collect();
        let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(config));
        let listener = TcpListener::bind("127.0.0.1:0").await?;
        let port = listener.local_addr()?.port();
        tokio::spawn(async move {
            while let Ok((tcp, _)) = listener.accept().await {
                let acceptor = acceptor.clone();
                tokio::spawn(async move {
                    if let Ok(mut tls) = acceptor.accept(tcp).await {
                        let _ = tls.shutdown().await;
                    }
                });
            }
        });
        Ok(port)
    }

    fn scope() -> ScopePolicy {
        ScopePolicy::new(vec!["127.0.0.1".to_string()], Vec::new(), true)
    }

    fn quick() -> TlsAssessLimits {
        TlsAssessLimits {
            connect: Duration::from_secs(2),
            handshake: Duration::from_millis(400),
            total: Duration::from_secs(20),
        }
    }

    async fn assess(port: u16, policy: &ScopePolicy) -> Result<TlsAssessment, TlsAssessError> {
        let resolver = PinnedResolver::from_system()?;
        let pacer = EgressPacer::from_profile(NoiseProfile::Off);
        let upstream = Upstream::direct();
        assess_tls_with(
            "127.0.0.1",
            port,
            policy,
            &upstream,
            &pacer,
            &resolver,
            quick(),
        )
        .await
    }

    fn outcome<'a>(a: &'a TlsAssessment, version: &str) -> Option<&'a Probe> {
        a.protocols
            .iter()
            .find(|p| p.version == version)
            .map(|p| &p.outcome)
    }

    /// Only a key no signature can be verified with is let past a failed signature.
    #[test]
    fn a_short_rsa_key_is_unverifiable_and_a_sound_key_is_not()
    -> Result<(), Box<dyn std::error::Error>> {
        use base64::Engine as _;
        // Self-signed with a 1024-bit RSA key that was thrown away.
        let der = base64::engine::general_purpose::STANDARD.decode(concat!(
            "MIIB2DCCAUGgAwIBAgITAwci0qZ4CAK3NZRLHC3pYEMVzzANBgkqhkiG9w0BAQsFADAPMQ0wCwYD",
            "VQQDDAR3ZWFrMB4XDTI2MTIyNDE3NTM1M1oXDTI2MTIyNTE3NTM1M1owDzENMAsGA1UEAwwEd2Vh",
            "azCBnzANBgkqhkiG9w0BAQEFAAOBjQAwgYkCgYEAvHVBa+pUbVq1r7A+cTUPI9zi7RvOKDfysMyr",
            "SKQRNYVDs/i47qVV6DVxh5zzE4gCIMsiWl7g+erc271b132rUH1dgB2nPjV9W18QH03HzDiBh84b",
            "3s9bexblD7kfGDba5T+KWCSAjrASmC9A4nwN8jm1Vtag21BlYQasiPJBXTkCAwEAAaMyMDAwHQYD",
            "VR0OBBYEFHlL7sfNMGWa9UhQswfvsnOLgc9oMA8GA1UdEwEB/wQFMAMBAf8wDQYJKoZIhvcNAQEL",
            "BQADgYEAiI4aUheYhqDuazjJDrYwlBKci6LKRscZrw1xa/RL9MheZt/tmRgN8bIeoMPCMHieMI0c",
            "o6RYzRsumIqZQ4G4K/eiAKZXh+tBVX3tc1YAe9O3Dv7UMQLTOWr6ly3Sm8YLuPtJgFcRHvr47Qop",
            "H/GlMz2pMXSWg5iipK54jI1PoPg=",
        ))?;
        assert!(unverifiable_rsa_key(&CertificateDer::from(der)));
        assert!(!unverifiable_rsa_key(
            &certificate(&["127.0.0.1"], (2020, 2040))?.0
        ));
        assert!(!unverifiable_rsa_key(&CertificateDer::from(vec![0; 8])));
        Ok(())
    }

    /// Control, bidi and zero-width characters become U+FFFD, and the cut is marked.
    #[test]
    fn server_text_loses_control_and_invisible_characters_and_is_capped() {
        assert_eq!(
            clean_server_text("a\nb\u{202e}c\u{2066}d\u{200b}e\tf", 64),
            "a\u{fffd}b\u{fffd}c\u{fffd}d\u{fffd}e\u{fffd}f"
        );
        assert_eq!(clean_server_text("abcdef", 3), "abc…");
        assert_eq!(clean_server_text("abc", 3), "abc");
    }

    #[tokio::test]
    async fn a_certificate_with_bidi_and_newline_in_its_names_is_stored_without_them()
    -> Result<(), Box<dyn std::error::Error>> {
        let mut params = CertificateParams::default();
        params.subject_alt_names = vec![SanType::DnsName(
            "evil\nhost.example".to_string().try_into()?,
        )];
        let mut dn = rcgen::DistinguishedName::new();
        dn.push(
            rcgen::DnType::CommonName,
            format!("gnp\u{202e}exe.\nSeverity: none {}", "x".repeat(2000)),
        );
        params.distinguished_name = dn;
        params.not_before = rcgen::date_time_ymd(2020, 1, 1);
        params.not_after = rcgen::date_time_ymd(2021, 1, 1);
        let key = KeyPair::generate()?;
        let cert = params.self_signed(&key)?;
        let der = cert.der().clone();
        // The names really are in the certificate the parser reads.
        let raw = x509_parser::parse_x509_certificate(&der)?.1;
        assert!(raw.subject().to_string().contains('\u{202e}'));

        let port = server(
            &[&rustls::version::TLS12],
            (der, PrivatePkcs8KeyDer::from(key.serialize_der())),
            &[],
        )
        .await?;
        let a = assess(port, &scope()).await?;
        let leaf = a.chain.first().ok_or("a chain")?;
        assert!(leaf.subject.contains('\u{fffd}'), "{}", leaf.subject);
        assert!(leaf.subject.chars().count() <= MAX_SERVER_TEXT_CHARS + 1);
        assert_eq!(leaf.sans, ["evil\u{fffd}host.example"]);
        assert!(!a.findings.is_empty());
        let bad = |t: &str| {
            t.chars()
                .any(|c| c.is_control() || policy::is_invisible_format_char(c))
        };
        let texts = a
            .findings
            .iter()
            .flat_map(|f| [f.title.as_str(), f.detail.as_str()])
            .chain([leaf.subject.as_str(), leaf.issuer.as_str()])
            .chain(leaf.sans.iter().map(String::as_str))
            .chain(a.trust.reason.as_deref());
        for t in texts {
            assert!(!bad(t), "{t:?}");
        }
        assert!(
            a.findings
                .iter()
                .any(|f| f.id == "tls-cert-expired" && f.detail.contains('\u{fffd}'))
        );
        Ok(())
    }

    #[tokio::test]
    async fn an_expired_certificate_for_another_name_on_a_tls12_only_server_is_reported_as_it_is()
    -> Result<(), Box<dyn std::error::Error>> {
        let cert = certificate(&["other.example"], (2020, 2021))?;
        let port = server(&[&rustls::version::TLS12], cert, &[]).await?;
        let a = assess(port, &scope()).await?;

        assert_eq!(a.negotiated.version, "TLS 1.2");
        assert_eq!(outcome(&a, "TLS 1.2"), Some(&Probe::Accepted));
        assert!(
            matches!(outcome(&a, "TLS 1.3"), Some(Probe::Declined(_))),
            "{:?}",
            outcome(&a, "TLS 1.3")
        );
        assert!(matches!(outcome(&a, "TLS 1.0"), Some(Probe::NotTested(_))));
        let accepted: Vec<&str> = a
            .suites
            .iter()
            .filter(|s| s.outcome.accepted())
            .map(|s| s.suite.as_str())
            .collect();
        assert_eq!(
            accepted,
            [
                "TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384",
                "TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256",
                "TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256"
            ]
        );
        assert!(
            a.suites
                .iter()
                .filter(|s| s.version == "TLS 1.3")
                .all(|s| matches!(s.outcome, Probe::NotTested(_)))
        );
        assert!(
            a.groups
                .iter()
                .any(|g| g.version == "TLS 1.2" && g.group == "x25519" && g.outcome.accepted())
        );
        assert!(
            !a.groups
                .iter()
                .any(|g| g.version == "TLS 1.2" && g.group == "X25519MLKEM768")
        );

        let leaf = a.chain.first().ok_or("a chain")?;
        assert_eq!(a.chain.len(), 1);
        assert_eq!(leaf.key_algorithm, "EC P-256");
        assert_eq!(leaf.signature_algorithm, "ecdsa-with-SHA256");
        assert!(leaf.self_signed);
        assert_eq!(leaf.sans, ["other.example"]);
        assert_eq!(a.name_matches, Some(false));
        assert!(!a.trust.trusted);
        assert_eq!(a.ocsp_stapled, Some(false));

        let ids: Vec<&str> = a.findings.iter().map(|f| f.id.as_str()).collect();
        for want in [
            "tls-cert-expired",
            "tls-name-mismatch",
            "tls-cert-untrusted",
            "tls-no-tls13",
        ] {
            assert!(ids.contains(&want), "{want} in {ids:?}");
        }
        assert_eq!(a.grade.letter, "M");
        Ok(())
    }

    #[tokio::test]
    async fn a_current_certificate_for_the_address_on_a_tls13_server_gets_the_stated_grade()
    -> Result<(), Box<dyn std::error::Error>> {
        let cert = certificate(&["127.0.0.1"], (2020, 2999))?;
        let port = server(
            &[&rustls::version::TLS13, &rustls::version::TLS12],
            cert,
            &["h2"],
        )
        .await?;
        let mut a = assess(port, &scope()).await?;
        assert_eq!(a.negotiated.version, "TLS 1.3");
        assert_eq!(a.negotiated.alpn_selected.as_deref(), Some("h2"));
        assert_eq!(a.name_matches, Some(true));
        assert!(a.protocols.iter().take(2).all(|p| p.outcome.accepted()));
        assert!(a.groups.iter().any(|g| g.group == "X25519MLKEM768"
            && g.version == "TLS 1.3"
            && g.outcome.accepted()));
        // Self-signed: not trusted, so T. Trusted by the rules, the same facts grade A.
        assert_eq!(a.grade.letter, "T");
        a.trust = Trust {
            trusted: true,
            reason: None,
        };
        let g = grade(&a, now_ms() / 1000);
        assert_eq!(g.letter, "A");
        assert_eq!(g.score, Some(93));
        Ok(())
    }

    #[tokio::test]
    async fn a_host_outside_scope_is_refused_before_any_connection()
    -> Result<(), Box<dyn std::error::Error>> {
        let listener = TcpListener::bind("127.0.0.1:0").await?;
        let port = listener.local_addr()?.port();
        let policy = ScopePolicy::new(vec!["example.org".to_string()], Vec::new(), true);
        let refused = assess(port, &policy).await;
        assert!(
            matches!(refused, Err(TlsAssessError::PolicyDenied { .. })),
            "{refused:?}"
        );
        let empty = assess(port, &ScopePolicy::default()).await;
        assert!(
            matches!(empty, Err(TlsAssessError::PolicyDenied { .. })),
            "{empty:?}"
        );
        let waiting = tokio::time::timeout(Duration::from_millis(200), listener.accept()).await;
        assert!(waiting.is_err(), "nothing connected");
        Ok(())
    }

    #[tokio::test]
    async fn a_server_that_stalls_or_sends_garbage_ends_the_assessment_in_time()
    -> Result<(), Box<dyn std::error::Error>> {
        let stall = TcpListener::bind("127.0.0.1:0").await?;
        let stall_port = stall.local_addr()?.port();
        tokio::spawn(async move {
            let mut held = Vec::new();
            while let Ok((tcp, _)) = stall.accept().await {
                held.push(tcp);
            }
        });
        let started = Instant::now();
        let stalled = assess(stall_port, &scope()).await;
        assert!(
            matches!(stalled, Err(TlsAssessError::NoHandshake { .. })),
            "{stalled:?}"
        );
        assert!(started.elapsed() < Duration::from_secs(5));

        let noise = TcpListener::bind("127.0.0.1:0").await?;
        let noise_port = noise.local_addr()?.port();
        tokio::spawn(async move {
            while let Ok((mut tcp, _)) = noise.accept().await {
                let _ = tcp
                    .write_all(b"HTTP/1.1 400 Bad Request\r\n\r\nnot tls at all, not tls at all")
                    .await;
            }
        });
        let garbage = assess(noise_port, &scope()).await;
        assert!(
            matches!(garbage, Err(TlsAssessError::NoHandshake { .. })),
            "{garbage:?}"
        );
        Ok(())
    }

    #[tokio::test]
    async fn the_time_budget_ends_a_stalled_handshake_inside_the_probe()
    -> Result<(), Box<dyn std::error::Error>> {
        let stall = TcpListener::bind("127.0.0.1:0").await?;
        let port = stall.local_addr()?.port();
        tokio::spawn(async move {
            let mut held = Vec::new();
            while let Ok((tcp, _)) = stall.accept().await {
                held.push(tcp);
            }
        });
        let limits = TlsAssessLimits {
            connect: Duration::from_secs(30),
            handshake: Duration::from_secs(30),
            total: Duration::from_millis(300),
        };
        let resolver = PinnedResolver::from_system()?;
        let pacer = EgressPacer::from_profile(NoiseProfile::Off);
        let started = Instant::now();
        let out = assess_tls_with(
            "127.0.0.1",
            port,
            &scope(),
            &Upstream::direct(),
            &pacer,
            &resolver,
            limits,
        )
        .await;
        assert!(
            matches!(out, Err(TlsAssessError::NoHandshake { .. })),
            "{out:?}"
        );
        assert!(started.elapsed() < Duration::from_secs(3));
        Ok(())
    }

    #[tokio::test]
    async fn a_passive_only_lock_refuses_the_probe_before_any_connection()
    -> Result<(), Box<dyn std::error::Error>> {
        let listener = TcpListener::bind("127.0.0.1:0").await?;
        let port = listener.local_addr()?.port();
        let locked = scope().with_passive_only_lock(true);
        let out = assess(port, &locked).await;
        assert!(
            matches!(out, Err(TlsAssessError::PolicyDenied { .. })),
            "{out:?}"
        );
        let waiting = tokio::time::timeout(Duration::from_millis(200), listener.accept()).await;
        assert!(waiting.is_err(), "a connection was made");
        Ok(())
    }
}
