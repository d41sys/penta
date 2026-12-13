//! Persistent per-workspace CA certificate, dynamic host leaf certificate minting via `rcgen`,
//! and upstream mTLS client certificate import/validation (PEM & PKCS#12).

use std::collections::{HashMap, VecDeque};
use std::fs;
use std::io::Write;
use std::net::{IpAddr, Ipv6Addr};
use std::path::Path;
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime};

use base64::Engine as _;
use p12_keystore::{Certificate as P12Certificate, Pkcs12Archive};
use rcgen::{
    BasicConstraints, Certificate, CertificateParams, DistinguishedName, DnType,
    ExtendedKeyUsagePurpose, IsCa, KeyPair, KeyUsagePurpose,
};
use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{
    CertificateDer, PrivateKeyDer, PrivatePkcs1KeyDer, PrivatePkcs8KeyDer, PrivateSec1KeyDer,
};
use rustls::sign::CertifiedKey;
use rustls::{ClientConfig, RootCertStore, ServerConfig};
use sha2::{Digest, Sha256};
use thiserror::Error;
use zeroize::Zeroizing;

const MAX_CACHED_LEAF_CERTS: usize = 512;
const CLOCK_SKEW_BACKDATE_SECS: u64 = 3600;
const ROOT_CA_VALIDITY_SECS: u64 = 5 * 365 * 86_400;
const LEAF_CERT_VALIDITY_SECS: u64 = 390 * 86_400;
/// Maximum accepted size for untrusted PEM or PKCS#12 client identity inputs (1 MiB).
pub const MAX_CLIENT_CERT_INPUT_BYTES: usize = 1024 * 1024;
/// Maximum number of certificates accepted in a single client certificate chain.
pub const MAX_CLIENT_CERT_CHAIN_LEN: usize = 16;
/// CA certificate file written by [`WorkspaceCa::load_or_generate`]; import it to trust the proxy.
pub const CA_CERT_FILE: &str = "penta-proxy-ca.pem";
const CA_KEY_FILE: &str = "penta-proxy-ca.key.pem";
/// Host the proxy answers itself, without contacting any upstream or recording traffic:
/// `http://penta/` links to the CA certificate, `http://penta/cert` downloads it.
pub const CA_DOWNLOAD_HOST: &str = "penta";
/// Address of the CA download page for clients using the proxy.
pub const CA_DOWNLOAD_URL: &str = "http://penta/";
const CA_DOWNLOAD_FILENAME: &str = "penta-ca.der";
const CA_DOWNLOAD_PAGE: &str = "<!doctype html><html><head><meta charset=\"utf-8\"><title>Penta CA certificate</title></head><body><h1>Penta proxy</h1><p><a href=\"/cert\">Download the CA certificate</a> (penta-ca.der) and trust it to inspect HTTPS through this proxy.</p></body></html>";

/// Response for a request to [`CA_DOWNLOAD_HOST`]; see [`WorkspaceCa::download`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CaDownload {
    pub status: u16,
    pub content_type: &'static str,
    /// `Content-Disposition` value when the body is a file download.
    pub disposition: Option<String>,
    pub body: Vec<u8>,
}

/// Encoding for [`WorkspaceCa::export_certificate`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CaCertFormat {
    Pem,
    Der,
}

#[derive(Debug, Error)]
pub enum CaError {
    #[error("certificate generation error: {0}")]
    Rcgen(#[from] rcgen::Error),
    #[error("rustls configuration error: {0}")]
    Rustls(#[from] rustls::Error),
    #[error("invalid host for leaf certificate: {0}")]
    InvalidHost(String),
    #[error("CA file error: {0}")]
    Io(#[from] std::io::Error),
    #[error("stored CA certificate is unreadable: {0}")]
    StoredCert(String),
    #[error("client certificate error: {0}")]
    ClientCert(#[from] ClientCertError),
}

/// Typed errors returned when importing or validating upstream mTLS client certificates.
///
/// Error messages never include raw private key bytes, PEM material, or passphrases.
#[derive(Debug, Error)]
pub enum ClientCertError {
    #[error("client certificate input too large ({bytes} bytes, max {max} bytes)")]
    InputTooLarge { bytes: usize, max: usize },
    #[error("empty client certificate input: {0}")]
    EmptyInput(&'static str),
    #[error("invalid PEM encoding: {0}")]
    InvalidPem(String),
    #[error(
        "encrypted PEM private keys are unsupported; use PKCS#12 (.p12/.pfx) or unencrypted PEM"
    )]
    EncryptedPemUnsupported,
    #[error("missing X.509 certificate in client identity")]
    MissingCertificate,
    #[error("missing private key in client identity")]
    MissingPrivateKey,
    #[error("multiple private keys found in PEM input; provide exactly one key")]
    MultiplePrivateKeys,
    #[error("certificate chain too long ({count} certs, max {max})")]
    ChainTooLong { count: usize, max: usize },
    #[error("invalid PKCS#12 passphrase or MAC verification failed")]
    InvalidPkcs12Password,
    #[error("malformed or unsupported PKCS#12 archive: {0}")]
    InvalidPkcs12(String),
    #[error("invalid X.509 certificate DER: {0}")]
    InvalidCertificate(String),
    #[error("invalid private key DER: {0}")]
    InvalidPrivateKey(String),
    #[error("private key does not match leaf certificate public key")]
    KeyCertificateMismatch,
    #[error("rustls client TLS configuration error: {0}")]
    Rustls(#[from] rustls::Error),
}

/// Wire encoding format of an imported mTLS client private key.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PrivateKeyFormat {
    Pkcs8,
    Pkcs1,
    Sec1,
}

/// Zeroizing, Debug-redacted wrapper for PKCS#12 passphrases.
#[derive(Clone, PartialEq, Eq)]
pub struct ClientCertPassphrase(Zeroizing<String>);

impl ClientCertPassphrase {
    #[must_use]
    pub fn new(passphrase: impl Into<String>) -> Self {
        Self(Zeroizing::new(passphrase.into()))
    }

    #[must_use]
    pub fn as_str(&self) -> &str {
        self.0.as_str()
    }
}

impl From<String> for ClientCertPassphrase {
    fn from(value: String) -> Self {
        Self::new(value)
    }
}

impl From<&str> for ClientCertPassphrase {
    fn from(value: &str) -> Self {
        Self::new(value)
    }
}

impl std::fmt::Debug for ClientCertPassphrase {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("ClientCertPassphrase([REDACTED])")
    }
}

/// Validated upstream mTLS client certificate chain and zeroized private key.
///
/// The private key DER buffer is wrapped in [`Zeroizing`] so key material is scrubbed
/// on drop, and [`std::fmt::Debug`] always prints `[REDACTED]` for private key fields.
pub struct ClientIdentity {
    cert_chain: Vec<CertificateDer<'static>>,
    private_key_der: Zeroizing<Vec<u8>>,
    key_format: PrivateKeyFormat,
    leaf_subject: String,
    leaf_sha256: String,
}

impl std::fmt::Debug for ClientIdentity {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ClientIdentity")
            .field("cert_chain_len", &self.cert_chain.len())
            .field("leaf_subject", &self.leaf_subject)
            .field("leaf_sha256", &self.leaf_sha256)
            .field("key_format", &self.key_format)
            .field("private_key", &"[REDACTED]")
            .finish()
    }
}

impl ClientIdentity {
    /// Import a client identity from separate PEM certificate chain and PEM private key buffers.
    ///
    /// Supports PKCS#8 (`PRIVATE KEY`), PKCS#1 (`RSA PRIVATE KEY`), and SEC1 (`EC PRIVATE KEY`).
    pub fn from_pem(cert_pem: &[u8], key_pem: &[u8]) -> Result<Self, ClientCertError> {
        check_input_bounds(cert_pem, "certificate PEM")?;
        check_input_bounds(key_pem, "private key PEM")?;
        reject_encrypted_pem(key_pem)?;

        let certs = parse_pem_certificates(cert_pem)?;
        let (key_format, key_der) = parse_single_pem_private_key(key_pem)?;
        Self::from_validated_parts(certs, key_format, key_der)
    }

    /// Import a client identity from a single combined PEM buffer containing both the
    /// certificate chain and one unencrypted private key.
    pub fn from_combined_pem(combined_pem: &[u8]) -> Result<Self, ClientCertError> {
        check_input_bounds(combined_pem, "combined PEM")?;
        reject_encrypted_pem(combined_pem)?;

        let certs = parse_pem_certificates(combined_pem)?;
        let (key_format, key_der) = parse_single_pem_private_key(combined_pem)?;
        Self::from_validated_parts(certs, key_format, key_der)
    }

    /// Import a client identity from a PKCS#12 (`.p12` / `.pfx`) archive protected by `password`.
    pub fn from_pkcs12(pkcs12_der: &[u8], password: &str) -> Result<Self, ClientCertError> {
        let passphrase = ClientCertPassphrase::new(password);
        Self::from_pkcs12_with_passphrase(pkcs12_der, &passphrase)
    }

    /// Import a client identity from a PKCS#12 (`.p12` / `.pfx`) archive using a zeroizing passphrase.
    pub fn from_pkcs12_with_passphrase(
        pkcs12_der: &[u8],
        passphrase: &ClientCertPassphrase,
    ) -> Result<Self, ClientCertError> {
        check_input_bounds(pkcs12_der, "PKCS#12 archive")?;

        let archive =
            Pkcs12Archive::from_pkcs12(pkcs12_der, passphrase.as_str()).map_err(map_p12_error)?;

        if archive.keys.is_empty() {
            return Err(ClientCertError::MissingPrivateKey);
        }
        if archive.certs.is_empty() {
            return Err(ClientCertError::MissingCertificate);
        }
        if archive.certs.len() > MAX_CLIENT_CERT_CHAIN_LEN {
            return Err(ClientCertError::ChainTooLong {
                count: archive.certs.len(),
                max: MAX_CLIENT_CERT_CHAIN_LEN,
            });
        }
        if archive.keys.len() > MAX_CLIENT_CERT_CHAIN_LEN {
            return Err(ClientCertError::InvalidPkcs12(format!(
                "PKCS#12 archive contains {} private keys (maximum {})",
                archive.keys.len(),
                MAX_CLIENT_CERT_CHAIN_LEN
            )));
        }

        // First attempt to match a key bag to its certificate bag via localKeyId.
        let mut last_err: Option<ClientCertError> = None;
        for key_bag in &archive.keys {
            let key_der = Zeroizing::new(key_bag.key.as_der().to_vec());
            let matched_leaf = key_bag.local_key_id.as_ref().and_then(|key_id| {
                archive.certs.iter().find(|cert_bag| {
                    cert_bag
                        .local_key_id
                        .as_deref()
                        .is_some_and(|cid| cid == key_id.as_ref())
                })
            });

            if let Some(leaf_bag) = matched_leaf {
                let chain = build_p12_cert_chain(leaf_bag, &archive.certs)?;
                match Self::from_validated_parts(chain, PrivateKeyFormat::Pkcs8, key_der) {
                    Ok(identity) => return Ok(identity),
                    Err(err) => last_err = Some(err),
                }
            }
        }

        // Fallback for PKCS#12 archives without matching localKeyId attributes: pair key & leaf by public key match.
        for key_bag in &archive.keys {
            for cert_bag in &archive.certs {
                let key_der = Zeroizing::new(key_bag.key.as_der().to_vec());
                let chain = build_p12_cert_chain(cert_bag, &archive.certs)?;
                match Self::from_validated_parts(chain, PrivateKeyFormat::Pkcs8, key_der) {
                    Ok(identity) => return Ok(identity),
                    Err(err) => last_err = Some(err),
                }
            }
        }

        Err(last_err.unwrap_or(ClientCertError::KeyCertificateMismatch))
    }

    fn from_validated_parts(
        cert_chain: Vec<CertificateDer<'static>>,
        key_format: PrivateKeyFormat,
        private_key_der: Zeroizing<Vec<u8>>,
    ) -> Result<Self, ClientCertError> {
        if cert_chain.is_empty() {
            return Err(ClientCertError::MissingCertificate);
        }
        if cert_chain.len() > MAX_CLIENT_CERT_CHAIN_LEN {
            return Err(ClientCertError::ChainTooLong {
                count: cert_chain.len(),
                max: MAX_CLIENT_CERT_CHAIN_LEN,
            });
        }
        if private_key_der.is_empty() {
            return Err(ClientCertError::MissingPrivateKey);
        }

        let mut leaf_subject = String::new();
        for (idx, cert) in cert_chain.iter().enumerate() {
            let parsed = P12Certificate::from_der(cert.as_ref())
                .map_err(|e| ClientCertError::InvalidCertificate(e.to_string()))?;
            if idx == 0 {
                leaf_subject = parsed.subject().to_string();
            }
        }

        let provider = rustls::crypto::aws_lc_rs::default_provider();
        let rustls_key = build_private_key_der(key_format, &private_key_der);
        let certified = CertifiedKey::from_der(cert_chain.clone(), rustls_key, &provider)
            .map_err(map_certified_key_error)?;
        certified
            .keys_match()
            .map_err(|_| ClientCertError::KeyCertificateMismatch)?;

        let leaf_sha256 = hex::encode(Sha256::digest(cert_chain[0].as_ref()));

        Ok(Self {
            cert_chain,
            private_key_der,
            key_format,
            leaf_subject,
            leaf_sha256,
        })
    }

    #[must_use]
    pub fn cert_chain(&self) -> &[CertificateDer<'static>] {
        &self.cert_chain
    }

    #[must_use]
    pub fn cert_chain_len(&self) -> usize {
        self.cert_chain.len()
    }

    #[must_use]
    pub fn key_format(&self) -> PrivateKeyFormat {
        self.key_format
    }

    #[must_use]
    pub fn leaf_subject(&self) -> &str {
        &self.leaf_subject
    }

    #[must_use]
    pub fn leaf_sha256(&self) -> &str {
        &self.leaf_sha256
    }

    /// Construct a fresh `rustls::pki_types::PrivateKeyDer` for TLS handshake configuration.
    #[must_use]
    pub fn to_private_key_der(&self) -> PrivateKeyDer<'static> {
        build_private_key_der(self.key_format, &self.private_key_der)
    }
}

/// Configuration for upstream TLS client connections, supporting mTLS client certificates
/// and additional trusted root CAs (e.g., private corporate/lab CAs).
#[derive(Clone, Default)]
pub struct UpstreamTlsConfig {
    pub client_identity: Option<Arc<ClientIdentity>>,
    pub extra_root_certs: Vec<CertificateDer<'static>>,
}

impl std::fmt::Debug for UpstreamTlsConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("UpstreamTlsConfig")
            .field("client_identity", &self.client_identity)
            .field("extra_root_cert_count", &self.extra_root_certs.len())
            .finish()
    }
}

impl UpstreamTlsConfig {
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.client_identity.is_none() && self.extra_root_certs.is_empty()
    }

    #[must_use]
    pub fn with_client_identity(mut self, identity: Arc<ClientIdentity>) -> Self {
        self.client_identity = Some(identity);
        self
    }

    #[must_use]
    pub fn with_extra_root_ca_der(mut self, cert_der: CertificateDer<'static>) -> Self {
        self.extra_root_certs.push(cert_der);
        self
    }

    /// Parse one or more PEM-encoded root CA certificates and trust them in addition to
    /// `webpki-roots` for upstream server verification.
    pub fn with_extra_root_ca_pem(mut self, ca_pem: &[u8]) -> Result<Self, ClientCertError> {
        check_input_bounds(ca_pem, "root CA PEM")?;
        let certs = parse_pem_certificates(ca_pem)?;
        for cert in &certs {
            P12Certificate::from_der(cert.as_ref())
                .map_err(|e| ClientCertError::InvalidCertificate(e.to_string()))?;
        }
        self.extra_root_certs.extend(certs);
        Ok(self)
    }

    /// Build a `rustls::ClientConfig` enforcing server verification and optional mTLS client auth.
    pub fn build_rustls_client_config(&self) -> Result<Arc<ClientConfig>, ClientCertError> {
        self.build_rustls_client_config_alpn(&[])
    }

    /// Build a `rustls::ClientConfig` enforcing server verification, optional mTLS client auth,
    /// and custom ALPN protocols (e.g. `&[b"h2", b"http/1.1"]`).
    pub fn build_rustls_client_config_alpn(
        &self,
        alpn: &[&[u8]],
    ) -> Result<Arc<ClientConfig>, ClientCertError> {
        let mut root_store = RootCertStore::empty();
        root_store.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
        for cert in &self.extra_root_certs {
            root_store
                .add(cert.clone())
                .map_err(|e| ClientCertError::InvalidCertificate(e.to_string()))?;
        }

        let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
        let builder = ClientConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()?
            .with_root_certificates(root_store);

        let mut config = if let Some(ref identity) = self.client_identity {
            builder.with_client_auth_cert(
                identity.cert_chain().to_vec(),
                identity.to_private_key_der(),
            )?
        } else {
            builder.with_no_client_auth()
        };
        config.alpn_protocols = alpn.iter().map(|p| p.to_vec()).collect();
        Ok(Arc::new(config))
    }
}

fn check_input_bounds(bytes: &[u8], label: &'static str) -> Result<(), ClientCertError> {
    if bytes.is_empty() {
        return Err(ClientCertError::EmptyInput(label));
    }
    if bytes.len() > MAX_CLIENT_CERT_INPUT_BYTES {
        return Err(ClientCertError::InputTooLarge {
            bytes: bytes.len(),
            max: MAX_CLIENT_CERT_INPUT_BYTES,
        });
    }
    Ok(())
}

fn reject_encrypted_pem(pem_bytes: &[u8]) -> Result<(), ClientCertError> {
    let text = String::from_utf8_lossy(pem_bytes);
    if text.contains("BEGIN ENCRYPTED PRIVATE KEY")
        || text.contains("Proc-Type: 4,ENCRYPTED")
        || text.contains("DEK-Info:")
    {
        return Err(ClientCertError::EncryptedPemUnsupported);
    }
    Ok(())
}

fn parse_pem_certificates(
    pem_bytes: &[u8],
) -> Result<Vec<CertificateDer<'static>>, ClientCertError> {
    let mut certs = Vec::new();
    for item in CertificateDer::pem_slice_iter(pem_bytes) {
        let cert = item.map_err(|e| ClientCertError::InvalidPem(e.to_string()))?;
        if certs.len() >= MAX_CLIENT_CERT_CHAIN_LEN {
            return Err(ClientCertError::ChainTooLong {
                count: certs.len() + 1,
                max: MAX_CLIENT_CERT_CHAIN_LEN,
            });
        }
        certs.push(cert);
    }
    if certs.is_empty() {
        return Err(ClientCertError::MissingCertificate);
    }
    Ok(certs)
}

fn parse_single_pem_private_key(
    pem_bytes: &[u8],
) -> Result<(PrivateKeyFormat, Zeroizing<Vec<u8>>), ClientCertError> {
    let mut found: Option<(PrivateKeyFormat, Zeroizing<Vec<u8>>)> = None;
    for item in PrivateKeyDer::pem_slice_iter(pem_bytes) {
        let key = item.map_err(|e| ClientCertError::InvalidPem(e.to_string()))?;
        if found.is_some() {
            return Err(ClientCertError::MultiplePrivateKeys);
        }
        let (fmt, der_bytes) = match key {
            PrivateKeyDer::Pkcs8(k) => (
                PrivateKeyFormat::Pkcs8,
                Zeroizing::new(k.secret_pkcs8_der().to_vec()),
            ),
            PrivateKeyDer::Pkcs1(k) => (
                PrivateKeyFormat::Pkcs1,
                Zeroizing::new(k.secret_pkcs1_der().to_vec()),
            ),
            PrivateKeyDer::Sec1(k) => (
                PrivateKeyFormat::Sec1,
                Zeroizing::new(k.secret_sec1_der().to_vec()),
            ),
            _ => {
                return Err(ClientCertError::InvalidPrivateKey(
                    "unsupported private key format".to_string(),
                ));
            }
        };
        found = Some((fmt, der_bytes));
    }
    found.ok_or(ClientCertError::MissingPrivateKey)
}

fn build_private_key_der(
    format: PrivateKeyFormat,
    der: &Zeroizing<Vec<u8>>,
) -> PrivateKeyDer<'static> {
    match format {
        PrivateKeyFormat::Pkcs8 => PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(der.to_vec())),
        PrivateKeyFormat::Pkcs1 => PrivateKeyDer::Pkcs1(PrivatePkcs1KeyDer::from(der.to_vec())),
        PrivateKeyFormat::Sec1 => PrivateKeyDer::Sec1(PrivateSec1KeyDer::from(der.to_vec())),
    }
}

fn build_p12_cert_chain(
    leaf: &p12_keystore::CertificateBag,
    all_certs: &[p12_keystore::CertificateBag],
) -> Result<Vec<CertificateDer<'static>>, ClientCertError> {
    let mut chain = vec![CertificateDer::from(leaf.cert.as_der().to_vec())];
    let mut current = &leaf.cert;

    while current.subject() != current.issuer() && chain.len() <= MAX_CLIENT_CERT_CHAIN_LEN {
        let Some(issuer) = all_certs.iter().find(|candidate| {
            candidate.cert.subject() == current.issuer()
                && !chain
                    .iter()
                    .any(|existing| existing.as_ref() == candidate.cert.as_der())
        }) else {
            break;
        };
        chain.push(CertificateDer::from(issuer.cert.as_der().to_vec()));
        current = &issuer.cert;
    }

    if chain.len() > MAX_CLIENT_CERT_CHAIN_LEN {
        return Err(ClientCertError::ChainTooLong {
            count: chain.len(),
            max: MAX_CLIENT_CERT_CHAIN_LEN,
        });
    }
    Ok(chain)
}

fn map_p12_error(err: p12_keystore::error::Error) -> ClientCertError {
    match err {
        p12_keystore::error::Error::MacError(_)
        | p12_keystore::error::Error::UnpadError
        | p12_keystore::error::Error::Pkcs5Error(_) => ClientCertError::InvalidPkcs12Password,
        other => ClientCertError::InvalidPkcs12(other.to_string()),
    }
}

fn map_certified_key_error(err: rustls::Error) -> ClientCertError {
    match err {
        rustls::Error::InconsistentKeys(_) => ClientCertError::KeyCertificateMismatch,
        other => ClientCertError::InvalidPrivateKey(other.to_string()),
    }
}

struct LeafCertCache {
    entries: HashMap<String, Arc<ServerConfig>>,
    order: VecDeque<String>,
    max_entries: usize,
}

impl LeafCertCache {
    fn new(max_entries: usize) -> Self {
        Self {
            entries: HashMap::new(),
            order: VecDeque::new(),
            max_entries: max_entries.max(1),
        }
    }

    fn get(&self, key: &str) -> Option<Arc<ServerConfig>> {
        self.entries.get(key).map(Arc::clone)
    }

    fn insert(&mut self, key: String, cfg: Arc<ServerConfig>) {
        if let Some(slot) = self.entries.get_mut(&key) {
            *slot = cfg;
            return;
        }
        while self.entries.len() >= self.max_entries {
            if let Some(oldest) = self.order.pop_front() {
                self.entries.remove(&oldest);
            } else {
                break;
            }
        }
        self.order.push_back(key.clone());
        self.entries.insert(key, cfg);
    }

    #[cfg(test)]
    fn len(&self) -> usize {
        self.entries.len()
    }
}

/// Workspace Certificate Authority used by the built-in MITM proxy.
pub struct WorkspaceCa {
    ca_cert: Certificate,
    ca_key: KeyPair,
    /// The exact certificate clients trust; `ca_cert` is only used to sign leaves.
    ca_der: CertificateDer<'static>,
    ca_pem: String,
    leaf_cache: Mutex<LeafCertCache>,
}

impl std::fmt::Debug for WorkspaceCa {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("WorkspaceCa").finish_non_exhaustive()
    }
}

impl WorkspaceCa {
    /// Generate a fresh per-workspace ECDSA CA certificate (never shared across workspaces).
    pub fn generate(workspace_name: &str) -> Result<Self, CaError> {
        let now = SystemTime::now();
        let not_before = now
            .checked_sub(Duration::from_secs(CLOCK_SKEW_BACKDATE_SECS))
            .unwrap_or(now);
        let not_after = now
            .checked_add(Duration::from_secs(ROOT_CA_VALIDITY_SECS))
            .unwrap_or(now);

        let mut params = CertificateParams::default();
        params.not_before = not_before.into();
        params.not_after = not_after.into();
        params.is_ca = IsCa::Ca(BasicConstraints::Constrained(0));
        params.key_usages = vec![KeyUsagePurpose::KeyCertSign, KeyUsagePurpose::CrlSign];
        let mut dn = DistinguishedName::new();
        dn.push(
            DnType::CommonName,
            format!("Penta Workspace CA ({workspace_name})"),
        );
        dn.push(DnType::OrganizationName, "Penta Local Proxy");
        params.distinguished_name = dn;

        let ca_key = KeyPair::generate()?;
        let ca_cert = params.self_signed(&ca_key)?;
        let ca_pem = ca_cert.pem();

        Ok(Self {
            ca_der: ca_cert.der().clone(),
            ca_cert,
            ca_key,
            ca_pem,
            leaf_cache: Mutex::new(LeafCertCache::new(MAX_CACHED_LEAF_CERTS)),
        })
    }

    /// Load the CA stored in `dir`, or generate one and store it there, so the CA a browser
    /// or OS trusts stays the same across proxy restarts. The private key is written owner-only.
    pub fn load_or_generate(dir: &Path, workspace_name: &str) -> Result<Self, CaError> {
        let cert_path = dir.join(CA_CERT_FILE);
        let key_path = dir.join(CA_KEY_FILE);
        if cert_path.is_file() && key_path.is_file() {
            return Self::from_pem(
                &fs::read_to_string(&cert_path)?,
                &fs::read_to_string(&key_path)?,
            );
        }
        let ca = Self::generate(workspace_name)?;
        ca.store(dir)?;
        Ok(ca)
    }

    /// Replace the CA stored in `dir` with a new one. Every client that trusted the old CA must
    /// trust the new certificate before intercepted HTTPS works again.
    pub fn regenerate(dir: &Path, workspace_name: &str) -> Result<Self, CaError> {
        let ca = Self::generate(workspace_name)?;
        ca.store(dir)?;
        Ok(ca)
    }

    /// Write key and certificate to temporary files first so a failed write never leaves a
    /// certificate paired with the wrong key.
    fn store(&self, dir: &Path) -> Result<(), CaError> {
        fs::create_dir_all(dir)?;
        let key_tmp = dir.join(format!("{CA_KEY_FILE}.tmp"));
        let cert_tmp = dir.join(format!("{CA_CERT_FILE}.tmp"));
        let mut key_file = owner_only_file(&key_tmp)?;
        key_file.write_all(self.ca_key.serialize_pem().as_bytes())?;
        key_file.sync_all()?;
        fs::write(&cert_tmp, &self.ca_pem)?;
        fs::rename(&key_tmp, dir.join(CA_KEY_FILE))?;
        fs::rename(&cert_tmp, dir.join(CA_CERT_FILE))?;
        Ok(())
    }

    fn from_pem(ca_pem: &str, key_pem: &str) -> Result<Self, CaError> {
        let ca_key = KeyPair::from_pem(key_pem)?;
        let ca_der = CertificateDer::from_pem_slice(ca_pem.as_bytes())
            .map_err(|e| CaError::StoredCert(e.to_string()))?;
        let ca_cert = CertificateParams::from_ca_cert_der(&ca_der)?.self_signed(&ca_key)?;
        Ok(Self {
            ca_cert,
            ca_key,
            ca_der,
            ca_pem: ca_pem.to_string(),
            leaf_cache: Mutex::new(LeafCertCache::new(MAX_CACHED_LEAF_CERTS)),
        })
    }

    /// Base64 SHA-256 of the CA's SubjectPublicKeyInfo, the form Chromium's
    /// `--ignore-certificate-errors-spki-list` expects.
    #[must_use]
    pub fn spki_sha256_base64(&self) -> String {
        base64::engine::general_purpose::STANDARD
            .encode(Sha256::digest(self.ca_key.public_key_der()))
    }

    #[must_use]
    pub fn ca_cert_pem(&self) -> &str {
        &self.ca_pem
    }

    /// The CA certificate in DER form, byte-identical to the certificate inside the PEM.
    #[must_use]
    pub fn ca_cert_der(&self) -> &[u8] {
        self.ca_der.as_ref()
    }

    /// SHA-256 of the DER certificate as colon-separated uppercase hex, as browsers show it.
    #[must_use]
    pub fn fingerprint_sha256(&self) -> String {
        Sha256::digest(self.ca_der.as_ref())
            .iter()
            .map(|b| format!("{b:02X}"))
            .collect::<Vec<_>>()
            .join(":")
    }

    /// Write the public CA certificate (never the key) to `path`.
    pub fn export_certificate(&self, path: &Path, format: CaCertFormat) -> Result<(), CaError> {
        match format {
            CaCertFormat::Pem => fs::write(path, &self.ca_pem)?,
            CaCertFormat::Der => fs::write(path, self.ca_der.as_ref())?,
        }
        Ok(())
    }

    /// The download page (`/`) or the DER certificate (`/cert`) for a request to
    /// [`CA_DOWNLOAD_HOST`]; any other path is 404. The query string is ignored.
    #[must_use]
    pub fn download(&self, path_and_query: &str) -> CaDownload {
        let path = path_and_query
            .split_once('?')
            .map_or(path_and_query, |(p, _)| p);
        match path {
            "" | "/" => CaDownload {
                status: 200,
                content_type: "text/html; charset=utf-8",
                disposition: None,
                body: CA_DOWNLOAD_PAGE.as_bytes().to_vec(),
            },
            "/cert" => CaDownload {
                status: 200,
                content_type: "application/x-x509-ca-cert",
                disposition: Some(format!("attachment; filename=\"{CA_DOWNLOAD_FILENAME}\"")),
                body: self.ca_der.to_vec(),
            },
            _ => CaDownload {
                status: 404,
                content_type: "text/plain; charset=utf-8",
                disposition: None,
                body: b"Not found. The Penta CA certificate is at http://penta/cert".to_vec(),
            },
        }
    }

    /// Return a cached or freshly minted `rustls::ServerConfig` for `host` signed by the workspace CA,
    /// offering ALPN `h2` and `http/1.1`.
    pub fn server_config_for_host(&self, host: &str) -> Result<Arc<ServerConfig>, CaError> {
        let normalized = normalize_cert_host(host)?;
        {
            let cache = self
                .leaf_cache
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            if let Some(cfg) = cache.get(&normalized) {
                return Ok(cfg);
            }
        }

        let (leaf_cert, leaf_key) = self.mint_leaf_cert(&normalized)?;

        let cert_chain = vec![
            CertificateDer::from(leaf_cert.der().to_vec()),
            self.ca_der.clone(),
        ];
        let private_key = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(leaf_key.serialize_der()));

        let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
        let mut server_cfg = ServerConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()?
            .with_no_client_auth()
            .with_single_cert(cert_chain, private_key)?;
        // The MITM side speaks whatever the browser picks; HTTP/1 upgrades (WebSocket) stay on h1.
        server_cfg.alpn_protocols = vec![b"h2".to_vec(), b"http/1.1".to_vec()];
        let arc_cfg = Arc::new(server_cfg);

        let mut cache = self
            .leaf_cache
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        cache.insert(normalized, Arc::clone(&arc_cfg));
        Ok(arc_cfg)
    }

    fn mint_leaf_cert(&self, normalized_host: &str) -> Result<(Certificate, KeyPair), CaError> {
        let now = SystemTime::now();
        let not_before = now
            .checked_sub(Duration::from_secs(CLOCK_SKEW_BACKDATE_SECS))
            .unwrap_or(now);
        let not_after = now
            .checked_add(Duration::from_secs(LEAF_CERT_VALIDITY_SECS))
            .unwrap_or(now);

        let mut leaf_params = CertificateParams::new(vec![normalized_host.to_string()])?;
        leaf_params.not_before = not_before.into();
        leaf_params.not_after = not_after.into();
        leaf_params.is_ca = IsCa::NoCa;
        leaf_params.key_usages = vec![KeyUsagePurpose::DigitalSignature];
        leaf_params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ServerAuth];
        leaf_params.use_authority_key_identifier_extension = true;
        let mut dn = DistinguishedName::new();
        dn.push(DnType::CommonName, normalized_host);
        leaf_params.distinguished_name = dn;

        let leaf_key = KeyPair::generate()?;
        let leaf_cert = leaf_params.signed_by(&leaf_key, &self.ca_cert, &self.ca_key)?;
        Ok((leaf_cert, leaf_key))
    }

    #[cfg(test)]
    fn with_cache_cap(mut self, cap: usize) -> Self {
        self.leaf_cache = Mutex::new(LeafCertCache::new(cap));
        self
    }
}

/// Normalize a CONNECT/SNI host: reject empty/invalid values, strip `:port`, and unbracket IPv6 literals.
fn normalize_cert_host(raw: &str) -> Result<String, CaError> {
    let trimmed = raw.trim();
    if trimmed.is_empty()
        || trimmed
            .bytes()
            .any(|b| b <= 0x20 || b == 0x7f || b == b'/' || b == b'\\')
    {
        return Err(CaError::InvalidHost(raw.to_string()));
    }

    if let Some(rest) = trimmed.strip_prefix('[') {
        let Some(end) = rest.find(']') else {
            return Err(CaError::InvalidHost(raw.to_string()));
        };
        let inner = &rest[..end];
        let trailing = &rest[end + 1..];
        if !trailing.is_empty() {
            let Some(port_str) = trailing.strip_prefix(':') else {
                return Err(CaError::InvalidHost(raw.to_string()));
            };
            if port_str.parse::<u16>().is_err() {
                return Err(CaError::InvalidHost(raw.to_string()));
            }
        }
        let ip = inner
            .parse::<Ipv6Addr>()
            .map_err(|_| CaError::InvalidHost(raw.to_string()))?;
        return Ok(ip.to_string());
    }

    if let Ok(ip) = trimmed.parse::<IpAddr>() {
        return Ok(ip.to_string());
    }

    let host_only = if let Some((h, port_str)) = trimmed.rsplit_once(':') {
        if port_str.parse::<u16>().is_ok() && !h.contains(':') {
            h
        } else {
            return Err(CaError::InvalidHost(raw.to_string()));
        }
    } else {
        trimmed
    };

    let normalized = host_only.trim_end_matches('.').to_ascii_lowercase();
    if normalized.is_empty() {
        return Err(CaError::InvalidHost(raw.to_string()));
    }
    Ok(normalized)
}

fn owner_only_file(path: &Path) -> std::io::Result<fs::File> {
    let mut options = fs::OpenOptions::new();
    options.write(true).create(true).truncate(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    options.open(path)
}

#[cfg(test)]
mod tests {
    use super::*;
    use rcgen::SanType;

    #[test]
    fn root_ca_has_bounded_validity_constrained_basic_constraints_and_signing_usages()
    -> Result<(), CaError> {
        let ca = WorkspaceCa::generate("audit-ws")?;
        let params = ca.ca_cert.params();
        assert_eq!(params.is_ca, IsCa::Ca(BasicConstraints::Constrained(0)));
        assert!(params.key_usages.contains(&KeyUsagePurpose::KeyCertSign));
        assert!(params.key_usages.contains(&KeyUsagePurpose::CrlSign));

        let span = params.not_after - params.not_before;
        let days = span.whole_days();
        assert!(
            (365 * 4..=365 * 6).contains(&days),
            "Root CA validity should be ~5 years, got {days} days"
        );
        assert!(ca.ca_cert_pem().contains("BEGIN CERTIFICATE"));
        Ok(())
    }

    #[test]
    fn leaf_cert_enforces_browser_validity_window_eku_cn_and_ipv6_san() -> Result<(), CaError> {
        let ca = WorkspaceCa::generate("leaf-ws")?;

        // DNS host with port and uppercase
        let norm_dns = normalize_cert_host("API.Example.COM:443")?;
        assert_eq!(norm_dns, "api.example.com");
        let (dns_leaf, _) = ca.mint_leaf_cert(&norm_dns)?;
        let dns_params = dns_leaf.params();
        assert_eq!(dns_params.is_ca, IsCa::NoCa);
        assert!(
            dns_params
                .extended_key_usages
                .contains(&ExtendedKeyUsagePurpose::ServerAuth)
        );
        let leaf_days = (dns_params.not_after - dns_params.not_before).whole_days();
        assert!(
            (1..=397).contains(&leaf_days),
            "Leaf cert validity must be <= 397 days, got {leaf_days} days"
        );
        assert!(matches!(
            dns_params.subject_alt_names.first(),
            Some(SanType::DnsName(_))
        ));
        assert!(!dns_leaf.der().is_empty());

        // Bracketed IPv6 host with port -> valid IP SAN
        let norm_v6 = normalize_cert_host("[::1]:8443")?;
        assert_eq!(norm_v6, "::1");
        let (v6_leaf, _) = ca.mint_leaf_cert(&norm_v6)?;
        assert_eq!(
            v6_leaf.params().subject_alt_names,
            vec![SanType::IpAddress(IpAddr::V6(Ipv6Addr::LOCALHOST))]
        );
        assert!(ca.server_config_for_host("[::1]:8443").is_ok());

        // Reject empty and malformed hosts
        assert!(matches!(
            ca.server_config_for_host(""),
            Err(CaError::InvalidHost(_))
        ));
        assert!(matches!(
            ca.server_config_for_host("   "),
            Err(CaError::InvalidHost(_))
        ));
        assert!(matches!(
            ca.server_config_for_host("[::1"),
            Err(CaError::InvalidHost(_))
        ));
        Ok(())
    }

    #[test]
    fn leaf_cache_evicts_oldest_entries_at_capacity() -> Result<(), CaError> {
        let ca = WorkspaceCa::generate("cache-ws")?.with_cache_cap(3);
        let _ = ca.server_config_for_host("a.lab.local")?;
        let _ = ca.server_config_for_host("b.lab.local")?;
        let _ = ca.server_config_for_host("c.lab.local")?;
        let _ = ca.server_config_for_host("d.lab.local")?;

        let cache = ca
            .leaf_cache
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        assert_eq!(cache.len(), 3);
        assert!(!cache.entries.contains_key("a.lab.local"));
        assert!(cache.entries.contains_key("d.lab.local"));
        Ok(())
    }

    #[test]
    fn stored_ca_is_reused_across_loads_and_signs_leaves() -> Result<(), Box<dyn std::error::Error>>
    {
        let dir = std::env::temp_dir().join(format!(
            "penta-ca-{}-{}",
            std::process::id(),
            SystemTime::now()
                .duration_since(SystemTime::UNIX_EPOCH)?
                .as_nanos()
        ));
        let first = WorkspaceCa::load_or_generate(&dir, "persist-ws")?;
        let second = WorkspaceCa::load_or_generate(&dir, "persist-ws")?;
        assert_eq!(first.ca_cert_pem(), second.ca_cert_pem());
        assert_eq!(first.spki_sha256_base64(), second.spki_sha256_base64());
        assert_eq!(first.ca_der, second.ca_der);

        // A leaf signed after reload must chain to the CA certificate stored on first run.
        use rustls::client::danger::ServerCertVerifier as _;
        let (leaf, _) = second.mint_leaf_cert("shop.test")?;
        let mut roots = rustls::RootCertStore::empty();
        roots.add(first.ca_der.clone())?;
        let verifier = rustls::client::WebPkiServerVerifier::builder_with_provider(
            Arc::new(roots),
            Arc::new(rustls::crypto::aws_lc_rs::default_provider()),
        )
        .build()?;
        verifier.verify_server_cert(
            leaf.der(),
            &[],
            &rustls::pki_types::ServerName::try_from("shop.test")?,
            &[],
            rustls::pki_types::UnixTime::now(),
        )?;

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = fs::metadata(dir.join(CA_KEY_FILE))?.permissions().mode();
            assert_eq!(mode & 0o077, 0, "CA key must be owner-only");
        }
        fs::remove_dir_all(&dir)?;
        Ok(())
    }
}
