//! Persistent per-workspace CA certificate and dynamic host leaf certificate minting via `rcgen`.

use std::collections::{HashMap, VecDeque};
use std::fs;
use std::io::Write;
use std::net::{IpAddr, Ipv6Addr};
use std::path::Path;
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime};

use base64::Engine as _;

use rcgen::{
    BasicConstraints, Certificate, CertificateParams, DistinguishedName, DnType,
    ExtendedKeyUsagePurpose, IsCa, KeyPair, KeyUsagePurpose,
};
use rustls::ServerConfig;
use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
use sha2::{Digest, Sha256};
use thiserror::Error;

const MAX_CACHED_LEAF_CERTS: usize = 512;
const CLOCK_SKEW_BACKDATE_SECS: u64 = 3600;
const ROOT_CA_VALIDITY_SECS: u64 = 5 * 365 * 86_400;
const LEAF_CERT_VALIDITY_SECS: u64 = 390 * 86_400;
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
