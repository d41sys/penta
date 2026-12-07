//! Ephemeral per-workspace CA certificate and dynamic host leaf certificate minting via `rcgen`.

use std::collections::{HashMap, VecDeque};
use std::net::{IpAddr, Ipv6Addr};
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime};

use rcgen::{
    BasicConstraints, Certificate, CertificateParams, DistinguishedName, DnType,
    ExtendedKeyUsagePurpose, IsCa, KeyPair, KeyUsagePurpose,
};
use rustls::ServerConfig;
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
use thiserror::Error;

const MAX_CACHED_LEAF_CERTS: usize = 512;
const CLOCK_SKEW_BACKDATE_SECS: u64 = 3600;
const ROOT_CA_VALIDITY_SECS: u64 = 5 * 365 * 86_400;
const LEAF_CERT_VALIDITY_SECS: u64 = 390 * 86_400;

#[derive(Debug, Error)]
pub enum CaError {
    #[error("certificate generation error: {0}")]
    Rcgen(#[from] rcgen::Error),
    #[error("rustls configuration error: {0}")]
    Rustls(#[from] rustls::Error),
    #[error("invalid host for leaf certificate: {0}")]
    InvalidHost(String),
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

/// Ephemeral workspace Certificate Authority used by the built-in MITM proxy.
pub struct WorkspaceCa {
    ca_cert: Certificate,
    ca_key: KeyPair,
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
            ca_cert,
            ca_key,
            ca_pem,
            leaf_cache: Mutex::new(LeafCertCache::new(MAX_CACHED_LEAF_CERTS)),
        })
    }

    #[must_use]
    pub fn ca_cert_pem(&self) -> &str {
        &self.ca_pem
    }

    /// Return a cached or freshly minted `rustls::ServerConfig` for `host` signed by the workspace CA.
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
            CertificateDer::from(self.ca_cert.der().to_vec()),
        ];
        let private_key = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(leaf_key.serialize_der()));

        let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
        let server_cfg = ServerConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()?
            .with_no_client_auth()
            .with_single_cert(cert_chain, private_key)?;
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
}
