//! Selectable browser TLS fingerprint mimicking profiles (`caido#523`),
//! deterministic JA3/JA4 ClientHello self-inspection, and SSRF-pinned upstream TLS dialing.
//!
//! Configures real `rustls::ClientConfig` instances with profile-specific cipher suite
//! preferences, key-exchange group preferences, ALPN protocols, protocol versions, and
//! matching HTTP client headers (`User-Agent`, `Sec-CH-UA*`, `Accept`) while preserving
//! full X.509 certificate verification (`webpki-roots` + optional explicit custom roots)
//! and `ScopePolicy` + `PinnedResolver` dial-time SSRF pinning.

use std::collections::BTreeMap;
use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;

use policy::{ActionRisk, DnsPinError, PinnedResolver, PolicyDecision, ScopePolicy};
use rustls::crypto::CryptoProvider;
use rustls::crypto::aws_lc_rs::{cipher_suite as provider_cs, kx_group as provider_kx};
use rustls::pki_types::{CertificateDer, ServerName};
use rustls::sign::{CertifiedKey, SingleCertAndKey};
use rustls::{ClientConfig, ProtocolVersion, RootCertStore, SupportedCipherSuite};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use thiserror::Error;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite};
use tokio::net::TcpStream;
use tokio_rustls::{TlsConnector, client::TlsStream};

use crate::dial::{self, RouteError};
use crate::reach::TlsVersions;
use crate::routing::RouteStream;
use crate::upstream::Upstream;

/// Hard upper bound on a captured TLS ClientHello record buffer (64 KiB).
pub const MAX_CLIENT_HELLO_BYTES: usize = 64 * 1024;

/// Maximum TLS record payload length per RFC 8446 §5.1 (16 KiB).
const MAX_TLS_RECORD_PAYLOAD: usize = 16 * 1024;

/// Maximum TLS session ID length per RFC 5246 / RFC 8446.
const MAX_SESSION_ID_LEN: usize = 32;

/// Maximum ALPN protocol identifier length per RFC 7301.
const MAX_ALPN_LEN: usize = 255;

/// Typed errors emitted by browser TLS profile construction, wire inspection, and pinned dialing.
#[derive(Debug, Error)]
pub enum TlsProfileError {
    #[error("invalid TLS profile configuration: {0}")]
    InvalidProfile(String),
    #[error("invalid TLS server name '{0}': {1}")]
    InvalidServerName(String, String),
    #[error("invalid custom root certificate: {0}")]
    InvalidRootCert(String),
    #[error("rustls configuration error: {0}")]
    Rustls(#[from] rustls::Error),
    #[error("scope policy denied target '{host}': {reason}")]
    PolicyDenied { host: String, reason: String },
    #[error("DNS pinning / SSRF guard rejected target: {0}")]
    DnsPin(#[from] DnsPinError),
    #[error("malformed TLS ClientHello: {0}")]
    MalformedClientHello(String),
    #[error("TLS transport I/O error: {0}")]
    Io(#[from] std::io::Error),
}

/// Selectable upstream browser TLS fingerprint presets.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum BrowserTlsProfile {
    /// Penta's default rustls profile (`http/1.1` ALPN, standard aws-lc-rs cipher suite order).
    #[default]
    Default,
    /// Modern Chromium / Chrome desktop TLS 1.3 + 1.2 cipher, ALPN (`h2`, `http/1.1`), and UA preset.
    ChromeLatest,
    /// Modern Mozilla Firefox desktop TLS 1.3 + 1.2 NSS-inspired cipher, ALPN, and UA preset.
    FirefoxLatest,
    /// Modern Apple Safari macOS TLS 1.3 + 1.2 cipher, ALPN, and UA preset.
    SafariLatest,
}

impl BrowserTlsProfile {
    /// All supported browser TLS presets in canonical order.
    #[must_use]
    pub const fn all() -> [Self; 4] {
        [
            Self::Default,
            Self::ChromeLatest,
            Self::FirefoxLatest,
            Self::SafariLatest,
        ]
    }

    /// Canonical snake_case identifier matching serde serialization.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Default => "default",
            Self::ChromeLatest => "chrome_latest",
            Self::FirefoxLatest => "firefox_latest",
            Self::SafariLatest => "safari_latest",
        }
    }

    /// Return the full [`TlsProfileSpec`] for this preset.
    #[must_use]
    pub fn spec(self) -> TlsProfileSpec {
        match self {
            Self::Default => TlsProfileSpec {
                profile: Self::Default,
                label: "Penta Default (rustls)".to_string(),
                tls_versions: vec![TlsProtocolVersion::Tls13, TlsProtocolVersion::Tls12],
                cipher_suites: vec![
                    TlsCipherSuite::Tls13Aes256GcmSha384,
                    TlsCipherSuite::Tls13Aes128GcmSha256,
                    TlsCipherSuite::Tls13Chacha20Poly1305Sha256,
                    TlsCipherSuite::TlsEcdheEcdsaWithAes256GcmSha384,
                    TlsCipherSuite::TlsEcdheEcdsaWithAes128GcmSha256,
                    TlsCipherSuite::TlsEcdheEcdsaWithChacha20Poly1305Sha256,
                    TlsCipherSuite::TlsEcdheRsaWithAes256GcmSha384,
                    TlsCipherSuite::TlsEcdheRsaWithAes128GcmSha256,
                    TlsCipherSuite::TlsEcdheRsaWithChacha20Poly1305Sha256,
                ],
                kx_groups: vec![
                    TlsKxGroup::X25519,
                    TlsKxGroup::Secp256r1,
                    TlsKxGroup::Secp384r1,
                ],
                alpn_protocols: vec!["http/1.1".to_string()],
                enable_sni: true,
                enable_early_data: false,
                grease_emulation: false,
                user_agent: "Penta-Proxy/0.3".to_string(),
                sec_ch_ua: None,
                sec_ch_ua_mobile: None,
                sec_ch_ua_platform: None,
                accept: "*/*".to_string(),
                accept_language: "en-US,en;q=0.9".to_string(),
            },
            Self::ChromeLatest => TlsProfileSpec {
                profile: Self::ChromeLatest,
                label: "Chrome 134 (Desktop)".to_string(),
                tls_versions: vec![TlsProtocolVersion::Tls13, TlsProtocolVersion::Tls12],
                cipher_suites: vec![
                    TlsCipherSuite::Tls13Aes128GcmSha256,
                    TlsCipherSuite::Tls13Aes256GcmSha384,
                    TlsCipherSuite::Tls13Chacha20Poly1305Sha256,
                    TlsCipherSuite::TlsEcdheEcdsaWithAes128GcmSha256,
                    TlsCipherSuite::TlsEcdheRsaWithAes128GcmSha256,
                    TlsCipherSuite::TlsEcdheEcdsaWithAes256GcmSha384,
                    TlsCipherSuite::TlsEcdheRsaWithAes256GcmSha384,
                    TlsCipherSuite::TlsEcdheEcdsaWithChacha20Poly1305Sha256,
                    TlsCipherSuite::TlsEcdheRsaWithChacha20Poly1305Sha256,
                ],
                kx_groups: vec![
                    TlsKxGroup::X25519,
                    TlsKxGroup::Secp256r1,
                    TlsKxGroup::Secp384r1,
                ],
                alpn_protocols: vec!["h2".to_string(), "http/1.1".to_string()],
                enable_sni: true,
                enable_early_data: true,
                grease_emulation: true,
                user_agent: "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/134.0.0.0 Safari/537.36".to_string(),
                sec_ch_ua: Some(
                    r#""Chromium";v="134", "Not:A-Brand";v="24", "Google Chrome";v="134""#
                        .to_string(),
                ),
                sec_ch_ua_mobile: Some("?0".to_string()),
                sec_ch_ua_platform: Some(r#""macOS""#.to_string()),
                accept: "text/html,application/xhtml+xml,application/xml;q=0.9,image/avif,image/webp,image/apng,*/*;q=0.8".to_string(),
                accept_language: "en-US,en;q=0.9".to_string(),
            },
            Self::FirefoxLatest => TlsProfileSpec {
                profile: Self::FirefoxLatest,
                label: "Firefox 136 (Desktop)".to_string(),
                tls_versions: vec![TlsProtocolVersion::Tls13, TlsProtocolVersion::Tls12],
                cipher_suites: vec![
                    TlsCipherSuite::Tls13Aes128GcmSha256,
                    TlsCipherSuite::Tls13Chacha20Poly1305Sha256,
                    TlsCipherSuite::Tls13Aes256GcmSha384,
                    TlsCipherSuite::TlsEcdheEcdsaWithAes128GcmSha256,
                    TlsCipherSuite::TlsEcdheRsaWithAes128GcmSha256,
                    TlsCipherSuite::TlsEcdheEcdsaWithChacha20Poly1305Sha256,
                    TlsCipherSuite::TlsEcdheRsaWithChacha20Poly1305Sha256,
                    TlsCipherSuite::TlsEcdheEcdsaWithAes256GcmSha384,
                ],
                kx_groups: vec![
                    TlsKxGroup::X25519,
                    TlsKxGroup::Secp256r1,
                    TlsKxGroup::Secp384r1,
                ],
                alpn_protocols: vec!["h2".to_string(), "http/1.1".to_string()],
                enable_sni: true,
                enable_early_data: false,
                grease_emulation: false,
                user_agent: "Mozilla/5.0 (Macintosh; Intel Mac OS X 10.15; rv:136.0) Gecko/20100101 Firefox/136.0".to_string(),
                sec_ch_ua: None,
                sec_ch_ua_mobile: None,
                sec_ch_ua_platform: None,
                accept: "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8".to_string(),
                accept_language: "en-US,en;q=0.5".to_string(),
            },
            Self::SafariLatest => TlsProfileSpec {
                profile: Self::SafariLatest,
                label: "Safari 18.3 (macOS)".to_string(),
                tls_versions: vec![TlsProtocolVersion::Tls13, TlsProtocolVersion::Tls12],
                cipher_suites: vec![
                    TlsCipherSuite::Tls13Aes128GcmSha256,
                    TlsCipherSuite::Tls13Aes256GcmSha384,
                    TlsCipherSuite::Tls13Chacha20Poly1305Sha256,
                    TlsCipherSuite::TlsEcdheEcdsaWithAes256GcmSha384,
                    TlsCipherSuite::TlsEcdheEcdsaWithAes128GcmSha256,
                    TlsCipherSuite::TlsEcdheRsaWithAes256GcmSha384,
                    TlsCipherSuite::TlsEcdheRsaWithAes128GcmSha256,
                ],
                kx_groups: vec![
                    TlsKxGroup::X25519,
                    TlsKxGroup::Secp256r1,
                    TlsKxGroup::Secp384r1,
                ],
                alpn_protocols: vec!["h2".to_string(), "http/1.1".to_string()],
                enable_sni: true,
                enable_early_data: false,
                grease_emulation: true,
                user_agent: "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/18.3 Safari/605.1.15".to_string(),
                sec_ch_ua: None,
                sec_ch_ua_mobile: None,
                sec_ch_ua_platform: None,
                accept: "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8".to_string(),
                accept_language: "en-US,en;q=0.9".to_string(),
            },
        }
    }

    /// Build a verified `rustls::ClientConfig` for this browser preset using `webpki-roots`
    /// plus optional explicit custom root CAs. Certificate verification is NEVER disabled.
    pub fn build_client_config(
        self,
        extra_roots: &[CertificateDer<'_>],
    ) -> Result<ClientConfig, TlsProfileError> {
        self.spec().build_client_config(extra_roots)
    }

    /// Build a [`PinnedTlsConnector`] combining this browser TLS preset with `PinnedResolver`
    /// dial-time SSRF protection.
    pub fn build_pinned_connector(
        self,
        resolver: PinnedResolver,
        extra_roots: &[CertificateDer<'_>],
    ) -> Result<PinnedTlsConnector, TlsProfileError> {
        PinnedTlsConnector::from_spec(self.spec(), resolver, extra_roots)
    }

    /// Return default HTTP headers (`User-Agent`, `Accept`, `Accept-Language`, and `Sec-CH-UA*`
    /// where applicable) matching this browser preset.
    #[must_use]
    pub fn default_headers(self) -> BTreeMap<String, String> {
        self.spec().default_headers()
    }
}

/// Supported TLS protocol versions for browser profiles.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TlsProtocolVersion {
    Tls12,
    Tls13,
}

impl TlsProtocolVersion {
    /// IANA TLS wire version code.
    #[must_use]
    pub const fn wire_id(self) -> u16 {
        match self {
            Self::Tls12 => 0x0303,
            Self::Tls13 => 0x0304,
        }
    }

    /// Map to `rustls`'s static protocol version descriptor.
    #[must_use]
    pub fn to_rustls_version(self) -> &'static rustls::SupportedProtocolVersion {
        match self {
            Self::Tls12 => &rustls::version::TLS12,
            Self::Tls13 => &rustls::version::TLS13,
        }
    }

    /// Convert from a `rustls::ProtocolVersion`.
    #[must_use]
    pub fn from_rustls_version(v: ProtocolVersion) -> Option<Self> {
        match v {
            ProtocolVersion::TLSv1_2 => Some(Self::Tls12),
            ProtocolVersion::TLSv1_3 => Some(Self::Tls13),
            _ => None,
        }
    }

    /// Human-readable protocol version label.
    #[must_use]
    pub const fn label(self) -> &'static str {
        match self {
            Self::Tls12 => "TLS 1.2",
            Self::Tls13 => "TLS 1.3",
        }
    }
}

/// Real AEAD TLS 1.3 and TLS 1.2 cipher suites backed strictly by `rustls::crypto::aws_lc_rs::cipher_suite`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum TlsCipherSuite {
    Tls13Aes128GcmSha256,
    Tls13Aes256GcmSha384,
    Tls13Chacha20Poly1305Sha256,
    TlsEcdheEcdsaWithAes128GcmSha256,
    TlsEcdheEcdsaWithAes256GcmSha384,
    TlsEcdheEcdsaWithChacha20Poly1305Sha256,
    TlsEcdheRsaWithAes128GcmSha256,
    TlsEcdheRsaWithAes256GcmSha384,
    TlsEcdheRsaWithChacha20Poly1305Sha256,
}

impl TlsCipherSuite {
    /// IANA 16-bit cipher suite code emitted on the wire in ClientHello.
    #[must_use]
    pub const fn wire_id(self) -> u16 {
        match self {
            Self::Tls13Aes128GcmSha256 => 0x1301,
            Self::Tls13Aes256GcmSha384 => 0x1302,
            Self::Tls13Chacha20Poly1305Sha256 => 0x1303,
            Self::TlsEcdheEcdsaWithAes128GcmSha256 => 0xc02b,
            Self::TlsEcdheEcdsaWithAes256GcmSha384 => 0xc02c,
            Self::TlsEcdheEcdsaWithChacha20Poly1305Sha256 => 0xcca9,
            Self::TlsEcdheRsaWithAes128GcmSha256 => 0xc02f,
            Self::TlsEcdheRsaWithAes256GcmSha384 => 0xc030,
            Self::TlsEcdheRsaWithChacha20Poly1305Sha256 => 0xcca8,
        }
    }

    /// Canonical IANA RFC cipher suite name.
    #[must_use]
    pub const fn iana_name(self) -> &'static str {
        match self {
            Self::Tls13Aes128GcmSha256 => "TLS_AES_128_GCM_SHA256",
            Self::Tls13Aes256GcmSha384 => "TLS_AES_256_GCM_SHA384",
            Self::Tls13Chacha20Poly1305Sha256 => "TLS_CHACHA20_POLY1305_SHA256",
            Self::TlsEcdheEcdsaWithAes128GcmSha256 => "TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256",
            Self::TlsEcdheEcdsaWithAes256GcmSha384 => "TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384",
            Self::TlsEcdheEcdsaWithChacha20Poly1305Sha256 => {
                "TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256"
            }
            Self::TlsEcdheRsaWithAes128GcmSha256 => "TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256",
            Self::TlsEcdheRsaWithAes256GcmSha384 => "TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384",
            Self::TlsEcdheRsaWithChacha20Poly1305Sha256 => {
                "TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256"
            }
        }
    }

    /// Map strictly to the real `rustls::crypto::aws_lc_rs::cipher_suite::*` constant.
    #[must_use]
    pub fn to_rustls_suite(self) -> SupportedCipherSuite {
        match self {
            Self::Tls13Aes128GcmSha256 => provider_cs::TLS13_AES_128_GCM_SHA256,
            Self::Tls13Aes256GcmSha384 => provider_cs::TLS13_AES_256_GCM_SHA384,
            Self::Tls13Chacha20Poly1305Sha256 => provider_cs::TLS13_CHACHA20_POLY1305_SHA256,
            Self::TlsEcdheEcdsaWithAes128GcmSha256 => {
                provider_cs::TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256
            }
            Self::TlsEcdheEcdsaWithAes256GcmSha384 => {
                provider_cs::TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384
            }
            Self::TlsEcdheEcdsaWithChacha20Poly1305Sha256 => {
                provider_cs::TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256
            }
            Self::TlsEcdheRsaWithAes128GcmSha256 => {
                provider_cs::TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256
            }
            Self::TlsEcdheRsaWithAes256GcmSha384 => {
                provider_cs::TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384
            }
            Self::TlsEcdheRsaWithChacha20Poly1305Sha256 => {
                provider_cs::TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256
            }
        }
    }

    /// Resolve a known wire cipher suite ID back to its typed variant.
    #[must_use]
    pub const fn from_wire_id(id: u16) -> Option<Self> {
        match id {
            0x1301 => Some(Self::Tls13Aes128GcmSha256),
            0x1302 => Some(Self::Tls13Aes256GcmSha384),
            0x1303 => Some(Self::Tls13Chacha20Poly1305Sha256),
            0xc02b => Some(Self::TlsEcdheEcdsaWithAes128GcmSha256),
            0xc02c => Some(Self::TlsEcdheEcdsaWithAes256GcmSha384),
            0xcca9 => Some(Self::TlsEcdheEcdsaWithChacha20Poly1305Sha256),
            0xc02f => Some(Self::TlsEcdheRsaWithAes128GcmSha256),
            0xc030 => Some(Self::TlsEcdheRsaWithAes256GcmSha384),
            0xcca8 => Some(Self::TlsEcdheRsaWithChacha20Poly1305Sha256),
            _ => None,
        }
    }
}

/// Supported key-exchange named groups backed by `rustls::crypto::aws_lc_rs::kx_group`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TlsKxGroup {
    X25519,
    Secp256r1,
    Secp384r1,
}

impl TlsKxGroup {
    /// IANA NamedGroup wire ID.
    #[must_use]
    pub const fn wire_id(self) -> u16 {
        match self {
            Self::X25519 => 0x001d,
            Self::Secp256r1 => 0x0017,
            Self::Secp384r1 => 0x0018,
        }
    }

    /// Map strictly to `rustls::crypto::aws_lc_rs::kx_group::*`.
    #[must_use]
    pub fn to_rustls_kx_group(self) -> &'static dyn rustls::crypto::SupportedKxGroup {
        match self {
            Self::X25519 => provider_kx::X25519,
            Self::Secp256r1 => provider_kx::SECP256R1,
            Self::Secp384r1 => provider_kx::SECP384R1,
        }
    }
}

/// Full specification of an upstream browser TLS + HTTP identity profile.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TlsProfileSpec {
    pub profile: BrowserTlsProfile,
    pub label: String,
    pub tls_versions: Vec<TlsProtocolVersion>,
    pub cipher_suites: Vec<TlsCipherSuite>,
    pub kx_groups: Vec<TlsKxGroup>,
    pub alpn_protocols: Vec<String>,
    pub enable_sni: bool,
    pub enable_early_data: bool,
    /// Metadata indicating whether the mimicked browser emits RFC 8701 GREASE code points.
    pub grease_emulation: bool,
    pub user_agent: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sec_ch_ua: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sec_ch_ua_mobile: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sec_ch_ua_platform: Option<String>,
    pub accept: String,
    pub accept_language: String,
}

impl TlsProfileSpec {
    /// Override the ALPN protocol preference list on this profile spec.
    #[must_use]
    pub fn with_alpn_protocols(mut self, alpn: Vec<String>) -> Self {
        self.alpn_protocols = alpn;
        self
    }

    /// Override the cipher suite preference order on this profile spec.
    #[must_use]
    pub fn with_cipher_suites(mut self, suites: Vec<TlsCipherSuite>) -> Self {
        self.cipher_suites = suites;
        self
    }

    /// Override the supported TLS protocol versions on this profile spec.
    #[must_use]
    pub fn with_tls_versions(mut self, versions: Vec<TlsProtocolVersion>) -> Self {
        self.tls_versions = versions;
        self
    }

    /// Validate all fields at the boundary before building a `rustls::ClientConfig`.
    pub fn validate(&self) -> Result<(), TlsProfileError> {
        if self.tls_versions.is_empty() {
            return Err(TlsProfileError::InvalidProfile(
                "tls_versions must contain at least one TLS protocol version".to_string(),
            ));
        }
        if self.cipher_suites.is_empty() {
            return Err(TlsProfileError::InvalidProfile(
                "cipher_suites must contain at least one supported cipher suite".to_string(),
            ));
        }
        if self.kx_groups.is_empty() {
            return Err(TlsProfileError::InvalidProfile(
                "kx_groups must contain at least one key-exchange group".to_string(),
            ));
        }
        for proto in &self.alpn_protocols {
            if proto.is_empty() || proto.len() > MAX_ALPN_LEN {
                return Err(TlsProfileError::InvalidProfile(format!(
                    "ALPN protocol '{proto}' length must be between 1 and {MAX_ALPN_LEN} bytes"
                )));
            }
            if proto.bytes().any(|b| b < 0x20 || b == 0x7f) {
                return Err(TlsProfileError::InvalidProfile(
                    "ALPN protocol contains forbidden ASCII control characters".to_string(),
                ));
            }
        }
        for (name, val) in [
            ("User-Agent", self.user_agent.as_str()),
            ("Accept", self.accept.as_str()),
            ("Accept-Language", self.accept_language.as_str()),
        ] {
            if contains_header_crlf_or_nul(val) {
                return Err(TlsProfileError::InvalidProfile(format!(
                    "{name} contains forbidden CR/LF/NUL characters"
                )));
            }
        }
        for opt_val in [
            self.sec_ch_ua.as_deref(),
            self.sec_ch_ua_mobile.as_deref(),
            self.sec_ch_ua_platform.as_deref(),
        ]
        .into_iter()
        .flatten()
        {
            if contains_header_crlf_or_nul(opt_val) {
                return Err(TlsProfileError::InvalidProfile(
                    "Sec-CH-UA header contains forbidden CR/LF/NUL characters".to_string(),
                ));
            }
        }
        Ok(())
    }

    /// Return default HTTP headers matching this browser profile.
    #[must_use]
    pub fn default_headers(&self) -> BTreeMap<String, String> {
        let mut headers = BTreeMap::new();
        if !self.user_agent.is_empty() && !contains_header_crlf_or_nul(&self.user_agent) {
            headers.insert("User-Agent".to_string(), self.user_agent.clone());
        }
        if !self.accept.is_empty() && !contains_header_crlf_or_nul(&self.accept) {
            headers.insert("Accept".to_string(), self.accept.clone());
        }
        if !self.accept_language.is_empty() && !contains_header_crlf_or_nul(&self.accept_language) {
            headers.insert("Accept-Language".to_string(), self.accept_language.clone());
        }
        if let Some(ref v) = self.sec_ch_ua
            && !v.is_empty()
            && !contains_header_crlf_or_nul(v)
        {
            headers.insert("Sec-CH-UA".to_string(), v.clone());
        }
        if let Some(ref v) = self.sec_ch_ua_mobile
            && !v.is_empty()
            && !contains_header_crlf_or_nul(v)
        {
            headers.insert("Sec-CH-UA-Mobile".to_string(), v.clone());
        }
        if let Some(ref v) = self.sec_ch_ua_platform
            && !v.is_empty()
            && !contains_header_crlf_or_nul(v)
        {
            headers.insert("Sec-CH-UA-Platform".to_string(), v.clone());
        }
        headers
    }

    /// Build a real, certificate-verifying `rustls::ClientConfig` implementing this profile.
    ///
    /// Uses `webpki-roots` Mozilla root CAs plus any explicitly provided `extra_roots`
    /// (for workspace CAs or private PKI). Certificate verification is never disabled.
    pub fn build_client_config(
        &self,
        extra_roots: &[CertificateDer<'_>],
    ) -> Result<ClientConfig, TlsProfileError> {
        self.validate()?;

        let mut root_store = RootCertStore::empty();
        root_store.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
        for cert in extra_roots {
            root_store
                .add(cert.clone())
                .map_err(|e| TlsProfileError::InvalidRootCert(e.to_string()))?;
        }

        let mut provider: CryptoProvider = rustls::crypto::aws_lc_rs::default_provider();
        provider.cipher_suites = self
            .cipher_suites
            .iter()
            .map(|c| c.to_rustls_suite())
            .collect();
        provider.kx_groups = self
            .kx_groups
            .iter()
            .map(|g| g.to_rustls_kx_group())
            .collect();

        let versions: Vec<&'static rustls::SupportedProtocolVersion> = self
            .tls_versions
            .iter()
            .map(|v| v.to_rustls_version())
            .collect();

        let mut config = ClientConfig::builder_with_provider(Arc::new(provider))
            .with_protocol_versions(&versions)?
            .with_root_certificates(root_store)
            .with_no_client_auth();

        config.alpn_protocols = self
            .alpn_protocols
            .iter()
            .map(|p| p.as_bytes().to_vec())
            .collect();
        config.enable_sni = self.enable_sni;
        config.enable_early_data = self.enable_early_data;
        Ok(config)
    }
}

/// Active upstream TLS connection returned by [`PinnedTlsConnector::connect`].
#[derive(Debug)]
pub struct PinnedTlsConnection {
    pub stream: TlsStream<RouteStream>,
    /// The target address connected to; `None` when only an upstream proxy knows it.
    pub pinned_addr: Option<SocketAddr>,
    pub profile: BrowserTlsProfile,
    pub negotiated_version: Option<TlsProtocolVersion>,
    pub negotiated_cipher: Option<String>,
    pub negotiated_alpn: Option<String>,
}

/// Upstream TLS connector enforcing `ScopePolicy` + `PinnedResolver` SSRF pinning while
/// applying the selected [`BrowserTlsProfile`] and full X.509 certificate verification.
pub struct PinnedTlsConnector {
    spec: TlsProfileSpec,
    resolver: PinnedResolver,
    extra_roots: Vec<CertificateDer<'static>>,
    tls_config: Arc<ClientConfig>,
}

impl std::fmt::Debug for PinnedTlsConnector {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PinnedTlsConnector")
            .field("profile", &self.spec.profile)
            .field("alpn_protocols", &self.spec.alpn_protocols)
            .field("cipher_suite_count", &self.spec.cipher_suites.len())
            .finish_non_exhaustive()
    }
}

impl PinnedTlsConnector {
    /// Construct a connector for `profile` backed by Mozilla `webpki-roots` and `resolver`.
    pub fn new(
        profile: BrowserTlsProfile,
        resolver: PinnedResolver,
    ) -> Result<Self, TlsProfileError> {
        Self::from_spec(profile.spec(), resolver, &[])
    }

    /// Construct a connector from an explicit [`TlsProfileSpec`] and optional extra root CAs.
    pub fn from_spec(
        spec: TlsProfileSpec,
        resolver: PinnedResolver,
        extra_roots: &[CertificateDer<'_>],
    ) -> Result<Self, TlsProfileError> {
        let config = spec.build_client_config(extra_roots)?;
        Ok(Self {
            spec,
            resolver,
            extra_roots: extra_roots
                .iter()
                .map(|cert| cert.clone().into_owned())
                .collect(),
            tls_config: Arc::new(config),
        })
    }

    /// The config of this profile, left with those of its TLS versions that `versions` allows.
    fn config_within(&self, versions: TlsVersions) -> Result<Arc<ClientConfig>, TlsProfileError> {
        if versions == TlsVersions::All {
            return Ok(Arc::clone(&self.tls_config));
        }
        let mut spec = self.spec.clone();
        spec.tls_versions
            .retain(|v| versions.allows(v.to_rustls_version()));
        spec.build_client_config(&self.extra_roots).map(Arc::new)
    }

    /// Return the active [`TlsProfileSpec`].
    #[must_use]
    pub fn spec(&self) -> &TlsProfileSpec {
        &self.spec
    }

    /// Return the active [`BrowserTlsProfile`].
    #[must_use]
    pub const fn profile(&self) -> BrowserTlsProfile {
        self.spec.profile
    }

    /// Enforce `ScopePolicy` + `PinnedResolver` dial-time SSRF pinning, open a connection the way
    /// `upstream` says, and complete a verified TLS handshake with the configured browser profile.
    pub async fn connect(
        &self,
        policy: &ScopePolicy,
        upstream: &Upstream,
        host: &str,
        port: u16,
        risk: ActionRisk,
    ) -> Result<PinnedTlsConnection, TlsProfileError> {
        let clean_host = host.trim();
        if clean_host.is_empty() || port == 0 {
            return Err(TlsProfileError::InvalidServerName(
                host.to_string(),
                "host must be non-empty and port must be non-zero".to_string(),
            ));
        }

        let host_port = format_host_port(clean_host, port);
        match policy.evaluate_host(&host_port, risk) {
            PolicyDecision::Allow => {}
            PolicyDecision::Deny { reason } | PolicyDecision::RequireApproval { reason } => {
                return Err(TlsProfileError::PolicyDenied {
                    host: host_port,
                    reason,
                });
            }
        }

        let route = dial::route(
            policy,
            &self.resolver,
            None,
            upstream,
            clean_host,
            port,
            risk,
        )
        .await
        .map_err(|err| match err {
            RouteError::Target(err) => TlsProfileError::from(err),
            RouteError::Refused(reason) | RouteError::Own(reason) => {
                TlsProfileError::PolicyDenied {
                    host: host_port.clone(),
                    reason,
                }
            }
        })?;
        let tcp = route.connect(true).await?;
        let pinned_addr = match route.proxy() {
            Some(_) => route.addr(),
            None => tcp.tcp().peer_addr().ok(),
        };

        let mut config = self.config_within(route.tls_versions())?;
        if let Some(identity) = route.identity() {
            let certified = CertifiedKey::from_der(
                identity.cert_chain().to_vec(),
                identity.to_private_key_der(),
                &rustls::crypto::aws_lc_rs::default_provider(),
            )
            .map_err(std::io::Error::other)?;
            Arc::make_mut(&mut config).client_auth_cert_resolver =
                Arc::new(SingleCertAndKey::from(certified));
        }
        let tls_stream = dial::limited(
            route.timeouts().connect(),
            "no TLS handshake",
            handshake(config, tcp, clean_host),
        )
        .await?;
        let (_, conn) = tls_stream.get_ref();
        let negotiated_version = conn
            .protocol_version()
            .and_then(TlsProtocolVersion::from_rustls_version);
        let negotiated_cipher = conn
            .negotiated_cipher_suite()
            .map(|cs| format!("{:?}", cs.suite()));
        let negotiated_alpn = conn
            .alpn_protocol()
            .map(|bytes| String::from_utf8_lossy(bytes).into_owned());

        Ok(PinnedTlsConnection {
            stream: tls_stream,
            pinned_addr,
            profile: self.spec.profile,
            negotiated_version,
            negotiated_cipher,
            negotiated_alpn,
        })
    }

    /// Upgrade an already-pinned [`TcpStream`] to TLS using this profile's verified `ClientConfig`.
    pub async fn connect_over_stream(
        &self,
        tcp: TcpStream,
        host: &str,
    ) -> Result<TlsStream<TcpStream>, TlsProfileError> {
        handshake(Arc::clone(&self.tls_config), tcp, host).await
    }
}

async fn handshake<S: AsyncRead + AsyncWrite + Unpin>(
    config: Arc<ClientConfig>,
    tcp: S,
    host: &str,
) -> Result<TlsStream<S>, TlsProfileError> {
    let bare = host.trim().trim_matches(['[', ']']);
    let server_name = ServerName::try_from(bare.to_string())
        .map_err(|e| TlsProfileError::InvalidServerName(host.to_string(), e.to_string()))?;
    Ok(TlsConnector::from(config).connect(server_name, tcp).await?)
}

/// Structured representation of a parsed TLS ClientHello message captured from the wire.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ParsedClientHello {
    pub record_version: u16,
    pub legacy_version: u16,
    pub supported_versions: Vec<u16>,
    pub cipher_suites: Vec<u16>,
    pub extensions: Vec<u16>,
    pub supported_groups: Vec<u16>,
    pub ec_point_formats: Vec<u8>,
    pub signature_algorithms: Vec<u16>,
    pub alpn_protocols: Vec<String>,
    pub sni: Option<String>,
    pub raw_len: usize,
}

/// Deterministic JA3 + FoxIO JA4 fingerprint report derived from a TLS ClientHello.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TlsFingerprintReport {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub profile: Option<BrowserTlsProfile>,
    /// Salesforce JA3 canonical string (`SSLVersion,Ciphers,Extensions,EllipticCurves,ECPointFormats`).
    pub ja3_string: String,
    /// Lowercase 32-character RFC 1321 MD5 digest of `ja3_string`.
    pub ja3_md5: String,
    /// FoxIO JA4 fingerprint (`JA4_a_JA4_b_JA4_c`, 36 characters).
    pub ja4: String,
    /// Unhashed FoxIO JA4 raw form (`JA4_a_sortedCiphers_sortedExts_sigAlgs`) for audit transparency.
    pub ja4_raw: String,
    /// Highest advertised TLS version (`"1.3"`, `"1.2"`, etc.).
    pub tls_version: String,
    pub legacy_version: u16,
    /// Non-GREASE wire cipher suite IDs in ClientHello order.
    pub cipher_suites: Vec<u16>,
    /// Human-readable IANA cipher suite names (or hex fallback for unknown IDs).
    pub cipher_suite_names: Vec<String>,
    /// Non-GREASE TLS extension IDs in ClientHello order.
    pub extensions: Vec<u16>,
    /// Non-GREASE supported elliptic curve / named group IDs in ClientHello order.
    pub supported_groups: Vec<u16>,
    /// Advertised ALPN protocol names in ClientHello order.
    pub alpn_protocols: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sni: Option<String>,
    pub client_hello_len: usize,
}

/// Return `true` if `val` is an RFC 8701 TLS GREASE code point (`0x?a?a` with identical nibbles).
#[must_use]
pub const fn is_grease(val: u16) -> bool {
    (val & 0x0f0f) == 0x0a0a && ((val >> 8) == (val & 0x00ff))
}

/// Read a single TLS Handshake record (expected to contain ClientHello) from `stream` with
/// strict length bounds and zero panics.
pub async fn capture_wire_client_hello<S>(stream: &mut S) -> Result<Vec<u8>, TlsProfileError>
where
    S: AsyncRead + Unpin,
{
    let mut header = [0u8; 5];
    stream.read_exact(&mut header).await.map_err(|e| {
        TlsProfileError::MalformedClientHello(format!("failed to read TLS record header: {e}"))
    })?;

    if header[0] != 0x16 {
        return Err(TlsProfileError::MalformedClientHello(format!(
            "expected TLS Handshake record type 0x16, got 0x{:02x}",
            header[0]
        )));
    }
    let payload_len = usize::from(u16::from_be_bytes([header[3], header[4]]));
    if payload_len == 0 || payload_len > MAX_TLS_RECORD_PAYLOAD {
        return Err(TlsProfileError::MalformedClientHello(format!(
            "invalid TLS record payload length {payload_len}"
        )));
    }

    let mut raw = Vec::with_capacity(5 + payload_len);
    raw.extend_from_slice(&header);
    raw.resize(5 + payload_len, 0u8);
    stream.read_exact(&mut raw[5..]).await.map_err(|e| {
        TlsProfileError::MalformedClientHello(format!("truncated TLS record payload: {e}"))
    })?;
    Ok(raw)
}

/// Parse raw TLS record bytes containing a ClientHello handshake message without panicking
/// on truncated, oversized, zero-length, or adversarial inputs.
pub fn parse_client_hello(raw: &[u8]) -> Result<ParsedClientHello, TlsProfileError> {
    if raw.is_empty() {
        return Err(TlsProfileError::MalformedClientHello(
            "empty ClientHello buffer".to_string(),
        ));
    }
    if raw.len() > MAX_CLIENT_HELLO_BYTES {
        return Err(TlsProfileError::MalformedClientHello(format!(
            "ClientHello buffer {} exceeds maximum {MAX_CLIENT_HELLO_BYTES} bytes",
            raw.len()
        )));
    }

    let mut rec = ByteCursor::new(raw);
    let content_type = rec.read_u8("record content_type")?;
    if content_type != 0x16 {
        return Err(TlsProfileError::MalformedClientHello(format!(
            "expected Handshake record (0x16), got 0x{content_type:02x}"
        )));
    }
    let record_version = rec.read_u16("record version")?;
    if !(0x0300..=0x0304).contains(&record_version) {
        return Err(TlsProfileError::MalformedClientHello(format!(
            "unsupported TLS record version 0x{record_version:04x}"
        )));
    }
    let record_len = usize::from(rec.read_u16("record length")?);
    if record_len == 0 || record_len > MAX_TLS_RECORD_PAYLOAD {
        return Err(TlsProfileError::MalformedClientHello(format!(
            "invalid TLS record length {record_len}"
        )));
    }
    let record_payload = rec.read_slice(record_len, "record payload")?;

    let mut hs = ByteCursor::new(record_payload);
    let handshake_type = hs.read_u8("handshake type")?;
    if handshake_type != 0x01 {
        return Err(TlsProfileError::MalformedClientHello(format!(
            "expected ClientHello handshake type (0x01), got 0x{handshake_type:02x}"
        )));
    }
    let handshake_len = hs.read_u24("handshake length")?;
    let body = hs.read_slice(handshake_len, "ClientHello body")?;

    let mut cur = ByteCursor::new(body);
    let legacy_version = cur.read_u16("client legacy_version")?;
    let _random = cur.read_slice(32, "client random")?;

    let session_id_len = usize::from(cur.read_u8("session_id length")?);
    if session_id_len > MAX_SESSION_ID_LEN {
        return Err(TlsProfileError::MalformedClientHello(format!(
            "session_id length {session_id_len} exceeds {MAX_SESSION_ID_LEN}"
        )));
    }
    let _session_id = cur.read_slice(session_id_len, "session_id")?;

    let ciphers_len = usize::from(cur.read_u16("cipher_suites length")?);
    if ciphers_len == 0 || !ciphers_len.is_multiple_of(2) {
        return Err(TlsProfileError::MalformedClientHello(format!(
            "invalid cipher_suites byte length {ciphers_len}"
        )));
    }
    let ciphers_bytes = cur.read_slice(ciphers_len, "cipher_suites")?;
    let mut cipher_suites = Vec::with_capacity(ciphers_len / 2);
    let mut c_cur = ByteCursor::new(ciphers_bytes);
    while c_cur.remaining() > 0 {
        cipher_suites.push(c_cur.read_u16("cipher suite")?);
    }

    let comp_len = usize::from(cur.read_u8("compression_methods length")?);
    if comp_len == 0 {
        return Err(TlsProfileError::MalformedClientHello(
            "compression_methods length must be >= 1".to_string(),
        ));
    }
    let _comp = cur.read_slice(comp_len, "compression_methods")?;

    let mut extensions = Vec::new();
    let mut supported_versions = Vec::new();
    let mut supported_groups = Vec::new();
    let mut ec_point_formats = Vec::new();
    let mut signature_algorithms = Vec::new();
    let mut alpn_protocols = Vec::new();
    let mut sni: Option<String> = None;

    if cur.remaining() > 0 {
        let exts_total_len = usize::from(cur.read_u16("extensions length")?);
        let exts_bytes = cur.read_slice(exts_total_len, "extensions payload")?;
        if cur.remaining() != 0 {
            return Err(TlsProfileError::MalformedClientHello(format!(
                "{} trailing bytes after ClientHello extensions",
                cur.remaining()
            )));
        }

        let mut e_cur = ByteCursor::new(exts_bytes);
        while e_cur.remaining() > 0 {
            let ext_type = e_cur.read_u16("extension type")?;
            let ext_len = usize::from(e_cur.read_u16("extension length")?);
            let ext_data = e_cur.read_slice(ext_len, "extension data")?;
            extensions.push(ext_type);

            match ext_type {
                0x0000 => {
                    sni = parse_sni_extension(ext_data)?;
                }
                0x000a => {
                    supported_groups = parse_u16_vec_extension(ext_data, "supported_groups")?;
                }
                0x000b => {
                    ec_point_formats = parse_ec_point_formats_extension(ext_data)?;
                }
                0x000d => {
                    signature_algorithms =
                        parse_u16_vec_extension(ext_data, "signature_algorithms")?;
                }
                0x0010 => {
                    alpn_protocols = parse_alpn_extension(ext_data)?;
                }
                0x002b => {
                    supported_versions = parse_supported_versions_extension(ext_data)?;
                }
                _ => {}
            }
        }
    }

    Ok(ParsedClientHello {
        record_version,
        legacy_version,
        supported_versions,
        cipher_suites,
        extensions,
        supported_groups,
        ec_point_formats,
        signature_algorithms,
        alpn_protocols,
        sni,
        raw_len: 5 + record_len,
    })
}

/// Compute a deterministic Salesforce JA3 + FoxIO JA4 [`TlsFingerprintReport`] from a
/// [`ParsedClientHello`].
#[must_use]
pub fn fingerprint_client_hello(
    hello: &ParsedClientHello,
    profile: Option<BrowserTlsProfile>,
) -> TlsFingerprintReport {
    let ciphers: Vec<u16> = hello
        .cipher_suites
        .iter()
        .copied()
        .filter(|&c| !is_grease(c))
        .collect();
    let extensions: Vec<u16> = hello
        .extensions
        .iter()
        .copied()
        .filter(|&e| !is_grease(e))
        .collect();
    let groups: Vec<u16> = hello
        .supported_groups
        .iter()
        .copied()
        .filter(|&g| !is_grease(g))
        .collect();
    let sig_algs: Vec<u16> = hello
        .signature_algorithms
        .iter()
        .copied()
        .filter(|&s| !is_grease(s))
        .collect();

    // Salesforce JA3: SSLVersion,Ciphers,Extensions,EllipticCurves,EllipticCurvePointFormats
    let ja3_ciphers = join_decimal_u16(&ciphers);
    let ja3_exts = join_decimal_u16(&extensions);
    let ja3_groups = join_decimal_u16(&groups);
    let ja3_ec_pf: String = hello
        .ec_point_formats
        .iter()
        .map(u8::to_string)
        .collect::<Vec<_>>()
        .join("-");
    let ja3_string = format!(
        "{},{ja3_ciphers},{ja3_exts},{ja3_groups},{ja3_ec_pf}",
        hello.legacy_version
    );
    let ja3_md5 = md5_hex(ja3_string.as_bytes());

    // FoxIO JA4: JA4_a_JA4_b_JA4_c
    let highest_ver = hello
        .supported_versions
        .iter()
        .copied()
        .filter(|&v| !is_grease(v))
        .max()
        .unwrap_or(hello.legacy_version);
    let (ja4_ver, tls_version) = match highest_ver {
        0x0304 => ("13", "TLS 1.3".to_string()),
        0x0303 => ("12", "TLS 1.2".to_string()),
        0x0302 => ("11", "TLS 1.1".to_string()),
        0x0301 => ("10", "TLS 1.0".to_string()),
        0x0300 => ("s3", "SSL 3.0".to_string()),
        0x0002 => ("s2", "SSL 2.0".to_string()),
        other => ("00", format!("0x{other:04x}")),
    };

    let sni_char = match hello.sni.as_deref() {
        Some(host) if !host.is_empty() && host.parse::<IpAddr>().is_err() => 'd',
        _ => 'i',
    };
    let cipher_count = ciphers.len().min(99);
    let ext_count = extensions.len().min(99);
    let alpn_code = ja4_alpn_code(hello.alpn_protocols.first().map(String::as_str));
    let ja4_a = format!("t{ja4_ver}{sni_char}{cipher_count:02}{ext_count:02}{alpn_code}");

    // JA4_b: sorted non-GREASE 4-char lowercase hex ciphers, comma-separated, SHA-256[..12]
    let mut sorted_ciphers = ciphers.clone();
    sorted_ciphers.sort_unstable();
    let sorted_ciphers_str = join_hex4_u16(&sorted_ciphers);
    let ja4_b = if sorted_ciphers_str.is_empty() {
        "000000000000".to_string()
    } else {
        sha256_prefix_12(sorted_ciphers_str.as_bytes())
    };

    // JA4_c: sorted non-GREASE extensions (excluding SNI 0x0000 and ALPN 0x0010),
    // followed by `_` and original-order signature_algorithms when present, SHA-256[..12]
    let mut sorted_exts: Vec<u16> = extensions
        .iter()
        .copied()
        .filter(|&e| e != 0x0000 && e != 0x0010)
        .collect();
    sorted_exts.sort_unstable();
    let sorted_exts_str = join_hex4_u16(&sorted_exts);
    let sig_algs_str = join_hex4_u16(&sig_algs);

    let ja4_c_input = match (sorted_exts_str.is_empty(), sig_algs_str.is_empty()) {
        (true, true) => String::new(),
        (false, true) => sorted_exts_str.clone(),
        (true, false) => format!("_{sig_algs_str}"),
        (false, false) => format!("{sorted_exts_str}_{sig_algs_str}"),
    };
    let ja4_c = if ja4_c_input.is_empty() {
        "000000000000".to_string()
    } else {
        sha256_prefix_12(ja4_c_input.as_bytes())
    };

    let ja4 = format!("{ja4_a}_{ja4_b}_{ja4_c}");
    let ja4_raw = format!("{ja4_a}_{sorted_ciphers_str}_{ja4_c_input}");

    let cipher_suite_names = ciphers
        .iter()
        .map(|&id| match id {
            0x00ff => "TLS_EMPTY_RENEGOTIATION_INFO_SCSV".to_string(),
            _ => TlsCipherSuite::from_wire_id(id)
                .map_or_else(|| format!("0x{id:04x}"), |cs| cs.iana_name().to_string()),
        })
        .collect();

    TlsFingerprintReport {
        profile,
        ja3_string,
        ja3_md5,
        ja4,
        ja4_raw,
        tls_version,
        legacy_version: hello.legacy_version,
        cipher_suites: ciphers,
        cipher_suite_names,
        extensions,
        supported_groups: groups,
        alpn_protocols: hello.alpn_protocols.clone(),
        sni: hello.sni.clone(),
        client_hello_len: hello.raw_len,
    }
}

/// Parse raw TLS ClientHello record bytes and immediately compute its [`TlsFingerprintReport`].
pub fn inspect_client_hello_bytes(
    raw: &[u8],
    profile: Option<BrowserTlsProfile>,
) -> Result<TlsFingerprintReport, TlsProfileError> {
    let parsed = parse_client_hello(raw)?;
    Ok(fingerprint_client_hello(&parsed, profile))
}

/// Drive a real in-memory loopback rustls handshake for `profile`, capture the exact
/// ClientHello bytes emitted on the wire, and return its deterministic JA3/JA4
/// [`TlsFingerprintReport`].
pub async fn inspect_profile_client_hello(
    profile: BrowserTlsProfile,
    sni_host: &str,
) -> Result<TlsFingerprintReport, TlsProfileError> {
    inspect_spec_client_hello(&profile.spec(), sni_host).await
}

/// Drive a real in-memory loopback rustls handshake for `spec`, capture the exact
/// ClientHello bytes emitted on the wire, and return its deterministic JA3/JA4
/// [`TlsFingerprintReport`].
pub async fn inspect_spec_client_hello(
    spec: &TlsProfileSpec,
    sni_host: &str,
) -> Result<TlsFingerprintReport, TlsProfileError> {
    let config = spec.build_client_config(&[])?;
    let bare = sni_host.trim().trim_matches(['[', ']']);
    let server_name = ServerName::try_from(bare.to_string())
        .map_err(|e| TlsProfileError::InvalidServerName(sni_host.to_string(), e.to_string()))?;

    let (client_io, mut server_io) = tokio::io::duplex(MAX_CLIENT_HELLO_BYTES);
    let connector = TlsConnector::from(Arc::new(config));

    let client_task = tokio::spawn(async move {
        let _ = connector.connect(server_name, client_io).await;
    });

    let raw_record = capture_wire_client_hello(&mut server_io).await?;
    drop(server_io);
    let _ = client_task.await;

    inspect_client_hello_bytes(&raw_record, Some(spec.profile))
}

struct ByteCursor<'a> {
    buf: &'a [u8],
    pos: usize,
}

impl<'a> ByteCursor<'a> {
    const fn new(buf: &'a [u8]) -> Self {
        Self { buf, pos: 0 }
    }

    const fn remaining(&self) -> usize {
        self.buf.len().saturating_sub(self.pos)
    }

    fn read_slice(&mut self, len: usize, label: &str) -> Result<&'a [u8], TlsProfileError> {
        let end = self.pos.checked_add(len).ok_or_else(|| {
            TlsProfileError::MalformedClientHello(format!("integer overflow reading {label}"))
        })?;
        let slice = self.buf.get(self.pos..end).ok_or_else(|| {
            TlsProfileError::MalformedClientHello(format!(
                "truncated ClientHello while reading {label} (needed {len} bytes, {} remaining)",
                self.remaining()
            ))
        })?;
        self.pos = end;
        Ok(slice)
    }

    fn read_u8(&mut self, label: &str) -> Result<u8, TlsProfileError> {
        let s = self.read_slice(1, label)?;
        s.first()
            .copied()
            .ok_or_else(|| TlsProfileError::MalformedClientHello(format!("missing byte {label}")))
    }

    fn read_u16(&mut self, label: &str) -> Result<u16, TlsProfileError> {
        let s = self.read_slice(2, label)?;
        let bytes: [u8; 2] = s
            .try_into()
            .map_err(|_| TlsProfileError::MalformedClientHello(format!("short u16 {label}")))?;
        Ok(u16::from_be_bytes(bytes))
    }

    fn read_u24(&mut self, label: &str) -> Result<usize, TlsProfileError> {
        let s = self.read_slice(3, label)?;
        let bytes: [u8; 3] = s
            .try_into()
            .map_err(|_| TlsProfileError::MalformedClientHello(format!("short u24 {label}")))?;
        Ok(
            ((usize::from(bytes[0])) << 16)
                | ((usize::from(bytes[1])) << 8)
                | usize::from(bytes[2]),
        )
    }
}

fn parse_sni_extension(data: &[u8]) -> Result<Option<String>, TlsProfileError> {
    if data.is_empty() {
        return Ok(None);
    }
    let mut cur = ByteCursor::new(data);
    let list_len = usize::from(cur.read_u16("sni list length")?);
    let list = cur.read_slice(list_len, "sni list")?;
    if cur.remaining() != 0 {
        return Err(TlsProfileError::MalformedClientHello(
            "trailing bytes in SNI extension".to_string(),
        ));
    }
    let mut l_cur = ByteCursor::new(list);
    let mut host_name = None;
    while l_cur.remaining() > 0 {
        let name_type = l_cur.read_u8("sni name_type")?;
        let name_len = usize::from(l_cur.read_u16("sni name_len")?);
        let name_bytes = l_cur.read_slice(name_len, "sni name")?;
        if name_type == 0x00 && host_name.is_none() {
            let s = std::str::from_utf8(name_bytes).map_err(|_| {
                TlsProfileError::MalformedClientHello("non-UTF-8 SNI hostname".to_string())
            })?;
            host_name = Some(s.to_string());
        }
    }
    Ok(host_name)
}

fn parse_u16_vec_extension(data: &[u8], label: &str) -> Result<Vec<u16>, TlsProfileError> {
    let mut cur = ByteCursor::new(data);
    let list_len = usize::from(cur.read_u16(label)?);
    if !list_len.is_multiple_of(2) {
        return Err(TlsProfileError::MalformedClientHello(format!(
            "odd byte length {list_len} in {label} extension"
        )));
    }
    let list = cur.read_slice(list_len, label)?;
    if cur.remaining() != 0 {
        return Err(TlsProfileError::MalformedClientHello(format!(
            "trailing bytes in {label} extension"
        )));
    }
    let mut out = Vec::with_capacity(list_len / 2);
    let mut l_cur = ByteCursor::new(list);
    while l_cur.remaining() > 0 {
        out.push(l_cur.read_u16(label)?);
    }
    Ok(out)
}

fn parse_ec_point_formats_extension(data: &[u8]) -> Result<Vec<u8>, TlsProfileError> {
    let mut cur = ByteCursor::new(data);
    let list_len = usize::from(cur.read_u8("ec_point_formats length")?);
    let list = cur.read_slice(list_len, "ec_point_formats")?;
    if cur.remaining() != 0 {
        return Err(TlsProfileError::MalformedClientHello(
            "trailing bytes in ec_point_formats extension".to_string(),
        ));
    }
    Ok(list.to_vec())
}

fn parse_alpn_extension(data: &[u8]) -> Result<Vec<String>, TlsProfileError> {
    let mut cur = ByteCursor::new(data);
    let list_len = usize::from(cur.read_u16("alpn list length")?);
    let list = cur.read_slice(list_len, "alpn list")?;
    if cur.remaining() != 0 {
        return Err(TlsProfileError::MalformedClientHello(
            "trailing bytes in ALPN extension".to_string(),
        ));
    }
    let mut out = Vec::new();
    let mut l_cur = ByteCursor::new(list);
    while l_cur.remaining() > 0 {
        let proto_len = usize::from(l_cur.read_u8("alpn protocol length")?);
        if proto_len == 0 {
            return Err(TlsProfileError::MalformedClientHello(
                "zero-length ALPN protocol entry".to_string(),
            ));
        }
        let proto = l_cur.read_slice(proto_len, "alpn protocol")?;
        out.push(String::from_utf8_lossy(proto).into_owned());
    }
    Ok(out)
}

fn parse_supported_versions_extension(data: &[u8]) -> Result<Vec<u16>, TlsProfileError> {
    let mut cur = ByteCursor::new(data);
    let list_len = usize::from(cur.read_u8("supported_versions length")?);
    if list_len == 0 || !list_len.is_multiple_of(2) {
        return Err(TlsProfileError::MalformedClientHello(format!(
            "invalid supported_versions length {list_len}"
        )));
    }
    let list = cur.read_slice(list_len, "supported_versions")?;
    if cur.remaining() != 0 {
        return Err(TlsProfileError::MalformedClientHello(
            "trailing bytes in supported_versions extension".to_string(),
        ));
    }
    let mut out = Vec::with_capacity(list_len / 2);
    let mut l_cur = ByteCursor::new(list);
    while l_cur.remaining() > 0 {
        out.push(l_cur.read_u16("supported_version")?);
    }
    Ok(out)
}

fn ja4_alpn_code(first_alpn: Option<&str>) -> String {
    let Some(proto) = first_alpn else {
        return "00".to_string();
    };
    let bytes = proto.as_bytes();
    let (Some(&first), Some(&last)) = (bytes.first(), bytes.last()) else {
        return "00".to_string();
    };
    if first.is_ascii_alphanumeric() && last.is_ascii_alphanumeric() {
        let mut s = String::with_capacity(2);
        s.push(char::from(first));
        s.push(char::from(last));
        s
    } else {
        let first_hex = format!("{first:02x}");
        let last_hex = format!("{last:02x}");
        let mut s = String::with_capacity(2);
        if let Some(ch) = first_hex.chars().next() {
            s.push(ch);
        }
        if let Some(ch) = last_hex.chars().next_back() {
            s.push(ch);
        }
        s
    }
}

fn join_decimal_u16(values: &[u16]) -> String {
    values
        .iter()
        .map(u16::to_string)
        .collect::<Vec<_>>()
        .join("-")
}

fn join_hex4_u16(values: &[u16]) -> String {
    values
        .iter()
        .map(|v| format!("{v:04x}"))
        .collect::<Vec<_>>()
        .join(",")
}

fn sha256_prefix_12(input: &[u8]) -> String {
    let digest = Sha256::digest(input);
    let full = hex::encode(digest);
    full.chars().take(12).collect()
}

fn format_host_port(host: &str, port: u16) -> String {
    if host.contains(':') && !host.starts_with('[') {
        format!("[{host}]:{port}")
    } else {
        format!("{host}:{port}")
    }
}

fn contains_header_crlf_or_nul(s: &str) -> bool {
    s.bytes().any(|b| matches!(b, b'\r' | b'\n' | b'\0'))
}

/// Pure-Rust RFC 1321 MD5 used strictly for deterministic Salesforce JA3 fingerprint digests
/// (non-cryptographic fingerprint identifier only).
fn md5_hex(input: &[u8]) -> String {
    const SHIFTS: [u32; 64] = [
        7, 12, 17, 22, 7, 12, 17, 22, 7, 12, 17, 22, 7, 12, 17, 22, 5, 9, 14, 20, 5, 9, 14, 20, 5,
        9, 14, 20, 5, 9, 14, 20, 4, 11, 16, 23, 4, 11, 16, 23, 4, 11, 16, 23, 4, 11, 16, 23, 6, 10,
        15, 21, 6, 10, 15, 21, 6, 10, 15, 21, 6, 10, 15, 21,
    ];
    const K: [u32; 64] = [
        0xd76aa478, 0xe8c7b756, 0x242070db, 0xc1bdceee, 0xf57c0faf, 0x4787c62a, 0xa8304613,
        0xfd469501, 0x698098d8, 0x8b44f7af, 0xffff5bb1, 0x895cd7be, 0x6b901122, 0xfd987193,
        0xa679438e, 0x49b40821, 0xf61e2562, 0xc040b340, 0x265e5a51, 0xe9b6c7aa, 0xd62f105d,
        0x02441453, 0xd8a1e681, 0xe7d3fbc8, 0x21e1cde6, 0xc33707d6, 0xf4d50d87, 0x455a14ed,
        0xa9e3e905, 0xfcefa3f8, 0x676f02d9, 0x8d2a4c8a, 0xfffa3942, 0x8771f681, 0x6d9d6122,
        0xfde5380c, 0xa4beea44, 0x4bdecfa9, 0xf6bb4b60, 0xbebfbc70, 0x289b7ec6, 0xeaa127fa,
        0xd4ef3085, 0x04881d05, 0xd9d4d039, 0xe6db99e5, 0x1fa27cf8, 0xc4ac5665, 0xf4292244,
        0x432aff97, 0xab9423a7, 0xfc93a039, 0x655b59c3, 0x8f0ccc92, 0xffeff47d, 0x85845dd1,
        0x6fa87e4f, 0xfe2ce6e0, 0xa3014314, 0x4e0811a1, 0xf7537e82, 0xbd3af235, 0x2ad7d2bb,
        0xeb86d391,
    ];

    let bit_len = (input.len() as u64).wrapping_mul(8);
    let mut padded = Vec::with_capacity(input.len() + 72);
    padded.extend_from_slice(input);
    padded.push(0x80);
    while padded.len() % 64 != 56 {
        padded.push(0x00);
    }
    padded.extend_from_slice(&bit_len.to_le_bytes());

    let mut a0: u32 = 0x6745_2301;
    let mut b0: u32 = 0xefcd_ab89;
    let mut c0: u32 = 0x98ba_dcfe;
    let mut d0: u32 = 0x1032_5476;

    for chunk in padded.as_chunks::<64>().0 {
        let mut m = [0u32; 16];
        for (idx, word) in m.iter_mut().enumerate() {
            let offset = idx * 4;
            if let Some(slice) = chunk.get(offset..offset + 4)
                && let Ok(bytes) = <[u8; 4]>::try_from(slice)
            {
                *word = u32::from_le_bytes(bytes);
            }
        }

        let (mut a, mut b, mut c, mut d) = (a0, b0, c0, d0);
        for i in 0..64 {
            let (f, g) = match i {
                0..=15 => ((b & c) | ((!b) & d), i),
                16..=31 => ((d & b) | ((!d) & c), (5 * i + 1) % 16),
                32..=47 => (b ^ c ^ d, (3 * i + 5) % 16),
                _ => (c ^ (b | (!d)), (7 * i) % 16),
            };
            let temp = a
                .wrapping_add(f)
                .wrapping_add(K[i])
                .wrapping_add(m[g])
                .rotate_left(SHIFTS[i])
                .wrapping_add(b);
            a = d;
            d = c;
            c = b;
            b = temp;
        }

        a0 = a0.wrapping_add(a);
        b0 = b0.wrapping_add(b);
        c0 = c0.wrapping_add(c);
        d0 = d0.wrapping_add(d);
    }

    let mut digest = [0u8; 16];
    digest[0..4].copy_from_slice(&a0.to_le_bytes());
    digest[4..8].copy_from_slice(&b0.to_le_bytes());
    digest[8..12].copy_from_slice(&c0.to_le_bytes());
    digest[12..16].copy_from_slice(&d0.to_le_bytes());
    hex::encode(digest)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn md5_matches_rfc1321_test_vectors() {
        assert_eq!(md5_hex(b""), "d41d8cd98f00b204e9800998ecf8427e");
        assert_eq!(md5_hex(b"a"), "0cc175b9c0f1b6a831c399e269772661");
        assert_eq!(md5_hex(b"abc"), "900150983cd24fb0d6963f7d28e17f72");
        assert_eq!(
            md5_hex(b"message digest"),
            "f96b697d7cb7938d525a2f31aaf161d0"
        );
        assert_eq!(
            md5_hex(b"abcdefghijklmnopqrstuvwxyz"),
            "c3fcd3d76192e4007dfb496cca67e13b"
        );
    }

    #[test]
    fn grease_detection_identifies_rfc8701_values() {
        for v in [
            0x0a0a, 0x1a1a, 0x2a2a, 0x3a3a, 0x4a4a, 0x5a5a, 0x6a6a, 0x7a7a, 0x8a8a, 0x9a9a, 0xaaaa,
            0xbaba, 0xcaca, 0xdada, 0xeaea, 0xfafa,
        ] {
            assert!(is_grease(v), "expected 0x{v:04x} to be GREASE");
        }
        assert!(!is_grease(0x1301));
        assert!(!is_grease(0x0a1a));
        assert!(!is_grease(0x0000));
    }

    #[test]
    fn ja3_and_ja4_filter_grease_and_match_spec() {
        let hello = ParsedClientHello {
            record_version: 0x0301,
            legacy_version: 0x0303,
            supported_versions: vec![0x0a0a, 0x0304, 0x0303],
            cipher_suites: vec![0x2a2a, 0x1301, 0x1302, 0x1303],
            extensions: vec![0x4a4a, 0x0000, 0x000a, 0x0010, 0x000d, 0x002b],
            supported_groups: vec![0x6a6a, 0x001d, 0x0017],
            ec_point_formats: vec![0],
            signature_algorithms: vec![0x0403, 0x0804],
            alpn_protocols: vec!["h2".to_string(), "http/1.1".to_string()],
            sni: Some("example.com".to_string()),
            raw_len: 128,
        };

        let report = fingerprint_client_hello(&hello, Some(BrowserTlsProfile::ChromeLatest));
        assert_eq!(
            report.ja3_string,
            "771,4865-4866-4867,0-10-16-13-43,29-23,0"
        );
        assert_eq!(report.ja3_md5, md5_hex(report.ja3_string.as_bytes()));
        assert!(report.ja4.starts_with("t13d0305h2_"));
        assert_eq!(report.ja4.len(), 36);
        assert_eq!(report.tls_version, "TLS 1.3");
        // JA4_c excludes SNI (0000) and ALPN (0010), sorts remaining exts (000a,000d,002b),
        // and preserves sig_algs in wire order (0403,0804).
        let expected_b = sha256_prefix_12(b"1301,1302,1303");
        let expected_c = sha256_prefix_12(b"000a,000d,002b_0403,0804");
        assert_eq!(report.ja4, format!("t13d0305h2_{expected_b}_{expected_c}"));
    }

    #[test]
    fn ja4_marks_ip_or_missing_sni_as_i_and_http1_as_h1() {
        let hello = ParsedClientHello {
            record_version: 0x0303,
            legacy_version: 0x0303,
            supported_versions: vec![0x0304],
            cipher_suites: vec![0x1302],
            extensions: vec![0x0010, 0x002b],
            supported_groups: vec![0x001d],
            ec_point_formats: vec![],
            signature_algorithms: vec![],
            alpn_protocols: vec!["http/1.1".to_string()],
            sni: Some("127.0.0.1".to_string()),
            raw_len: 96,
        };
        let report = fingerprint_client_hello(&hello, Some(BrowserTlsProfile::Default));
        assert!(report.ja4.starts_with("t13i0102h1_"));
    }
}
