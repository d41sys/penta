//! Offline mobile intercept setup wizard (Android & iOS), workspace CA certificate
//! export helper, and pinned-SPKI Chromium/Playwright launch argv builder.
//!
//! Strictly pure-Rust and zero-network: accepts only public X.509 CA certificates
//! (PEM or DER), explicitly rejects private key material, validates proxy endpoints
//! against shell/control injection, escapes all XML/plist values, and pins Chromium
//! to the workspace CA SubjectPublicKeyInfo (SPKI) SHA-256 hash.

use std::fs::{self, OpenOptions};
use std::io::Write;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
#[cfg(unix)]
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use std::path::{Component, Path, PathBuf};

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as BASE64_STANDARD;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use thiserror::Error;
use url::Url;

/// Maximum accepted CA certificate PEM payload size (64 KiB).
pub const MAX_CA_PEM_BYTES: usize = 64 * 1024;

/// Maximum accepted CA certificate DER payload size (32 KiB).
pub const MAX_CA_DER_BYTES: usize = 32 * 1024;

/// Maximum workspace label length accepted by the wizard.
pub const MAX_WORKSPACE_NAME_CHARS: usize = 64;

const CERT_PEM_BEGIN: &str = "-----BEGIN CERTIFICATE-----";
const CERT_PEM_END: &str = "-----END CERTIFICATE-----";

const DER_CERT_FILENAME: &str = "penta-workspace-ca.der";
const PEM_CERT_FILENAME: &str = "penta-workspace-ca.pem";
const IOS_MOBILECONFIG_FILENAME: &str = "penta-workspace-ca.mobileconfig";
const ANDROID_NSC_FILENAME: &str = "network_security_config.xml";

#[cfg(any(
    target_os = "macos",
    target_os = "ios",
    target_os = "freebsd",
    target_os = "openbsd",
    target_os = "netbsd",
    target_os = "dragonfly"
))]
const UNIX_O_NOFOLLOW: i32 = 0x0100;

#[cfg(all(
    any(target_os = "linux", target_os = "android"),
    any(
        target_arch = "arm",
        target_arch = "aarch64",
        target_arch = "powerpc",
        target_arch = "powerpc64",
        target_arch = "m68k"
    )
))]
const UNIX_O_NOFOLLOW: i32 = 0x8000;

#[cfg(all(
    any(target_os = "linux", target_os = "android"),
    not(any(
        target_arch = "arm",
        target_arch = "aarch64",
        target_arch = "powerpc",
        target_arch = "powerpc64",
        target_arch = "m68k"
    ))
))]
const UNIX_O_NOFOLLOW: i32 = 0x20000;

#[cfg(all(
    unix,
    not(any(
        target_os = "macos",
        target_os = "ios",
        target_os = "freebsd",
        target_os = "openbsd",
        target_os = "netbsd",
        target_os = "dragonfly",
        target_os = "linux",
        target_os = "android"
    ))
))]
const UNIX_O_NOFOLLOW: i32 = 0;

/// Errors returned by the mobile intercept setup wizard and Playwright launch builder.
#[derive(Debug, Error)]
pub enum MobileWizardError {
    #[error("invalid proxy host: {0}")]
    InvalidProxyHost(String),
    #[error("invalid proxy port {0}: must be in 1..=65535")]
    InvalidProxyPort(u16),
    #[error("unsafe proxy host '{host}': {reason}")]
    UnsafeProxyHost { host: String, reason: String },
    #[error("invalid workspace name: {0}")]
    InvalidWorkspaceName(String),
    #[error("invalid Chromium user-data-dir: {0}")]
    InvalidUserDataDir(String),
    #[error("invalid target URL: {0}")]
    InvalidTargetUrl(String),
    #[error(
        "private key material is forbidden; supply only the public workspace CA X.509 certificate"
    )]
    PrivateKeyRejected,
    #[error("invalid X.509 CA certificate: {0}")]
    InvalidCertificate(String),
    #[error("unsafe export path: {0}")]
    UnsafeExportPath(String),
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
}

/// Validated proxy host and port endpoint (shell-safe, control-byte-free, non-zero port).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProxyEndpoint {
    host: String,
    port: u16,
}

impl ProxyEndpoint {
    /// Validate and construct a proxy endpoint.
    ///
    /// Accepts `localhost`, valid IPv4/IPv6 addresses (excluding unspecified `0.0.0.0`/`::`),
    /// or RFC 1123 hostnames. Rejects shell metacharacters, whitespace, CRLF/control bytes,
    /// leading `-`, and port `0`.
    pub fn new(host: &str, port: u16) -> Result<Self, MobileWizardError> {
        if port == 0 {
            return Err(MobileWizardError::InvalidProxyPort(port));
        }
        let normalized = validate_proxy_host(host)?;
        Ok(Self {
            host: normalized,
            port,
        })
    }

    /// Construct a loopback `127.0.0.1:<port>` proxy endpoint.
    pub fn loopback(port: u16) -> Result<Self, MobileWizardError> {
        Self::new("127.0.0.1", port)
    }

    #[must_use]
    pub fn host(&self) -> &str {
        &self.host
    }

    #[must_use]
    pub fn port(&self) -> u16 {
        self.port
    }

    /// Return true when the proxy host targets local loopback (`127.0.0.0/8`, `::1`, or `localhost`).
    #[must_use]
    pub fn is_loopback(&self) -> bool {
        if self.host.eq_ignore_ascii_case("localhost") {
            return true;
        }
        match self.host.parse::<IpAddr>() {
            Ok(IpAddr::V4(v4)) => v4.is_loopback(),
            Ok(IpAddr::V6(v6)) => v6.is_loopback(),
            Err(_) => false,
        }
    }

    /// Return true when the proxy host is loopback or a private LAN IP (RFC 1918 / link-local / IPv6 ULA).
    #[must_use]
    pub fn is_local_or_private_lan(&self) -> bool {
        if self.is_loopback() {
            return true;
        }
        match self.host.parse::<IpAddr>() {
            Ok(IpAddr::V4(v4)) => is_private_lan_v4(v4),
            Ok(IpAddr::V6(v6)) => is_private_lan_v6(v6),
            Err(_) => false,
        }
    }

    /// Format as `host:port` (bracketing IPv6 literals per RFC 3986).
    #[must_use]
    pub fn authority(&self) -> String {
        if self.host.contains(':') {
            format!("[{}]:{}", self.host, self.port)
        } else {
            format!("{}:{}", self.host, self.port)
        }
    }

    /// Format as `http://<authority>` suitable for Chromium `--proxy-server`.
    #[must_use]
    pub fn http_proxy_url(&self) -> String {
        format!("http://{}", self.authority())
    }
}

/// Public-only metadata and fingerprints derived from a workspace X.509 CA certificate.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WorkspaceCaSummary {
    cert_der: Vec<u8>,
    cert_pem: String,
    cert_sha256_hex: String,
    cert_sha256_colon: String,
    spki_sha256_base64: String,
    cert_short_id: String,
}

impl WorkspaceCaSummary {
    /// Parse and validate a public X.509 CA certificate from PEM text.
    ///
    /// Rejects any input containing private key markers or non-`CERTIFICATE` PEM blocks.
    pub fn from_pem(pem: &str) -> Result<Self, MobileWizardError> {
        if pem.len() > MAX_CA_PEM_BYTES {
            return Err(MobileWizardError::InvalidCertificate(format!(
                "PEM exceeds maximum allowed size of {MAX_CA_PEM_BYTES} bytes"
            )));
        }
        if contains_private_key_marker(pem) {
            return Err(MobileWizardError::PrivateKeyRejected);
        }
        if pem.bytes().any(|b| b == b'\0') {
            return Err(MobileWizardError::InvalidCertificate(
                "PEM must not contain NUL bytes".to_string(),
            ));
        }

        let mut begin_count = 0usize;
        let mut end_count = 0usize;
        let mut in_block = false;
        let mut b64 = String::new();

        for raw_line in pem.lines() {
            let line = raw_line.trim();
            if line.is_empty() {
                continue;
            }
            if line.starts_with("-----BEGIN ") {
                if line != CERT_PEM_BEGIN {
                    return Err(MobileWizardError::InvalidCertificate(format!(
                        "unexpected PEM block header '{line}'; only public CERTIFICATE blocks are permitted"
                    )));
                }
                if in_block {
                    return Err(MobileWizardError::InvalidCertificate(
                        "nested PEM BEGIN marker".to_string(),
                    ));
                }
                begin_count += 1;
                in_block = true;
                continue;
            }
            if line.starts_with("-----END ") {
                if line != CERT_PEM_END || !in_block {
                    return Err(MobileWizardError::InvalidCertificate(
                        "mismatched or unexpected PEM END marker".to_string(),
                    ));
                }
                end_count += 1;
                in_block = false;
                continue;
            }
            if in_block {
                if !line
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'+' | b'/' | b'='))
                {
                    return Err(MobileWizardError::InvalidCertificate(
                        "PEM certificate body contains invalid Base64 characters".to_string(),
                    ));
                }
                b64.push_str(line);
            } else {
                return Err(MobileWizardError::InvalidCertificate(
                    "unexpected trailing or leading content outside PEM CERTIFICATE block"
                        .to_string(),
                ));
            }
        }

        if begin_count != 1 || end_count != 1 || in_block || b64.is_empty() {
            return Err(MobileWizardError::InvalidCertificate(
                "expected exactly one well-formed PEM CERTIFICATE block".to_string(),
            ));
        }

        let der = BASE64_STANDARD.decode(&b64).map_err(|err| {
            MobileWizardError::InvalidCertificate(format!("invalid PEM Base64 encoding: {err}"))
        })?;
        Self::from_der(&der)
    }

    /// Parse and validate a public X.509 CA certificate from raw DER bytes.
    ///
    /// Computes the certificate SHA-256 fingerprint and extracts the DER
    /// `SubjectPublicKeyInfo` to derive Chromium's exact SPKI SHA-256 pin.
    pub fn from_der(der: &[u8]) -> Result<Self, MobileWizardError> {
        if der.is_empty() {
            return Err(MobileWizardError::InvalidCertificate(
                "DER certificate must not be empty".to_string(),
            ));
        }
        if der.len() > MAX_CA_DER_BYTES {
            return Err(MobileWizardError::InvalidCertificate(format!(
                "DER certificate exceeds maximum allowed size of {MAX_CA_DER_BYTES} bytes"
            )));
        }
        if let Ok(as_utf8) = std::str::from_utf8(der)
            && contains_private_key_marker(as_utf8)
        {
            return Err(MobileWizardError::PrivateKeyRejected);
        }

        let spki_der = extract_spki_from_x509_der(der)?;
        let cert_digest = Sha256::digest(der);
        let cert_sha256_hex = hex::encode(cert_digest);
        let cert_sha256_colon = format_colon_fingerprint(&cert_digest);
        let cert_short_id = cert_sha256_hex.chars().take(8).collect::<String>();

        let spki_digest = Sha256::digest(spki_der);
        let spki_sha256_base64 = BASE64_STANDARD.encode(spki_digest);

        let cert_pem = encode_canonical_cert_pem(der);

        Ok(Self {
            cert_der: der.to_vec(),
            cert_pem,
            cert_sha256_hex,
            cert_sha256_colon,
            spki_sha256_base64,
            cert_short_id,
        })
    }

    #[must_use]
    pub fn cert_der(&self) -> &[u8] {
        &self.cert_der
    }

    #[must_use]
    pub fn cert_pem(&self) -> &str {
        &self.cert_pem
    }

    #[must_use]
    pub fn cert_sha256_hex(&self) -> &str {
        &self.cert_sha256_hex
    }

    #[must_use]
    pub fn cert_sha256_colon(&self) -> &str {
        &self.cert_sha256_colon
    }

    /// Base64-encoded SHA-256 of DER `SubjectPublicKeyInfo` for Chromium
    /// `--ignore-certificate-errors-spki-list=<pin>`.
    #[must_use]
    pub fn spki_sha256_base64(&self) -> &str {
        &self.spki_sha256_base64
    }

    #[must_use]
    pub fn cert_short_id(&self) -> &str {
        &self.cert_short_id
    }
}

/// Configuration for building pre-proxied, SPKI-pinned Chromium/Playwright launch arguments.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PlaywrightLaunchConfig {
    pub proxy: ProxyEndpoint,
    pub ca: WorkspaceCaSummary,
    pub user_data_dir: PathBuf,
    pub target_url: Option<String>,
    pub headless: bool,
}

/// Build validated Chromium/Playwright launch arguments pinned strictly to the workspace CA SPKI hash.
///
/// Requires a loopback proxy endpoint, an isolated user-data directory without traversal
/// or control characters, and (when provided) a valid `http://` or `https://` target URL.
/// Never emits blanket `--ignore-certificate-errors`.
pub fn build_playwright_launch_args(
    config: &PlaywrightLaunchConfig,
) -> Result<Vec<String>, MobileWizardError> {
    if !config.proxy.is_loopback() {
        return Err(MobileWizardError::UnsafeProxyHost {
            host: config.proxy.host().to_string(),
            reason: "embedded Playwright browser requires a loopback proxy endpoint (127.0.0.1, ::1, or localhost)".to_string(),
        });
    }

    let user_data_dir = validate_user_data_dir(&config.user_data_dir)?;

    let validated_target = match &config.target_url {
        Some(raw_url) => Some(validate_target_url(raw_url)?),
        None => None,
    };

    let mut args = vec![
        format!("--proxy-server={}", config.proxy.http_proxy_url()),
        format!(
            "--ignore-certificate-errors-spki-list={}",
            config.ca.spki_sha256_base64()
        ),
        format!("--user-data-dir={user_data_dir}"),
        "--no-first-run".to_string(),
        "--no-default-browser-check".to_string(),
        "--disable-background-networking".to_string(),
        "--disable-component-update".to_string(),
        "--disable-sync".to_string(),
        "--disable-extensions".to_string(),
    ];

    if config.headless {
        args.push("--headless=new".to_string());
    }

    if let Some(target) = validated_target {
        args.push(target);
    }

    Ok(args)
}

/// Input parameters for generating an offline Android & iOS intercept setup wizard.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MobileWizardConfig {
    pub workspace_name: String,
    pub proxy: ProxyEndpoint,
    pub ca: WorkspaceCaSummary,
    pub playwright_user_data_dir: PathBuf,
    pub playwright_target_url: Option<String>,
    pub playwright_headless: bool,
}

/// Android offline intercept setup instructions, `adb reverse` command, and `network_security_config.xml`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AndroidSetupGuide {
    pub wifi_proxy_host: String,
    pub wifi_proxy_port: u16,
    pub adb_reverse_argv: Vec<String>,
    pub adb_reverse_command: String,
    pub cert_filename_der: String,
    pub cert_filename_pem: String,
    pub system_ca_hash_command: String,
    pub network_security_config_xml: String,
    pub steps: Vec<String>,
}

/// iOS offline intercept setup instructions and Apple `.mobileconfig` XML profile.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct IosSetupGuide {
    pub wifi_proxy_host: String,
    pub wifi_proxy_port: u16,
    pub cert_filename_der: String,
    pub mobileconfig_filename: String,
    pub mobileconfig_xml: String,
    pub steps: Vec<String>,
}

/// Complete offline setup bundle for Android, iOS, and pre-proxied Playwright Chromium.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MobileInterceptWizard {
    pub workspace_name: String,
    pub proxy_host: String,
    pub proxy_port: u16,
    pub ca_sha256_hex: String,
    pub ca_sha256_colon: String,
    pub ca_spki_sha256_base64: String,
    pub android: AndroidSetupGuide,
    pub ios: IosSetupGuide,
    pub playwright_args: Vec<String>,
}

/// Paths written by [`export_mobile_ca_bundle`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExportedCaBundle {
    pub der_path: PathBuf,
    pub pem_path: PathBuf,
    pub mobileconfig_path: PathBuf,
    pub android_network_security_config_path: PathBuf,
}

/// Generate a deterministic, offline Android + iOS intercept setup wizard and
/// pinned-SPKI Playwright launch arguments for the active workspace CA.
pub fn generate_mobile_intercept_wizard(
    config: &MobileWizardConfig,
) -> Result<MobileInterceptWizard, MobileWizardError> {
    let workspace_name = validate_workspace_name(&config.workspace_name)?;

    if !config.proxy.is_local_or_private_lan() {
        return Err(MobileWizardError::UnsafeProxyHost {
            host: config.proxy.host().to_string(),
            reason: "mobile proxy wizard only permits loopback or private LAN addresses (RFC 1918 / IPv6 ULA)".to_string(),
        });
    }

    let loopback_proxy = ProxyEndpoint::loopback(config.proxy.port())?;
    let playwright_args = build_playwright_launch_args(&PlaywrightLaunchConfig {
        proxy: loopback_proxy,
        ca: config.ca.clone(),
        user_data_dir: config.playwright_user_data_dir.clone(),
        target_url: config.playwright_target_url.clone(),
        headless: config.playwright_headless,
    })?;

    let port = config.proxy.port();
    let host = config.proxy.host().to_string();

    let adb_spec = format!("tcp:{port}");
    let adb_reverse_argv = vec![
        "adb".to_string(),
        "reverse".to_string(),
        adb_spec.clone(),
        adb_spec,
    ];
    let adb_reverse_command = adb_reverse_argv.join(" ");
    let system_ca_hash_command =
        format!("openssl x509 -inform DER -subject_hash_old -in {DER_CERT_FILENAME} -noout");

    let network_security_config_xml = build_android_network_security_config(
        &workspace_name,
        config.ca.cert_sha256_hex(),
        config.ca.spki_sha256_base64(),
    );

    // A loopback proxy answers this computer only, so no device reaches it over Wi-Fi.
    let loopback = config.proxy.is_loopback();
    let route = if loopback {
        format!(
            "Connect the device by USB (or start the emulator), run `{adb_reverse_command}` and set the device's proxy to 127.0.0.1:{port}."
        )
    } else {
        format!(
            "Reach the proxy over Wi-Fi (Settings -> Network & internet -> Wi-Fi -> Proxy -> Manual, host '{host}', port '{port}') or over USB (`{adb_reverse_command}`, proxy 127.0.0.1:{port})."
        )
    };
    let android_steps = vec![
        format!(
            "Export the public workspace CA certificate ({DER_CERT_FILENAME}) and verify its SHA-256 fingerprint: {}.",
            config.ca.cert_sha256_colon()
        ),
        route,
        format!(
            "Install user CA: Copy {DER_CERT_FILENAME} to the device, then in Settings open Security -> Encryption & credentials (Android 14 and later: Security & privacy -> More security & privacy -> Encryption & credentials) -> Install a certificate -> CA certificate."
        ),
        format!(
            "For Android 7+ apps targeting API 24+: Include the generated {ANDROID_NSC_FILENAME} in debug builds (res/xml/{ANDROID_NSC_FILENAME}), or on rooted/emulator test devices compute the system CA filename via `{system_ca_hash_command}` and install as <hash>.0 under /system/etc/security/cacerts/."
        ),
    ];

    let mobileconfig_xml = build_ios_mobileconfig(&workspace_name, &config.ca);

    let ios_route = if loopback {
        format!(
            "The proxy at {host}:{port} accepts connections from this computer only: an iOS Simulator reaches it, a phone needs a tunnel to this port."
        )
    } else {
        format!(
            "Configure HTTP proxy: Open Settings -> Wi-Fi -> (i) next to your network -> Configure Proxy -> Manual, set Server '{host}' and Port '{port}'."
        )
    };
    let ios_steps = vec![
        format!(
            "Transfer {IOS_MOBILECONFIG_FILENAME} (or {DER_CERT_FILENAME}) offline to the iOS device via AirDrop, Finder/Files, or local USB."
        ),
        format!(
            "Open Settings -> General -> VPN & Device Management, select the 'Penta Workspace CA' profile, verify SHA-256 fingerprint {}, and tap Install.",
            config.ca.cert_sha256_colon()
        ),
        "Enable full TLS trust: Open Settings -> General -> About -> Certificate Trust Settings and toggle ON full trust for the Penta Workspace CA.".to_string(),
        ios_route,
        "After testing, remove the profile from VPN & Device Management and reset Wi-Fi HTTP Proxy back to Off.".to_string(),
    ];

    Ok(MobileInterceptWizard {
        workspace_name,
        proxy_host: host.clone(),
        proxy_port: port,
        ca_sha256_hex: config.ca.cert_sha256_hex().to_string(),
        ca_sha256_colon: config.ca.cert_sha256_colon().to_string(),
        ca_spki_sha256_base64: config.ca.spki_sha256_base64().to_string(),
        android: AndroidSetupGuide {
            wifi_proxy_host: host.clone(),
            wifi_proxy_port: port,
            adb_reverse_argv,
            adb_reverse_command,
            cert_filename_der: DER_CERT_FILENAME.to_string(),
            cert_filename_pem: PEM_CERT_FILENAME.to_string(),
            system_ca_hash_command,
            network_security_config_xml,
            steps: android_steps,
        },
        ios: IosSetupGuide {
            wifi_proxy_host: host,
            wifi_proxy_port: port,
            cert_filename_der: DER_CERT_FILENAME.to_string(),
            mobileconfig_filename: IOS_MOBILECONFIG_FILENAME.to_string(),
            mobileconfig_xml,
            steps: ios_steps,
        },
        playwright_args,
    })
}

/// Safely export the public CA bundle (`.der`, `.pem`, `.mobileconfig`, and Android
/// `network_security_config.xml`) into `output_dir`.
///
/// Rejects path traversal (`..`), symlink directories or target files, and any payload
/// containing private key markers. Sets `0600` permissions on Unix.
pub fn export_mobile_ca_bundle(
    output_dir: &Path,
    wizard: &MobileInterceptWizard,
    ca: &WorkspaceCaSummary,
) -> Result<ExportedCaBundle, MobileWizardError> {
    validate_export_directory(output_dir)?;

    if contains_private_key_marker(ca.cert_pem())
        || contains_private_key_marker(&wizard.ios.mobileconfig_xml)
        || contains_private_key_marker(&wizard.android.network_security_config_xml)
    {
        return Err(MobileWizardError::PrivateKeyRejected);
    }

    let der_path = output_dir.join(DER_CERT_FILENAME);
    let pem_path = output_dir.join(PEM_CERT_FILENAME);
    let mobileconfig_path = output_dir.join(IOS_MOBILECONFIG_FILENAME);
    let android_nsc_path = output_dir.join(ANDROID_NSC_FILENAME);

    write_confined_file(&der_path, ca.cert_der())?;
    write_confined_file(&pem_path, ca.cert_pem().as_bytes())?;
    write_confined_file(&mobileconfig_path, wizard.ios.mobileconfig_xml.as_bytes())?;
    write_confined_file(
        &android_nsc_path,
        wizard.android.network_security_config_xml.as_bytes(),
    )?;

    Ok(ExportedCaBundle {
        der_path,
        pem_path,
        mobileconfig_path,
        android_network_security_config_path: android_nsc_path,
    })
}

/// Escape text and attribute values for safe emission into XML and Apple plist documents.
#[must_use]
pub fn escape_xml(input: &str) -> String {
    let mut escaped = String::with_capacity(input.len());
    for ch in input.chars() {
        match ch {
            '&' => escaped.push_str("&amp;"),
            '<' => escaped.push_str("&lt;"),
            '>' => escaped.push_str("&gt;"),
            '"' => escaped.push_str("&quot;"),
            '\'' => escaped.push_str("&apos;"),
            _ => escaped.push(ch),
        }
    }
    escaped
}

fn validate_proxy_host(raw: &str) -> Result<String, MobileWizardError> {
    if raw.is_empty() || raw.len() > 253 {
        return Err(MobileWizardError::InvalidProxyHost(
            "host must be 1..=253 ASCII characters".to_string(),
        ));
    }
    if raw != raw.trim()
        || !raw.is_ascii()
        || raw.chars().any(|c| c.is_whitespace() || c.is_control())
    {
        return Err(MobileWizardError::InvalidProxyHost(
            "host must not contain whitespace, control characters, or non-ASCII bytes".to_string(),
        ));
    }
    if raw.starts_with('-') {
        return Err(MobileWizardError::InvalidProxyHost(
            "host must not start with '-'".to_string(),
        ));
    }
    if raw.bytes().any(|b| {
        matches!(
            b,
            b';' | b'|'
                | b'&'
                | b'$'
                | b'`'
                | b'\''
                | b'"'
                | b'<'
                | b'>'
                | b'('
                | b')'
                | b'{'
                | b'}'
                | b'\\'
                | b'/'
                | b'*'
                | b'?'
                | b'!'
                | b'#'
                | b'~'
                | b'='
                | b'%'
                | b'@'
        )
    }) {
        return Err(MobileWizardError::InvalidProxyHost(
            "host contains forbidden shell or URI metacharacters".to_string(),
        ));
    }

    let unbracketed = raw
        .strip_prefix('[')
        .and_then(|s| s.strip_suffix(']'))
        .unwrap_or(raw);

    if let Ok(ip) = unbracketed.parse::<IpAddr>() {
        if ip.is_unspecified() {
            return Err(MobileWizardError::UnsafeProxyHost {
                host: raw.to_string(),
                reason:
                    "unspecified address (0.0.0.0 / ::) is not a valid proxy client destination"
                        .to_string(),
            });
        }
        return Ok(ip.to_string());
    }

    // Reject stray colons or brackets outside valid IPv6 literals.
    if raw.contains(':') || raw.contains('[') || raw.contains(']') {
        return Err(MobileWizardError::InvalidProxyHost(
            "host must be a valid IPv4/IPv6 address or RFC 1123 hostname without port".to_string(),
        ));
    }

    // Validate RFC 1123 hostname labels.
    if raw.starts_with('.') || raw.ends_with('.') || raw.contains("..") {
        return Err(MobileWizardError::InvalidProxyHost(
            "hostname must not contain empty labels".to_string(),
        ));
    }
    for label in raw.split('.') {
        let bytes = label.as_bytes();
        if bytes.is_empty()
            || bytes.len() > 63
            || bytes.first() == Some(&b'-')
            || bytes.last() == Some(&b'-')
            || !bytes
                .iter()
                .all(|b| b.is_ascii_alphanumeric() || *b == b'-')
        {
            return Err(MobileWizardError::InvalidProxyHost(format!(
                "invalid hostname label '{label}'"
            )));
        }
    }

    Ok(raw.to_ascii_lowercase())
}

fn is_private_lan_v4(ip: Ipv4Addr) -> bool {
    ip.is_private() || ip.is_link_local() || ip.is_loopback()
}

fn is_private_lan_v6(ip: Ipv6Addr) -> bool {
    let seg0 = ip.segments()[0];
    let is_ula = (seg0 & 0xfe00) == 0xfc00;
    let is_link_local = (seg0 & 0xffc0) == 0xfe80;
    ip.is_loopback() || is_ula || is_link_local
}

fn validate_workspace_name(raw: &str) -> Result<String, MobileWizardError> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err(MobileWizardError::InvalidWorkspaceName(
            "workspace name must not be empty".to_string(),
        ));
    }
    if trimmed.chars().count() > MAX_WORKSPACE_NAME_CHARS {
        return Err(MobileWizardError::InvalidWorkspaceName(format!(
            "workspace name exceeds {MAX_WORKSPACE_NAME_CHARS} characters"
        )));
    }
    if trimmed.chars().any(char::is_control) {
        return Err(MobileWizardError::InvalidWorkspaceName(
            "workspace name must not contain control characters".to_string(),
        ));
    }
    if trimmed.contains("..") || trimmed.contains('/') || trimmed.contains('\\') {
        return Err(MobileWizardError::InvalidWorkspaceName(
            "workspace name must not contain path separators or traversal sequences".to_string(),
        ));
    }
    Ok(trimmed.to_string())
}

fn validate_user_data_dir(path: &Path) -> Result<String, MobileWizardError> {
    let raw = path.to_str().ok_or_else(|| {
        MobileWizardError::InvalidUserDataDir("path must be valid UTF-8".to_string())
    })?;
    if raw.trim().is_empty() {
        return Err(MobileWizardError::InvalidUserDataDir(
            "user-data-dir must not be empty".to_string(),
        ));
    }
    if raw.starts_with('-') {
        return Err(MobileWizardError::InvalidUserDataDir(
            "user-data-dir must not start with '-'".to_string(),
        ));
    }
    if raw.chars().any(char::is_control) {
        return Err(MobileWizardError::InvalidUserDataDir(
            "user-data-dir must not contain control characters".to_string(),
        ));
    }
    if path.components().any(|c| matches!(c, Component::ParentDir)) {
        return Err(MobileWizardError::InvalidUserDataDir(
            "user-data-dir must not contain '..' parent traversal components".to_string(),
        ));
    }
    Ok(raw.to_string())
}

fn validate_target_url(raw: &str) -> Result<String, MobileWizardError> {
    if raw.is_empty()
        || raw != raw.trim()
        || raw.starts_with('-')
        || raw.chars().any(|c| c.is_whitespace() || c.is_control())
    {
        return Err(MobileWizardError::InvalidTargetUrl(
            "target URL must not contain whitespace, control chars, or leading '-'".to_string(),
        ));
    }
    let parsed = Url::parse(raw)
        .map_err(|err| MobileWizardError::InvalidTargetUrl(format!("malformed URL: {err}")))?;
    if !matches!(parsed.scheme(), "http" | "https") {
        return Err(MobileWizardError::InvalidTargetUrl(format!(
            "only http:// and https:// target URLs are permitted, got '{}'",
            parsed.scheme()
        )));
    }
    if parsed.host_str().is_none_or(str::is_empty) {
        return Err(MobileWizardError::InvalidTargetUrl(
            "target URL must include a non-empty host".to_string(),
        ));
    }
    if !parsed.username().is_empty() || parsed.password().is_some() {
        return Err(MobileWizardError::InvalidTargetUrl(
            "target URL must not embed credentials".to_string(),
        ));
    }
    Ok(raw.to_string())
}

fn contains_private_key_marker(text: &str) -> bool {
    let upper = text.to_ascii_uppercase();
    upper.contains("PRIVATE KEY")
        || upper.contains("BEGIN OPENSSH")
        || upper.contains("BEGIN PGP PRIVATE")
}

/// Minimal strict RFC 5280 ASN.1 DER parser that validates the X.509 `Certificate`
/// structure and returns the exact DER bytes (tag + length + value) of `subjectPublicKeyInfo`.
fn extract_spki_from_x509_der(der: &[u8]) -> Result<&[u8], MobileWizardError> {
    let (cert_tag, cert_body, cert_rest) = read_der_tlv(der)?;
    if cert_tag != 0x30 || !cert_rest.is_empty() {
        return Err(MobileWizardError::InvalidCertificate(
            "X.509 certificate must be a single outer DER SEQUENCE".to_string(),
        ));
    }

    // Element 0: tbsCertificate (SEQUENCE).
    // Note: PKCS#8 PrivateKeyInfo and SEC1 ECPrivateKey start with INTEGER (0x02), never SEQUENCE.
    let (tbs_tag, tbs_body, after_tbs) = read_der_tlv(cert_body)?;
    if tbs_tag == 0x02 {
        return Err(MobileWizardError::PrivateKeyRejected);
    }
    if tbs_tag != 0x30 {
        return Err(MobileWizardError::InvalidCertificate(
            "tbsCertificate must be a DER SEQUENCE".to_string(),
        ));
    }

    // Element 1: signatureAlgorithm (SEQUENCE).
    let (sig_alg_tag, _sig_alg_body, after_sig_alg) = read_der_tlv(after_tbs)?;
    if sig_alg_tag != 0x30 {
        return Err(MobileWizardError::InvalidCertificate(
            "signatureAlgorithm must be a DER SEQUENCE".to_string(),
        ));
    }

    // Element 2: signatureValue (BIT STRING), with no trailing elements.
    let (sig_val_tag, _sig_val_body, trailing) = read_der_tlv(after_sig_alg)?;
    if sig_val_tag != 0x03 || !trailing.is_empty() {
        return Err(MobileWizardError::InvalidCertificate(
            "signatureValue must be a DER BIT STRING at end of Certificate".to_string(),
        ));
    }

    // Walk TBSCertificate fields per RFC 5280 Section 4.1:
    //   version [0] EXPLICIT OPTIONAL
    //   serialNumber INTEGER
    //   signature SEQUENCE
    //   issuer SEQUENCE
    //   validity SEQUENCE
    //   subject SEQUENCE
    //   subjectPublicKeyInfo SEQUENCE
    let mut cursor = tbs_body;

    // Optional explicit [0] version tag (0xA0).
    if cursor.first() == Some(&0xA0) {
        let (_ver_tag, _ver_body, next) = read_der_tlv(cursor)?;
        cursor = next;
    }

    // serialNumber: INTEGER (0x02)
    let (serial_tag, _serial_body, next) = read_der_tlv(cursor)?;
    if serial_tag != 0x02 {
        return Err(MobileWizardError::InvalidCertificate(
            "tbsCertificate.serialNumber must be INTEGER".to_string(),
        ));
    }
    cursor = next;

    // signature, issuer, validity, subject: four consecutive SEQUENCEs (0x30)
    for field_name in ["signature", "issuer", "validity", "subject"] {
        let (tag, _body, next) = read_der_tlv(cursor)?;
        if tag != 0x30 {
            return Err(MobileWizardError::InvalidCertificate(format!(
                "tbsCertificate.{field_name} must be SEQUENCE"
            )));
        }
        cursor = next;
    }

    // subjectPublicKeyInfo: SEQUENCE (0x30); capture full TLV slice (tag + len + value).
    let (spki_tag, spki_body, after_spki) = read_der_tlv(cursor)?;
    if spki_tag != 0x30 {
        return Err(MobileWizardError::InvalidCertificate(
            "tbsCertificate.subjectPublicKeyInfo must be SEQUENCE".to_string(),
        ));
    }
    // Validate SPKI inner structure: SEQUENCE { algorithm SEQUENCE, subjectPublicKey BIT STRING }.
    let (spki_alg_tag, _spki_alg_body, spki_after_alg) = read_der_tlv(spki_body)?;
    let (spki_key_tag, _spki_key_body, spki_trailing) = read_der_tlv(spki_after_alg)?;
    if spki_alg_tag != 0x30 || spki_key_tag != 0x03 || !spki_trailing.is_empty() {
        return Err(MobileWizardError::InvalidCertificate(
            "subjectPublicKeyInfo must contain AlgorithmIdentifier SEQUENCE and BIT STRING"
                .to_string(),
        ));
    }

    let spki_tlv_len = cursor.len().saturating_sub(after_spki.len());
    cursor.get(..spki_tlv_len).ok_or_else(|| {
        MobileWizardError::InvalidCertificate("SPKI slice bounds mismatch".to_string())
    })
}

/// Read one DER Tag-Length-Value tuple, returning `(tag, value_slice, remaining_slice)`.
fn read_der_tlv(input: &[u8]) -> Result<(u8, &[u8], &[u8]), MobileWizardError> {
    let (&tag, after_tag) = input.split_first().ok_or_else(|| {
        MobileWizardError::InvalidCertificate("unexpected end of DER structure".to_string())
    })?;
    let (&len_byte, after_len_byte) = after_tag.split_first().ok_or_else(|| {
        MobileWizardError::InvalidCertificate("truncated DER length field".to_string())
    })?;

    let (value_len, content_start) = if (len_byte & 0x80) == 0 {
        (usize::from(len_byte), after_len_byte)
    } else {
        let num_octets = usize::from(len_byte & 0x7f);
        if num_octets == 0 || num_octets > 4 {
            return Err(MobileWizardError::InvalidCertificate(
                "unsupported or indefinite DER length encoding".to_string(),
            ));
        }
        let len_octets = after_len_byte.get(..num_octets).ok_or_else(|| {
            MobileWizardError::InvalidCertificate("truncated multi-byte DER length".to_string())
        })?;
        // Strict DER forbids leading zero length bytes and long form for lengths < 128.
        if len_octets.first() == Some(&0) {
            return Err(MobileWizardError::InvalidCertificate(
                "non-minimal DER length encoding".to_string(),
            ));
        }
        let mut len = 0usize;
        for &octet in len_octets {
            len = (len << 8) | usize::from(octet);
        }
        if len < 128 {
            return Err(MobileWizardError::InvalidCertificate(
                "non-minimal DER long-form length".to_string(),
            ));
        }
        let rest = after_len_byte.get(num_octets..).ok_or_else(|| {
            MobileWizardError::InvalidCertificate("truncated DER length bytes".to_string())
        })?;
        (len, rest)
    };

    let value = content_start.get(..value_len).ok_or_else(|| {
        MobileWizardError::InvalidCertificate("DER element length exceeds input bounds".to_string())
    })?;
    let rest = content_start.get(value_len..).ok_or_else(|| {
        MobileWizardError::InvalidCertificate("DER element offset overflow".to_string())
    })?;
    Ok((tag, value, rest))
}

fn format_colon_fingerprint(digest: &[u8]) -> String {
    let mut out = String::with_capacity(digest.len() * 3);
    for (idx, byte) in digest.iter().enumerate() {
        if idx > 0 {
            out.push(':');
        }
        use std::fmt::Write as _;
        let _ = write!(&mut out, "{byte:02X}");
    }
    out
}

fn encode_canonical_cert_pem(der: &[u8]) -> String {
    let b64 = BASE64_STANDARD.encode(der);
    let mut out = String::with_capacity(b64.len() + 64);
    out.push_str(CERT_PEM_BEGIN);
    out.push('\n');
    for chunk in b64.as_bytes().chunks(64) {
        if let Ok(line) = std::str::from_utf8(chunk) {
            out.push_str(line);
            out.push('\n');
        }
    }
    out.push_str(CERT_PEM_END);
    out.push('\n');
    out
}

fn build_android_network_security_config(
    workspace_name: &str,
    ca_sha256_hex: &str,
    spki_pin_b64: &str,
) -> String {
    let mut safe_ws = workspace_name.to_string();
    while safe_ws.contains("--") {
        safe_ws = safe_ws.replace("--", "- -");
    }
    if safe_ws.ends_with('-') {
        safe_ws.push(' ');
    }
    let escaped_ws = escape_xml(&safe_ws);
    let escaped_pin = escape_xml(spki_pin_b64);
    let escaped_sha = escape_xml(ca_sha256_hex);

    format!(
        r#"<?xml version="1.0" encoding="utf-8"?>
<!-- Penta Workspace CA Network Security Config ({escaped_ws}) | CA SHA-256: {escaped_sha} -->
<network-security-config>
    <base-config cleartextTrafficPermitted="false">
        <trust-anchors>
            <certificates src="system" />
        </trust-anchors>
    </base-config>
    <debug-overrides>
        <trust-anchors>
            <certificates src="user" />
            <certificates src="system" />
        </trust-anchors>
    </debug-overrides>
    <!-- Optional SPKI SHA-256 pin for scoped test builds: {escaped_pin} -->
</network-security-config>
"#
    )
}

fn build_ios_mobileconfig(workspace_name: &str, ca: &WorkspaceCaSummary) -> String {
    let escaped_ws = escape_xml(workspace_name);
    let escaped_short = escape_xml(ca.cert_short_id());
    let escaped_fp = escape_xml(ca.cert_sha256_colon());

    let profile_uuid =
        deterministic_uuid("penta-ios-profile", workspace_name, ca.cert_sha256_hex());
    let cert_uuid = deterministic_uuid("penta-ios-root-ca", workspace_name, ca.cert_sha256_hex());
    let cert_b64 = BASE64_STANDARD.encode(ca.cert_der());

    format!(
        r#"<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
    <key>PayloadContent</key>
    <array>
        <dict>
            <key>PayloadCertificateFileName</key>
            <string>{DER_CERT_FILENAME}</string>
            <key>PayloadContent</key>
            <data>{cert_b64}</data>
            <key>PayloadDescription</key>
            <string>Public root CA certificate for Penta workspace {escaped_ws} (SHA-256 {escaped_fp}).</string>
            <key>PayloadDisplayName</key>
            <string>Penta Workspace CA ({escaped_ws})</string>
            <key>PayloadIdentifier</key>
            <string>io.penta.workspace.ca.root.{escaped_short}</string>
            <key>PayloadType</key>
            <string>com.apple.security.root</string>
            <key>PayloadUUID</key>
            <string>{cert_uuid}</string>
            <key>PayloadVersion</key>
            <integer>1</integer>
        </dict>
    </array>
    <key>PayloadDescription</key>
    <string>Installs the ephemeral public Penta Workspace CA certificate for authorized local HTTPS inspection.</string>
    <key>PayloadDisplayName</key>
    <string>Penta Workspace CA ({escaped_ws})</string>
    <key>PayloadIdentifier</key>
    <string>io.penta.workspace.profile.{escaped_short}</string>
    <key>PayloadOrganization</key>
    <string>Penta Local Proxy</string>
    <key>PayloadRemovalDisallowed</key>
    <false/>
    <key>PayloadType</key>
    <string>Configuration</string>
    <key>PayloadUUID</key>
    <string>{profile_uuid}</string>
    <key>PayloadVersion</key>
    <integer>1</integer>
</dict>
</plist>
"#
    )
}

fn deterministic_uuid(domain: &str, workspace_name: &str, cert_sha256_hex: &str) -> String {
    let mut hasher = Sha256::new();
    hasher.update(domain.as_bytes());
    hasher.update([0u8]);
    hasher.update(workspace_name.as_bytes());
    hasher.update([0u8]);
    hasher.update(cert_sha256_hex.as_bytes());
    let digest = hasher.finalize();
    let mut bytes = [0u8; 16];
    bytes.copy_from_slice(&digest[..16]);
    // Stamp RFC 4122 version 5 + variant 1 bits for a well-formed deterministic UUID.
    bytes[6] = (bytes[6] & 0x0f) | 0x50;
    bytes[8] = (bytes[8] & 0x3f) | 0x80;
    format!(
        "{:02X}{:02X}{:02X}{:02X}-{:02X}{:02X}-{:02X}{:02X}-{:02X}{:02X}-{:02X}{:02X}{:02X}{:02X}{:02X}{:02X}",
        bytes[0],
        bytes[1],
        bytes[2],
        bytes[3],
        bytes[4],
        bytes[5],
        bytes[6],
        bytes[7],
        bytes[8],
        bytes[9],
        bytes[10],
        bytes[11],
        bytes[12],
        bytes[13],
        bytes[14],
        bytes[15]
    )
}

fn validate_export_directory(dir: &Path) -> Result<(), MobileWizardError> {
    if dir.as_os_str().is_empty() {
        return Err(MobileWizardError::UnsafeExportPath(
            "export directory path must not be empty".to_string(),
        ));
    }
    if dir
        .to_str()
        .is_some_and(|s| s.bytes().any(|b| matches!(b, b'\0' | b'\r' | b'\n')))
    {
        return Err(MobileWizardError::UnsafeExportPath(
            "export directory path contains forbidden control characters".to_string(),
        ));
    }
    if dir.components().any(|c| matches!(c, Component::ParentDir)) {
        return Err(MobileWizardError::UnsafeExportPath(
            "export directory path must not contain '..' traversal components".to_string(),
        ));
    }
    let meta = fs::symlink_metadata(dir).map_err(|err| {
        MobileWizardError::UnsafeExportPath(format!(
            "export directory '{}' is not accessible: {err}",
            dir.display()
        ))
    })?;
    if meta.file_type().is_symlink() {
        return Err(MobileWizardError::UnsafeExportPath(
            "export directory must not be a symlink".to_string(),
        ));
    }
    if !meta.file_type().is_dir() {
        return Err(MobileWizardError::UnsafeExportPath(
            "export path must be an existing directory".to_string(),
        ));
    }
    Ok(())
}

fn write_confined_file(path: &Path, bytes: &[u8]) -> Result<(), MobileWizardError> {
    if let Ok(meta) = fs::symlink_metadata(path) {
        if meta.file_type().is_symlink() {
            return Err(MobileWizardError::UnsafeExportPath(format!(
                "refusing to write through symlink '{}'",
                path.display()
            )));
        }
        if !meta.file_type().is_file() {
            return Err(MobileWizardError::UnsafeExportPath(format!(
                "refusing to overwrite non-regular file '{}'",
                path.display()
            )));
        }
    }

    let mut opts = OpenOptions::new();
    opts.write(true).create(true).truncate(true);
    #[cfg(unix)]
    {
        opts.mode(0o600);
        if UNIX_O_NOFOLLOW != 0 {
            opts.custom_flags(UNIX_O_NOFOLLOW);
        }
    }

    let mut file = opts.open(path)?;
    if !file.metadata()?.file_type().is_file() {
        return Err(MobileWizardError::UnsafeExportPath(format!(
            "opened target '{}' is not a regular file",
            path.display()
        )));
    }
    file.write_all(bytes)?;
    file.flush()?;
    #[cfg(unix)]
    {
        let mut perms = file.metadata()?.permissions();
        perms.set_mode(0o600);
        file.set_permissions(perms)?;
    }
    Ok(())
}
