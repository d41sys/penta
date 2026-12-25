//! Real JIT plugin downloader, Ed25519 + SHA-256 verifier, zip-slip-proof archive extractor,
//! and OS-sandboxed Tier-1 executor with Luau output parsing.

use std::collections::{BTreeMap, HashSet};
use std::fs::{self, File};
use std::io::{self, Cursor, Read, Write};
use std::net::{IpAddr, SocketAddr};
use std::path::{Component, Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use domain::{Actor, EventBus, EventKind, WorkspaceEvent};
use flate2::read::GzDecoder;
use policy::{
    ActionRisk, PinnedResolver, SandboxBackend, SandboxProfile, ScopePolicy, run_sandboxed_command,
    verify_ed25519_hex,
};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use thiserror::Error;
use url::{Host, Url};

use crate::luau::run_sandboxed_parser;
use crate::manifest::PluginManifest;
use crate::provenance::{
    self, Content, PluginSignature, Provenance, ProvenanceCheck, ProvenanceError, TrustRoots,
};
use crate::registry::{PluginRegistry, RegistryError, verify_sha256};
use crate::runner::{ParamValue, RunnerError, render_tier1_argv};

/// Maximum compressed artifact download size (128 MiB).
pub const MAX_ARTIFACT_BYTES: usize = 128 * 1024 * 1024;
/// Maximum number of HTTP redirects followed when downloading an artifact.
pub const MAX_ARTIFACT_REDIRECTS: usize = 5;
/// Maximum number of entries allowed inside a plugin archive.
pub const MAX_ARCHIVE_ENTRIES: usize = 4_096;
/// Maximum uncompressed size of any single extracted file (256 MiB; the largest program the
/// catalog pins is trivy's, 170 MiB).
pub const MAX_SINGLE_FILE_BYTES: u64 = 256 * 1024 * 1024;
/// Maximum cumulative uncompressed bytes extracted from a single archive (512 MiB; the largest
/// the catalog pins is kraftwerk's, 300 MiB).
pub const MAX_TOTAL_EXTRACTED_BYTES: u64 = 512 * 1024 * 1024;
/// How long one download request may take, body included.
const ARTIFACT_TIMEOUT: Duration = Duration::from_secs(15 * 60);
/// Folder of `plugins/<id>` holding the program [`fetch_program`] downloaded.
const PROGRAM_DIR: &str = "program";
/// Maximum allowed uncompressed-to-compressed expansion ratio (100:1) to block zip/gzip bombs.
pub const MAX_DECOMPRESSION_RATIO: u64 = 100;
/// Minimum extracted byte threshold before enforcing decompression ratio (avoids tiny-file false positives).
const MIN_RATIO_CHECK_BYTES: u64 = 64 * 1024;
/// Minimum byte delta between intermediate `Downloading` progress events (keeps EventBus bounded).
const PROGRESS_EMIT_INTERVAL_BYTES: u64 = 64 * 1024;
/// Structured event type tag carried in `WorkspaceEvent.payload` for plugin install progress.
pub const INSTALL_PROGRESS_EVENT_TYPE: &str = "plugin_install_progress";

static STAGING_DIR_COUNTER: AtomicU64 = AtomicU64::new(0);

/// Typed lifecycle stage emitted on `domain::EventBus` while installing a plugin artifact.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "stage", rename_all = "snake_case")]
pub enum InstallProgressStage {
    Downloading {
        bytes_downloaded: u64,
        total_bytes: Option<u64>,
    },
    VerifyingSha256,
    Extracting,
    Ready,
    Failed {
        reason: String,
    },
}

/// Structured install progress payload published onto `domain::EventBus`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct InstallProgressEvent {
    pub event_type: String,
    pub plugin_id: String,
    #[serde(flatten)]
    pub stage: InstallProgressStage,
}

impl InstallProgressEvent {
    #[must_use]
    pub fn new(plugin_id: impl Into<String>, stage: InstallProgressStage) -> Self {
        Self {
            event_type: INSTALL_PROGRESS_EVENT_TYPE.to_string(),
            plugin_id: plugin_id.into(),
            stage,
        }
    }

    /// Parse a typed [`InstallProgressEvent`] out of a `WorkspaceEvent` published on `EventBus`.
    #[must_use]
    pub fn from_workspace_event(event: &WorkspaceEvent) -> Option<Self> {
        if event.kind != EventKind::PluginInstalled {
            return None;
        }
        let parsed: Self = serde_json::from_value(event.payload.clone()).ok()?;
        if parsed.event_type != INSTALL_PROGRESS_EVENT_TYPE || parsed.plugin_id.trim().is_empty() {
            return None;
        }
        Some(parsed)
    }

    #[must_use]
    pub fn summary(&self) -> String {
        match &self.stage {
            InstallProgressStage::Downloading {
                bytes_downloaded,
                total_bytes: Some(total),
            } => format!(
                "Downloading plugin '{}' ({bytes_downloaded}/{total} bytes)",
                self.plugin_id
            ),
            InstallProgressStage::Downloading {
                bytes_downloaded,
                total_bytes: None,
            } => format!(
                "Downloading plugin '{}' ({bytes_downloaded} bytes)",
                self.plugin_id
            ),
            InstallProgressStage::VerifyingSha256 => {
                format!("Verifying SHA-256 digest for plugin '{}'", self.plugin_id)
            }
            InstallProgressStage::Extracting => {
                format!(
                    "Extracting verified archive for plugin '{}'",
                    self.plugin_id
                )
            }
            InstallProgressStage::Ready => format!("Plugin '{}' is ready", self.plugin_id),
            InstallProgressStage::Failed { reason } => {
                format!("Plugin '{}' install failed: {reason}", self.plugin_id)
            }
        }
    }
}

/// Publish a typed [`InstallProgressEvent`] onto `EventBus` when a bus is attached.
pub fn emit_install_progress(bus: Option<&EventBus>, plugin_id: &str, stage: InstallProgressStage) {
    let Some(bus) = bus else {
        return;
    };
    let progress = InstallProgressEvent::new(plugin_id, stage);
    let summary = progress.summary();
    let payload = serde_json::to_value(&progress).unwrap_or(Value::Null);
    bus.publish_with_payload(Actor::Plugin, EventKind::PluginInstalled, summary, payload);
}

#[derive(Debug, Error)]
pub enum InstallError {
    #[error("HTTP download failed: {0}")]
    Http(#[from] reqwest::Error),
    #[error("insecure or invalid artifact download URL: {0}")]
    InsecureUrl(String),
    #[error("artifact exceeds safety limit of {0} bytes")]
    ArtifactTooLarge(usize),
    #[error("SHA-256 verification failed: {0}")]
    Checksum(#[from] RegistryError),
    #[error("Ed25519 signature verification failed: {0}")]
    Signature(String),
    #[error("archive security violation (zip-slip/symlink blocked): {0}")]
    ArchiveEscape(String),
    #[error("archive bomb / resource limit exceeded: {0}")]
    ArchiveLimitExceeded(String),
    #[error("archive extraction error: {0}")]
    Archive(String),
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
    #[error("entrypoint '{0}' not found in extracted artifact")]
    EntrypointNotFound(String),
    #[error("plugins/{0} is already installed; confirm to replace it")]
    AlreadyInstalled(String),
    #[error("'{0}' is not a plugin id")]
    InvalidPluginId(String),
    #[error(transparent)]
    Provenance(#[from] ProvenanceError),
}

/// What a downloaded artifact has to be: these bytes, from a signer the gate accepts.
#[derive(Debug, Clone, Copy)]
pub struct ExpectedArtifact<'a> {
    pub sha256: &'a str,
    pub signature: Option<&'a PluginSignature>,
    pub check: ProvenanceCheck<'a>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct InstalledArtifact {
    pub entrypoint_path: PathBuf,
    pub sha256: String,
    pub bytes_downloaded: usize,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PluginExecutionReport {
    pub plugin_id: String,
    pub action: String,
    pub backend: SandboxBackend,
    pub exit_code: i32,
    pub stdout: String,
    pub stderr: String,
    pub parsed_output: Option<Value>,
    pub truncated: bool,
    pub duration_ms: u64,
}

/// Return the canonical `plugin.yaml` platform key for the current OS & CPU architecture.
#[must_use]
pub fn current_platform_key() -> String {
    let os = match std::env::consts::OS {
        "macos" => "darwin",
        other => other,
    };
    let arch = match std::env::consts::ARCH {
        "x86_64" => "amd64",
        "aarch64" => "arm64",
        other => other,
    };
    format!("{os}-{arch}")
}

/// Verify an Ed25519-signed `registry.json` payload before parsing any plugin metadata,
/// enforcing schema and strict SHA-256 digest validation.
pub fn verify_and_load_signed_registry(
    raw_json: &[u8],
    public_key_hex: &str,
    signature_hex: &str,
) -> Result<PluginRegistry, InstallError> {
    verify_ed25519_hex(public_key_hex, raw_json, signature_hex)
        .map_err(|e| InstallError::Signature(e.to_string()))?;
    let reg: PluginRegistry =
        serde_json::from_slice(raw_json).map_err(|e| InstallError::Archive(e.to_string()))?;
    reg.validate()?;
    Ok(reg)
}

/// Download policy controlling whether loopback HTTP endpoints (`127.0.0.1`, `[::1]`, `localhost`)
/// are permitted for local test harnesses. Defaults to strict HTTPS + public-IP-only.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct ArtifactDownloadPolicy {
    allow_loopback: bool,
}

impl ArtifactDownloadPolicy {
    /// Strict production policy: HTTPS only, public routable IPs only, no loopback or private IPs.
    #[must_use]
    pub const fn strict() -> Self {
        Self {
            allow_loopback: false,
        }
    }

    /// Loopback test/lab policy: permits `http://` and `https://` to loopback hosts (`127.0.0.1`,
    /// `[::1]`, `localhost`) while still rejecting non-loopback HTTP, HTTPS-to-HTTP downgrades,
    /// private/link-local/metadata IPs, IPv4-mapped IPv6 literals, and URL userinfo credentials.
    #[must_use]
    pub const fn allowing_loopback() -> Self {
        Self {
            allow_loopback: true,
        }
    }

    #[must_use]
    pub const fn allows_loopback(self) -> bool {
        self.allow_loopback
    }
}

/// Download a plugin artifact over strict HTTPS from a public routable host, enforcing bounded
/// redirect re-validation (max 5 hops), dial-time DNS pinning per hop, and streaming size caps
/// before SHA-256 verification and bounded archive extraction.
pub async fn install_artifact_from_url(
    url: &str,
    expected: ExpectedArtifact<'_>,
    dest_dir: &Path,
    entrypoint_name: &str,
) -> Result<InstalledArtifact, InstallError> {
    install_artifact_from_url_with_policy(
        url,
        expected,
        dest_dir,
        entrypoint_name,
        ArtifactDownloadPolicy::strict(),
    )
    .await
}

/// Download a plugin artifact using an explicit [`ArtifactDownloadPolicy`].
///
/// Production callers should use [`install_artifact_from_url`]; [`ArtifactDownloadPolicy::allowing_loopback`]
/// is intended only for local test harnesses.
pub async fn install_artifact_from_url_with_policy(
    url: &str,
    expected: ExpectedArtifact<'_>,
    dest_dir: &Path,
    entrypoint_name: &str,
    download_policy: ArtifactDownloadPolicy,
) -> Result<InstalledArtifact, InstallError> {
    install_artifact_from_url_with_progress(
        entrypoint_name,
        url,
        expected,
        dest_dir,
        entrypoint_name,
        download_policy,
        None,
    )
    .await
}

/// Download, SHA-256 verify in memory, and safely extract a plugin artifact while streaming typed
/// [`InstallProgressStage`] updates onto `EventBus`.
pub async fn install_artifact_from_url_with_progress(
    plugin_id: &str,
    url: &str,
    expected: ExpectedArtifact<'_>,
    dest_dir: &Path,
    entrypoint_name: &str,
    download_policy: ArtifactDownloadPolicy,
    bus: Option<&EventBus>,
) -> Result<InstalledArtifact, InstallError> {
    let download_res =
        download_artifact_bytes_with_progress(plugin_id, url, download_policy, bus).await;
    let (source_name, bytes) = match download_res {
        Ok(res) => res,
        Err(err) => {
            emit_install_progress(
                bus,
                plugin_id,
                InstallProgressStage::Failed {
                    reason: err.to_string(),
                },
            );
            return Err(err);
        }
    };

    install_artifact_bytes_with_progress(
        plugin_id,
        &source_name,
        &bytes,
        expected,
        dest_dir,
        entrypoint_name,
        bus,
    )
}

async fn download_artifact_bytes_with_progress(
    plugin_id: &str,
    url: &str,
    download_policy: ArtifactDownloadPolicy,
    bus: Option<&EventBus>,
) -> Result<(String, Vec<u8>), InstallError> {
    let resolver = PinnedResolver::from_system().map_err(|e| {
        InstallError::InsecureUrl(format!("failed to initialize DNS resolver: {e}"))
    })?;

    let mut current_url = validate_artifact_url_with_policy(url, download_policy)?;
    let mut visited = HashSet::new();
    visited.insert(canonical_redirect_key(&current_url));
    let mut hops: usize = 0;

    loop {
        let (bare_host, pinned_addr) =
            resolve_and_pin_artifact_host(&resolver, &current_url, download_policy).await?;
        let client = reqwest::Client::builder()
            .no_proxy()
            .connect_timeout(Duration::from_secs(30))
            .timeout(ARTIFACT_TIMEOUT)
            .user_agent("Penta-JIT-Installer/0.2")
            .redirect(reqwest::redirect::Policy::none())
            .resolve(&bare_host, pinned_addr)
            .build()?;

        let resp = client.get(current_url.clone()).send().await?;
        if resp.status().is_redirection() {
            if hops >= MAX_ARTIFACT_REDIRECTS {
                return Err(InstallError::InsecureUrl(format!(
                    "artifact download exceeded maximum redirect limit ({MAX_ARTIFACT_REDIRECTS} hops)"
                )));
            }
            let location_header =
                resp.headers()
                    .get(reqwest::header::LOCATION)
                    .ok_or_else(|| {
                        InstallError::InsecureUrl(format!(
                            "redirect response ({}) from '{current_url}' missing Location header",
                            resp.status()
                        ))
                    })?;
            let location_str = location_header.to_str().map_err(|_| {
                InstallError::InsecureUrl(format!(
                    "redirect response from '{current_url}' contained non-ASCII Location header"
                ))
            })?;
            let location_trimmed = location_str.trim();
            if location_trimmed.is_empty() {
                return Err(InstallError::InsecureUrl(format!(
                    "redirect response from '{current_url}' contained empty Location header"
                )));
            }

            let next_url = current_url.join(location_trimmed).map_err(|e| {
                InstallError::InsecureUrl(format!(
                    "invalid redirect Location '{location_trimmed}' from '{current_url}': {e}"
                ))
            })?;
            if current_url.scheme() == "https" && next_url.scheme() != "https" {
                return Err(InstallError::InsecureUrl(format!(
                    "HTTPS downgrade redirect from '{current_url}' to '{next_url}' is forbidden"
                )));
            }
            let validated_next =
                validate_artifact_url_with_policy(next_url.as_str(), download_policy)?;
            if !visited.insert(canonical_redirect_key(&validated_next)) {
                return Err(InstallError::InsecureUrl(format!(
                    "redirect loop detected targeting '{validated_next}'"
                )));
            }
            hops += 1;
            current_url = validated_next;
            continue;
        }

        let resp = resp.error_for_status()?;
        let bytes =
            read_response_bounded_with_progress(resp, MAX_ARTIFACT_BYTES, plugin_id, bus).await?;
        let source_name =
            if detect_artifact_format(current_url.as_str()) != ArtifactFormat::RawBinary {
                current_url.to_string()
            } else {
                url.to_string()
            };
        return Ok((source_name, bytes));
    }
}

fn canonical_redirect_key(url: &Url) -> String {
    let mut normalized = url.clone();
    normalized.set_fragment(None);
    normalized.to_string()
}

async fn resolve_and_pin_artifact_host(
    resolver: &PinnedResolver,
    parsed: &Url,
    download_policy: ArtifactDownloadPolicy,
) -> Result<(String, SocketAddr), InstallError> {
    let host = parsed.host_str().ok_or_else(|| {
        InstallError::InsecureUrl(format!("artifact URL '{parsed}' is missing a host"))
    })?;
    let port = parsed.port_or_known_default().ok_or_else(|| {
        InstallError::InsecureUrl(format!("artifact URL '{parsed}' has no known port"))
    })?;
    let scope_host = if host.contains(':') && !host.starts_with('[') {
        format!("[{host}]:{port}")
    } else {
        format!("{host}:{port}")
    };
    let allow_loopback_for_host = download_policy.allow_loopback && is_loopback_url_host(parsed);
    let pin_policy = ScopePolicy::new(vec![scope_host], vec![], allow_loopback_for_host);
    let pinned = resolver
        .resolve_and_pin(&pin_policy, host, port, ActionRisk::Passive)
        .await
        .map_err(|e| InstallError::InsecureUrl(e.to_string()))?;

    for addr in &pinned {
        if let IpAddr::V6(v6) = addr.ip()
            && v6.to_ipv4_mapped().is_some()
        {
            return Err(InstallError::InsecureUrl(format!(
                "resolved IPv4-mapped IPv6 address '{addr}' for '{host}' is forbidden"
            )));
        }
    }

    let pinned_addr = *pinned.first().ok_or_else(|| {
        InstallError::InsecureUrl(format!("no routable addresses resolved for '{host}'"))
    })?;
    let bare_host = host.trim_matches(['[', ']']).to_string();
    Ok((bare_host, pinned_addr))
}

#[cfg(test)]
async fn read_response_bounded(
    resp: reqwest::Response,
    max_bytes: usize,
) -> Result<Vec<u8>, InstallError> {
    read_response_bounded_with_progress(resp, max_bytes, "artifact", None).await
}

async fn read_response_bounded_with_progress(
    mut resp: reqwest::Response,
    max_bytes: usize,
    plugin_id: &str,
    bus: Option<&EventBus>,
) -> Result<Vec<u8>, InstallError> {
    let total_bytes = resp.content_length();
    if total_bytes.is_some_and(|len| len > max_bytes as u64) {
        return Err(InstallError::ArtifactTooLarge(max_bytes));
    }

    let mut bytes = Vec::new();
    let mut last_emitted: u64 = 0;
    let mut emitted_any = false;

    while let Some(chunk) = resp.chunk().await? {
        if bytes.len().saturating_add(chunk.len()) > max_bytes {
            return Err(InstallError::ArtifactTooLarge(max_bytes));
        }
        bytes.extend_from_slice(&chunk);
        let downloaded = bytes.len() as u64;
        if !emitted_any || downloaded.saturating_sub(last_emitted) >= PROGRESS_EMIT_INTERVAL_BYTES {
            emit_install_progress(
                bus,
                plugin_id,
                InstallProgressStage::Downloading {
                    bytes_downloaded: downloaded,
                    total_bytes,
                },
            );
            last_emitted = downloaded;
            emitted_any = true;
        }
    }

    let final_downloaded = bytes.len() as u64;
    if !emitted_any || final_downloaded != last_emitted {
        emit_install_progress(
            bus,
            plugin_id,
            InstallProgressStage::Downloading {
                bytes_downloaded: final_downloaded,
                total_bytes: total_bytes.or(Some(final_downloaded)),
            },
        );
    }
    Ok(bytes)
}

fn is_loopback_url_host(parsed: &Url) -> bool {
    match parsed.host() {
        Some(Host::Ipv4(v4)) => v4.is_loopback(),
        Some(Host::Ipv6(v6)) => v6.is_loopback(),
        Some(Host::Domain(domain)) => is_localhost_domain(domain),
        None => false,
    }
}

fn is_localhost_domain(domain: &str) -> bool {
    let norm = domain.trim_end_matches('.').to_ascii_lowercase();
    norm == "localhost" || norm.ends_with(".localhost")
}

/// Validate an artifact download URL under strict production policy:
/// HTTPS only, no embedded userinfo credentials, and no private/loopback/link-local/IPv4-mapped
/// IP literals or `localhost` hostnames.
pub fn validate_artifact_url(raw_url: &str) -> Result<Url, InstallError> {
    validate_artifact_url_with_policy(raw_url, ArtifactDownloadPolicy::strict())
}

/// Validate an artifact download URL under an explicit [`ArtifactDownloadPolicy`].
pub fn validate_artifact_url_with_policy(
    raw_url: &str,
    download_policy: ArtifactDownloadPolicy,
) -> Result<Url, InstallError> {
    let parsed =
        Url::parse(raw_url).map_err(|e| InstallError::InsecureUrl(format!("{raw_url}: {e}")))?;

    if !parsed.username().is_empty() || parsed.password().is_some() {
        return Err(InstallError::InsecureUrl(format!(
            "embedded URL credentials (userinfo) are forbidden for artifact download '{raw_url}'"
        )));
    }

    let host = parsed.host().ok_or_else(|| {
        InstallError::InsecureUrl(format!("artifact URL '{raw_url}' is missing a host"))
    })?;

    let is_loopback = is_loopback_url_host(&parsed);
    match parsed.scheme() {
        "https" => {}
        "http" if download_policy.allow_loopback && is_loopback => {}
        other => {
            return Err(InstallError::InsecureUrl(format!(
                "scheme '{other}' is forbidden for remote artifact download '{raw_url}' (https required)"
            )));
        }
    }

    let ip_policy = ScopePolicy::new(vec![], vec![], download_policy.allow_loopback);
    match host {
        Host::Ipv4(v4) => {
            if !ip_policy.is_dial_ip_allowed(IpAddr::V4(v4)) {
                return Err(InstallError::InsecureUrl(format!(
                    "non-public IPv4 address '{v4}' is forbidden for artifact download '{raw_url}'"
                )));
            }
        }
        Host::Ipv6(v6) => {
            if v6.to_ipv4_mapped().is_some() || !ip_policy.is_dial_ip_allowed(IpAddr::V6(v6)) {
                return Err(InstallError::InsecureUrl(format!(
                    "non-public or IPv4-mapped IPv6 address '{v6}' is forbidden for artifact download '{raw_url}'"
                )));
            }
        }
        Host::Domain(domain) => {
            let trimmed = domain.trim_end_matches('.');
            if trimmed.is_empty() {
                return Err(InstallError::InsecureUrl(format!(
                    "empty host is forbidden for artifact download '{raw_url}'"
                )));
            }
            if !download_policy.allow_loopback && is_localhost_domain(trimmed) {
                return Err(InstallError::InsecureUrl(format!(
                    "loopback hostname '{trimmed}' is forbidden for remote artifact download '{raw_url}'"
                )));
            }
        }
    }

    Ok(parsed)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ArtifactFormat {
    TarGz,
    Zip,
    RawBinary,
}

fn detect_artifact_format(source_name: &str) -> ArtifactFormat {
    let without_fragment = source_name
        .split_once('#')
        .map_or(source_name, |(before, _)| before);
    let path_only = without_fragment
        .split_once('?')
        .map_or(without_fragment, |(before, _)| before);
    let lower = path_only.to_ascii_lowercase();
    // YARA-X names its tar archives `.gzip`.
    if [".tar.gz", ".tgz", ".gzip"]
        .iter()
        .any(|ext| lower.ends_with(ext))
    {
        ArtifactFormat::TarGz
    } else if lower.ends_with(".zip") {
        ArtifactFormat::Zip
    } else {
        ArtifactFormat::RawBinary
    }
}

struct StagingDirGuard {
    path: PathBuf,
}

impl StagingDirGuard {
    fn create() -> Result<Self, InstallError> {
        let seq = STAGING_DIR_COUNTER.fetch_add(1, Ordering::Relaxed);
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let path = std::env::temp_dir().join(format!(
            "penta-install-stage-{}-{seq}-{nanos}",
            std::process::id()
        ));
        fs::create_dir_all(&path)?;
        Ok(Self { path })
    }

    fn path(&self) -> &Path {
        &self.path
    }
}

impl Drop for StagingDirGuard {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.path);
    }
}

fn ensure_no_symlinks_in_existing_tree(root: &Path) -> Result<(), InstallError> {
    let meta = match fs::symlink_metadata(root) {
        Ok(m) => m,
        Err(err) if err.kind() == io::ErrorKind::NotFound => return Ok(()),
        Err(err) => return Err(InstallError::Io(err)),
    };
    if meta.file_type().is_symlink() {
        return Err(InstallError::ArchiveEscape(format!(
            "destination path '{}' is a symlink",
            root.display()
        )));
    }
    if !meta.is_dir() {
        return Ok(());
    }

    let mut stack = vec![root.to_path_buf()];
    let mut visited: usize = 0;
    while let Some(dir) = stack.pop() {
        for entry_res in fs::read_dir(&dir)? {
            visited += 1;
            if visited > provenance::MAX_SIGNED_ENTRIES {
                return Err(InstallError::ArchiveLimitExceeded(format!(
                    "destination directory exceeds safety traversal cap of {} entries",
                    provenance::MAX_SIGNED_ENTRIES
                )));
            }
            let entry = entry_res?;
            let path = entry.path();
            let entry_meta = fs::symlink_metadata(&path)?;
            if entry_meta.file_type().is_symlink() {
                return Err(InstallError::ArchiveEscape(format!(
                    "disallowed pre-existing symlink in destination directory: {}",
                    path.display()
                )));
            }
            if entry_meta.is_dir() {
                stack.push(path);
            }
        }
    }
    Ok(())
}

/// Publish the unpacked artifact into `dest_dir`. The provenance gate runs first: nothing is
/// created when it refuses.
fn commit_staging_tree(
    staging_root: &Path,
    dest_dir: &Path,
    expected: ExpectedArtifact<'_>,
) -> Result<(), InstallError> {
    let found = provenance::inspect(
        Content::Artifact,
        &expected.sha256.trim().to_ascii_lowercase(),
        expected.signature,
        expected.check.trust,
    )?;
    provenance::require(found, expected.check.unsigned)?;
    fs::create_dir_all(dest_dir)?;
    let mut stack = vec![PathBuf::new()];
    while let Some(rel_dir) = stack.pop() {
        let src_dir = if rel_dir.as_os_str().is_empty() {
            staging_root.to_path_buf()
        } else {
            staging_root.join(&rel_dir)
        };
        for entry_res in fs::read_dir(&src_dir)? {
            let entry = entry_res?;
            let src_path = entry.path();
            let meta = fs::symlink_metadata(&src_path)?;
            if meta.file_type().is_symlink() {
                return Err(InstallError::ArchiveEscape(format!(
                    "disallowed symlink in staging tree: {}",
                    src_path.display()
                )));
            }
            let rel_child = rel_dir.join(entry.file_name());
            ensure_no_symlink_components(dest_dir, &rel_child)?;
            let target_path = dest_dir.join(&rel_child);
            if meta.is_dir() {
                fs::create_dir_all(&target_path)?;
                stack.push(rel_child);
            } else if meta.is_file() {
                if let Some(parent) = target_path.parent() {
                    fs::create_dir_all(parent)?;
                }
                fs::copy(&src_path, &target_path)?;
            }
        }
    }
    Ok(())
}

/// Verify raw artifact bytes (SHA-256 first!) and safely extract them into `dest_dir`.
pub fn install_artifact_bytes(
    source_name: &str,
    bytes: &[u8],
    expected: ExpectedArtifact<'_>,
    dest_dir: &Path,
    entrypoint_name: &str,
) -> Result<InstalledArtifact, InstallError> {
    install_artifact_bytes_with_progress(
        entrypoint_name,
        source_name,
        bytes,
        expected,
        dest_dir,
        entrypoint_name,
        None,
    )
}

/// Verify raw artifact bytes strictly in memory (`VerifyingSha256`), extract into an isolated
/// staging directory (`Extracting`) with zip-slip/symlink/bomb confinement, commit to `dest_dir`
/// only after verification passes, and emit [`InstallProgressStage`] updates onto `EventBus`.
pub fn install_artifact_bytes_with_progress(
    plugin_id: &str,
    source_name: &str,
    bytes: &[u8],
    expected: ExpectedArtifact<'_>,
    dest_dir: &Path,
    entrypoint_name: &str,
    bus: Option<&EventBus>,
) -> Result<InstalledArtifact, InstallError> {
    emit_install_progress(bus, plugin_id, InstallProgressStage::VerifyingSha256);

    if let Err(err) = verify_sha256(bytes, expected.sha256) {
        let install_err = InstallError::Checksum(err);
        emit_install_progress(
            bus,
            plugin_id,
            InstallProgressStage::Failed {
                reason: install_err.to_string(),
            },
        );
        return Err(install_err);
    }

    let res = install_verified_bytes_staged(
        plugin_id,
        source_name,
        bytes,
        expected,
        dest_dir,
        entrypoint_name,
        bus,
    );
    if let Err(ref err) = res {
        emit_install_progress(
            bus,
            plugin_id,
            InstallProgressStage::Failed {
                reason: err.to_string(),
            },
        );
    }
    res
}

fn install_verified_bytes_staged(
    plugin_id: &str,
    source_name: &str,
    bytes: &[u8],
    expected: ExpectedArtifact<'_>,
    dest_dir: &Path,
    entrypoint_name: &str,
    bus: Option<&EventBus>,
) -> Result<InstalledArtifact, InstallError> {
    let safe_entrypoint = sanitize_relative_path(Path::new(entrypoint_name))?;
    ensure_no_symlinks_in_existing_tree(dest_dir)?;

    emit_install_progress(bus, plugin_id, InstallProgressStage::Extracting);

    let staging = StagingDirGuard::create()?;
    match detect_artifact_format(source_name) {
        ArtifactFormat::TarGz => {
            extract_tar_gz_safe(bytes, staging.path())?;
        }
        ArtifactFormat::Zip => {
            extract_zip_safe(bytes, staging.path())?;
        }
        ArtifactFormat::RawBinary => {
            ensure_no_symlink_components(staging.path(), &safe_entrypoint)?;
            let out_path = staging.path().join(&safe_entrypoint);
            if let Some(parent) = out_path.parent() {
                fs::create_dir_all(parent)?;
            }
            fs::write(&out_path, bytes)?;
            mark_executable(&out_path)?;
        }
    }

    let _staged_entrypoint = find_entrypoint(staging.path(), entrypoint_name)?;

    commit_staging_tree(staging.path(), dest_dir, expected)?;
    drop(staging);

    let entrypoint_path = find_entrypoint(dest_dir, entrypoint_name)?;
    mark_executable(&entrypoint_path)?;

    emit_install_progress(bus, plugin_id, InstallProgressStage::Ready);

    Ok(InstalledArtifact {
        entrypoint_path,
        sha256: expected.sha256.trim().to_ascii_lowercase(),
        bytes_downloaded: bytes.len(),
    })
}

/// Download the program `manifest` pins for this platform and hold it beside the staged
/// plugin, for [`finalize_install`] to publish as `plugins/<id>/program`. Call it last: the
/// provenance of everything staged is checked before a byte is fetched, and the manifest it
/// covers names the SHA-256 the program must have, so the program needs no signature of its
/// own. A manifest without a program, or without one for this platform, downloads nothing.
pub async fn fetch_program(
    workspace: &Path,
    incoming: &mut IncomingInstall,
    manifest: &PluginManifest,
    check: ProvenanceCheck<'_>,
    download: ArtifactDownloadPolicy,
) -> Result<(), InstallError> {
    let Some(binary) = &manifest.runtime.binary else {
        return Ok(());
    };
    let Some(artifact) = binary.artifacts.get(&current_platform_key()) else {
        return Ok(());
    };
    provenance::require(
        inspect_staged(incoming, manifest, check.trust)?,
        check.unsigned,
    )?;
    let staged = stage_install(workspace)?;
    let dir = staged.dir.join(PROGRAM_DIR);
    let fetched = install_artifact_from_url_with_policy(
        &artifact.url,
        ExpectedArtifact {
            sha256: &artifact.sha256,
            signature: artifact.signature.as_ref(),
            check: ProvenanceCheck {
                trust: check.trust,
                unsigned: provenance::Unsigned::Allow,
            },
        },
        &dir,
        &binary.entrypoint,
        download,
    )
    .await;
    match fetched {
        Ok(_) => {
            incoming.program = Some(staged.dir);
            Ok(())
        }
        Err(e) => {
            discard_incoming(workspace, &staged);
            Err(e)
        }
    }
}

/// The program [`fetch_program`] installed with the plugin in `plugin_dir`, if there is one.
#[must_use]
pub fn installed_program(plugin_dir: &Path, manifest: &PluginManifest) -> Option<PathBuf> {
    let binary = manifest.runtime.binary.as_ref()?;
    find_entrypoint(&plugin_dir.join(PROGRAM_DIR), &binary.entrypoint).ok()
}

const ARCHIVE_LIMIT_IO_MARKER: &str = "archive decompression limit exceeded";

#[derive(Debug)]
struct BoundedDecompressReader<R> {
    inner: R,
    bytes_read: u64,
    max_bytes: u64,
}

impl<R> BoundedDecompressReader<R> {
    const fn new(inner: R, max_bytes: u64) -> Self {
        Self {
            inner,
            bytes_read: 0,
            max_bytes,
        }
    }
}

impl<R: Read> Read for BoundedDecompressReader<R> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        if self.bytes_read > self.max_bytes {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                ARCHIVE_LIMIT_IO_MARKER,
            ));
        }
        let n = self.inner.read(buf)?;
        self.bytes_read = self.bytes_read.saturating_add(n as u64);
        if self.bytes_read > self.max_bytes {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                ARCHIVE_LIMIT_IO_MARKER,
            ));
        }
        Ok(n)
    }
}

fn max_allowed_decompressed_bytes(compressed_len: u64) -> u64 {
    let ratio_cap = compressed_len
        .max(1)
        .saturating_mul(MAX_DECOMPRESSION_RATIO)
        .max(MIN_RATIO_CHECK_BYTES);
    MAX_TOTAL_EXTRACTED_BYTES.min(ratio_cap)
}

fn map_archive_io_err(err: io::Error) -> InstallError {
    if err.to_string().contains(ARCHIVE_LIMIT_IO_MARKER) {
        InstallError::ArchiveLimitExceeded(err.to_string())
    } else {
        InstallError::Archive(err.to_string())
    }
}

fn write_bounded_entry<R: Read>(
    reader: R,
    out_path: &Path,
    mode: Option<u32>,
    total_extracted: &mut u64,
    compressed_len: u64,
) -> Result<(), InstallError> {
    let total_cap = max_allowed_decompressed_bytes(compressed_len);
    let remaining_total = total_cap.saturating_sub(*total_extracted);
    let entry_cap = MAX_SINGLE_FILE_BYTES.min(remaining_total);

    let mut file = File::create(out_path)?;
    let mut limited = reader.take(entry_cap.saturating_add(1));
    let mut chunk = [0_u8; 8_192];
    let mut entry_written: u64 = 0;

    loop {
        let n = match limited.read(&mut chunk) {
            Ok(0) => break,
            Ok(n) => n,
            Err(err) => {
                drop(file);
                let _ = fs::remove_file(out_path);
                return Err(map_archive_io_err(err));
            }
        };
        entry_written = entry_written.saturating_add(n as u64);
        let new_total = total_extracted.saturating_add(n as u64);
        if entry_written > MAX_SINGLE_FILE_BYTES {
            drop(file);
            let _ = fs::remove_file(out_path);
            return Err(InstallError::ArchiveLimitExceeded(format!(
                "single file '{}' exceeds limit of {MAX_SINGLE_FILE_BYTES} bytes",
                out_path.display()
            )));
        }
        if new_total > MAX_TOTAL_EXTRACTED_BYTES {
            drop(file);
            let _ = fs::remove_file(out_path);
            return Err(InstallError::ArchiveLimitExceeded(format!(
                "total extracted bytes exceed limit of {MAX_TOTAL_EXTRACTED_BYTES} bytes"
            )));
        }
        if new_total > MIN_RATIO_CHECK_BYTES
            && new_total
                > compressed_len
                    .max(1)
                    .saturating_mul(MAX_DECOMPRESSION_RATIO)
        {
            drop(file);
            let _ = fs::remove_file(out_path);
            return Err(InstallError::ArchiveLimitExceeded(format!(
                "decompression ratio exceeds {MAX_DECOMPRESSION_RATIO}:1 safety cap (extracted {new_total} bytes from {compressed_len} compressed bytes)"
            )));
        }
        if let Err(err) = file.write_all(&chunk[..n]) {
            drop(file);
            let _ = fs::remove_file(out_path);
            return Err(InstallError::Io(err));
        }
        *total_extracted = new_total;
    }
    // Keep only "this is a program" of the archive's mode: one tool may start another beside it.
    if mode.is_some_and(|m| m & 0o111 != 0) {
        mark_executable(out_path)?;
    }
    Ok(())
}

/// Extract a `.tar.gz` archive strictly inside `dest_dir`, enforcing an entry-type allowlist
/// (files and directories only), zip-slip path confinement, and bounded extraction/bomb caps.
pub fn extract_tar_gz_safe(
    archive_bytes: &[u8],
    dest_dir: &Path,
) -> Result<Vec<PathBuf>, InstallError> {
    fs::create_dir_all(dest_dir)?;
    let compressed_len = archive_bytes.len() as u64;
    let stream_cap = max_allowed_decompressed_bytes(compressed_len);
    let gz = GzDecoder::new(Cursor::new(archive_bytes));
    let bounded_gz = BoundedDecompressReader::new(gz, stream_cap);
    let mut archive = tar::Archive::new(bounded_gz);
    let mut extracted = Vec::new();
    let mut entry_count: usize = 0;
    let mut total_extracted: u64 = 0;

    for entry_res in archive.entries().map_err(map_archive_io_err)? {
        entry_count += 1;
        if entry_count > MAX_ARCHIVE_ENTRIES {
            return Err(InstallError::ArchiveLimitExceeded(format!(
                "tar archive exceeds maximum entry count of {MAX_ARCHIVE_ENTRIES}"
            )));
        }
        let mut entry = entry_res.map_err(map_archive_io_err)?;
        let entry_type = entry.header().entry_type();
        if !(entry_type.is_file() || entry_type.is_dir()) {
            return Err(InstallError::ArchiveEscape(format!(
                "disallowed tar entry type: {entry_type:?}"
            )));
        }
        if entry.size() > MAX_SINGLE_FILE_BYTES {
            return Err(InstallError::ArchiveLimitExceeded(format!(
                "tar entry declared size {} exceeds limit of {MAX_SINGLE_FILE_BYTES} bytes",
                entry.size()
            )));
        }
        let raw_path = entry
            .path()
            .map_err(|e| InstallError::Archive(e.to_string()))?
            .into_owned();
        let rel = sanitize_relative_path(&raw_path)?;
        ensure_no_symlink_components(dest_dir, &rel)?;
        let out_path = dest_dir.join(&rel);
        if entry_type.is_dir() {
            fs::create_dir_all(&out_path)?;
        } else {
            if let Some(parent) = out_path.parent() {
                fs::create_dir_all(parent)?;
            }
            let mode = entry.header().mode().ok();
            write_bounded_entry(
                &mut entry,
                &out_path,
                mode,
                &mut total_extracted,
                compressed_len,
            )?;
            extracted.push(out_path);
        }
    }
    Ok(extracted)
}

/// Extract a `.zip` archive strictly inside `dest_dir`, blocking zip-slip traversal (including
/// backslash `..\` on all platforms), symlinks, and zip-bomb decompression exhaustion.
pub fn extract_zip_safe(
    archive_bytes: &[u8],
    dest_dir: &Path,
) -> Result<Vec<PathBuf>, InstallError> {
    fs::create_dir_all(dest_dir)?;
    let compressed_len = archive_bytes.len() as u64;
    let mut archive = zip::ZipArchive::new(Cursor::new(archive_bytes))
        .map_err(|e| InstallError::Archive(e.to_string()))?;
    if archive.len() > MAX_ARCHIVE_ENTRIES {
        return Err(InstallError::ArchiveLimitExceeded(format!(
            "zip archive contains {} entries, exceeding limit of {MAX_ARCHIVE_ENTRIES}",
            archive.len()
        )));
    }
    let mut extracted = Vec::new();
    let mut total_extracted: u64 = 0;

    for i in 0..archive.len() {
        let mut file = archive
            .by_index(i)
            .map_err(|e| InstallError::Archive(e.to_string()))?;
        let name = file
            .name()
            .map_err(|e| InstallError::Archive(e.to_string()))?
            .into_owned();
        if file.is_symlink() {
            return Err(InstallError::ArchiveEscape(format!(
                "disallowed symlink in zip: {name}"
            )));
        }
        if name.contains('\\') {
            return Err(InstallError::ArchiveEscape(format!(
                "disallowed backslash path in zip: {name}"
            )));
        }
        if file.size() > MAX_SINGLE_FILE_BYTES {
            return Err(InstallError::ArchiveLimitExceeded(format!(
                "zip entry '{name}' declared size {} exceeds limit of {MAX_SINGLE_FILE_BYTES} bytes",
                file.size()
            )));
        }
        let rel = sanitize_relative_path(Path::new(&name))?;
        ensure_no_symlink_components(dest_dir, &rel)?;
        let out_path = dest_dir.join(&rel);
        if file.is_dir() {
            fs::create_dir_all(&out_path)?;
        } else {
            if let Some(parent) = out_path.parent() {
                fs::create_dir_all(parent)?;
            }
            let mode = file.unix_mode();
            write_bounded_entry(
                &mut file,
                &out_path,
                mode,
                &mut total_extracted,
                compressed_len,
            )?;
            extracted.push(out_path);
        }
    }
    Ok(extracted)
}

/// Gate, execute, and optionally Luau-parse a Tier-1 plugin action inside `penta-policy`'s OS sandbox.
#[allow(clippy::too_many_arguments)]
pub async fn execute_tier1_plugin_action(
    manifest: &PluginManifest,
    executable_path: &Path,
    action_name: &str,
    params: &BTreeMap<String, String>,
    policy: &ScopePolicy,
    approved: bool,
    sandbox_profile: &SandboxProfile,
    luau_parser_source: Option<&str>,
    bus: Option<&EventBus>,
) -> Result<PluginExecutionReport, RunnerError> {
    let values = params
        .iter()
        .map(|(k, v)| (k.clone(), ParamValue::Text(v.clone())))
        .collect();
    let args = render_tier1_argv(
        manifest,
        action_name,
        &values,
        sandbox_profile.proxy_url.as_deref(),
        policy,
        approved,
    )?;
    let prog = executable_path.to_string_lossy().into_owned();
    let outcome = run_sandboxed_command(&prog, &args, sandbox_profile)
        .await
        .map_err(|e| RunnerError::Invalid(format!("sandboxed execution failed: {e}")))?;

    let parsed_output = if let Some(script) = luau_parser_source {
        Some(
            run_sandboxed_parser(script, &outcome.stdout)
                .map_err(|e| RunnerError::Invalid(format!("Luau parser failed: {e}")))?,
        )
    } else {
        None
    };

    if let Some(bus) = bus {
        bus.publish_with_payload(
            Actor::Plugin,
            EventKind::PluginExecuted,
            format!(
                "Executed {}::{} (exit {}, {}ms, {:?})",
                manifest.id, action_name, outcome.exit_code, outcome.duration_ms, outcome.backend
            ),
            json!({
                "plugin_id": manifest.id,
                "action": action_name,
                "exit_code": outcome.exit_code,
                "backend": outcome.backend,
                "duration_ms": outcome.duration_ms,
                "parsed": parsed_output.is_some(),
            }),
        );
    }

    Ok(PluginExecutionReport {
        plugin_id: manifest.id.clone(),
        action: action_name.to_string(),
        backend: outcome.backend,
        exit_code: outcome.exit_code,
        stdout: outcome.stdout,
        stderr: outcome.stderr,
        parsed_output,
        truncated: outcome.truncated,
        duration_ms: outcome.duration_ms,
    })
}

// ---- Install into the workspace plugin area (bundles and Git sources) ---------------------

static INCOMING_COUNTER: AtomicU64 = AtomicU64::new(0);

/// Longest a single `git` step may take (fetching a shallow commit).
pub const GIT_STEP_TIMEOUT_SECS: u64 = 300;

/// An install being prepared under `<workspace>/plugins/.incoming-…`, moved into
/// `plugins/<id>` by [`finalize_install`] or removed by [`discard_incoming`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IncomingInstall {
    /// Relative to the workspace.
    pub rel: String,
    /// Canonical absolute path.
    pub dir: PathBuf,
    /// What [`clone_git_source`] checked out into `src/`.
    pub checkout: Option<Checkout>,
    /// The staging directory holding what [`fetch_program`] downloaded.
    program: Option<PathBuf>,
}

/// A pinned Git checkout as it was fetched.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Checkout {
    pub commit: String,
    pub tree_sha256: String,
}

/// Create an empty staging directory in the workspace plugin area.
pub fn stage_install(workspace: &Path) -> Result<IncomingInstall, InstallError> {
    let root = policy::WorkspaceRoot::open(workspace)
        .map_err(|e| InstallError::ArchiveEscape(e.to_string()))?;
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let seq = INCOMING_COUNTER.fetch_add(1, Ordering::Relaxed);
    let rel = format!("plugins/.incoming-{}-{seq}-{nanos}", std::process::id());
    root.write_bytes(format!("{rel}/{}", provenance::STAGING_MARKER), b"")
        .map_err(|e| InstallError::ArchiveEscape(e.to_string()))?;
    let dir = crate::runner::confine_dir(workspace, &workspace.join(&rel))
        .map_err(|e| InstallError::ArchiveEscape(e.to_string()))?;
    Ok(IncomingInstall {
        rel,
        dir,
        checkout: None,
        program: None,
    })
}

/// Most entries [`plugin_tree_digest`] walks before it gives up on a plugin folder.
pub const MAX_TREE_ENTRIES: usize = 200_000;

/// A fingerprint of every file, folder and symlink under `plugin_dir` and, for a plugin with a
/// skill, under `skill_dir` (`<workspace>/skills/<id>`, whose scripts the tool may run): each
/// entry's path, kind, size, mode, inode and change time (`ctime`, which a process cannot set
/// back), and a symlink's target text. A symlink that points out of its tree also adds the
/// metadata of what it points to (or a marker when that cannot be read), so swapping the
/// file behind it is seen too. Any write, replacement or chmod of a script after it was
/// approved changes it, so an approval bound to it is asked again. Cheap: it reads metadata
/// only, so a large virtualenv costs a directory walk, not a full read.
pub fn plugin_tree_digest(plugin_dir: &Path, skill_dir: Option<&Path>) -> Result<String, String> {
    use sha2::{Digest, Sha256};
    let mut hasher = Sha256::new();
    let mut seen = 0_usize;
    hash_tree(&mut hasher, plugin_dir, &mut seen)?;
    if let Some(skill) = skill_dir.filter(|d| d.exists()) {
        hasher.update(b"\0skill\0");
        hash_tree(&mut hasher, skill, &mut seen)?;
    }
    Ok(hex::encode(hasher.finalize()))
}

fn hash_metadata(hasher: &mut sha2::Sha256, meta: &fs::Metadata) {
    use sha2::Digest;
    #[cfg(unix)]
    use std::os::unix::fs::MetadataExt;
    hasher.update(meta.len().to_le_bytes());
    #[cfg(unix)]
    {
        hasher.update(meta.mode().to_le_bytes());
        hasher.update(meta.ino().to_le_bytes());
        hasher.update(meta.ctime().to_le_bytes());
        hasher.update(meta.ctime_nsec().to_le_bytes());
    }
    #[cfg(not(unix))]
    if let Ok(modified) = meta.modified()
        && let Ok(since) = modified.duration_since(UNIX_EPOCH)
    {
        hasher.update(since.as_nanos().to_le_bytes());
    }
}

fn hash_tree(hasher: &mut sha2::Sha256, plugin_dir: &Path, seen: &mut usize) -> Result<(), String> {
    use sha2::Digest;
    let root = fs::canonicalize(plugin_dir)
        .map_err(|e| format!("cannot read {}: {e}", plugin_dir.display()))?;
    let mut stack = vec![PathBuf::new()];
    while let Some(rel) = stack.pop() {
        let dir = plugin_dir.join(&rel);
        let mut entries: Vec<_> = fs::read_dir(&dir)
            .map_err(|e| format!("cannot read {}: {e}", dir.display()))?
            .collect::<Result<_, _>>()
            .map_err(|e| format!("cannot read {}: {e}", dir.display()))?;
        entries.sort_by_key(fs::DirEntry::file_name);
        for entry in entries {
            *seen += 1;
            if *seen > MAX_TREE_ENTRIES {
                return Err(format!(
                    "the plugin folder holds more than {MAX_TREE_ENTRIES} entries"
                ));
            }
            let child = rel.join(entry.file_name());
            let meta = fs::symlink_metadata(entry.path())
                .map_err(|e| format!("cannot read {}: {e}", child.display()))?;
            let kind = if meta.file_type().is_symlink() {
                b'l'
            } else if meta.is_dir() {
                b'd'
            } else {
                b'f'
            };
            hasher.update(child.to_string_lossy().as_bytes());
            hasher.update([0, kind]);
            hash_metadata(hasher, &meta);
            match kind {
                b'l' => {
                    let target = fs::read_link(entry.path())
                        .map_err(|e| format!("cannot read {}: {e}", child.display()))?;
                    hasher.update(target.to_string_lossy().as_bytes());
                    match fs::canonicalize(entry.path()) {
                        Ok(resolved) if resolved.starts_with(&root) => {}
                        Ok(resolved) => match fs::metadata(&resolved) {
                            Ok(target_meta) => {
                                hasher.update(b"\0outside\0");
                                hasher.update(resolved.to_string_lossy().as_bytes());
                                hash_metadata(hasher, &target_meta);
                            }
                            Err(_) => hasher.update(b"\0unreadable\0"),
                        },
                        Err(_) => hasher.update(b"\0dangling\0"),
                    }
                }
                b'd' => stack.push(child),
                _ => {}
            }
            hasher.update(b"\n");
        }
    }
    Ok(())
}

/// Remove a staging directory that will not be installed.
pub fn discard_incoming(workspace: &Path, incoming: &IncomingInstall) {
    for dir in std::iter::once(&incoming.dir).chain(&incoming.program) {
        if crate::runner::confine_dir(workspace, dir).is_ok() {
            let _ = fs::remove_dir_all(dir);
        }
    }
}

/// The largest file a manifest's `files` may list (2 MiB).
const MAX_EXTRA_FILE_BYTES: u64 = 2 * 1024 * 1024;

/// Copy a plugin bundle's `plugin.yaml`, guide, listed files and signature into the staging
/// directory.
pub fn stage_bundle_files(
    incoming: &IncomingInstall,
    bundle_dir: &Path,
) -> Result<PluginManifest, InstallError> {
    let (manifest, guide) = PluginManifest::load_from_dir(bundle_dir)
        .map_err(|e| InstallError::Archive(e.to_string()))?;
    let raw = fs::read(fs::canonicalize(bundle_dir)?.join("plugin.yaml"))?;
    write_new_file(&incoming.dir.join("plugin.yaml"), &raw)?;
    let guide_path = incoming.dir.join(&manifest.guide);
    if let Some(parent) = guide_path.parent() {
        fs::create_dir_all(parent)?;
    }
    write_new_file(&guide_path, guide.as_bytes())?;
    copy_extra_files(incoming, bundle_dir, &manifest)?;
    if let Some(signature) = provenance::read_signature(bundle_dir)? {
        let json = serde_json::to_vec_pretty(&signature)
            .map_err(|e| InstallError::Archive(e.to_string()))?;
        write_new_file(&incoming.dir.join(provenance::SIGNATURE_FILE), &json)?;
    }
    Ok(manifest)
}

/// Copy the files `manifest` lists from `from` to the staging directory. Links are refused.
fn copy_extra_files(
    incoming: &IncomingInstall,
    from: &Path,
    manifest: &PluginManifest,
) -> Result<(), InstallError> {
    for rel in &manifest.files {
        ensure_no_symlink_components(from, Path::new(rel))?;
        let path = from.join(rel);
        if !fs::symlink_metadata(&path).is_ok_and(|m| m.is_file()) {
            return Err(InstallError::Archive(format!(
                "the plugin lists '{rel}', which is not a file in its folder"
            )));
        }
        let mut bytes = Vec::new();
        File::open(&path)?
            .take(MAX_EXTRA_FILE_BYTES + 1)
            .read_to_end(&mut bytes)?;
        if bytes.len() as u64 > MAX_EXTRA_FILE_BYTES {
            return Err(InstallError::Archive(format!(
                "'{rel}' is larger than {MAX_EXTRA_FILE_BYTES} bytes"
            )));
        }
        let to = incoming.dir.join(rel);
        if let Some(parent) = to.parent() {
            fs::create_dir_all(parent)?;
        }
        write_new_file(&to, &bytes)?;
    }
    Ok(())
}

fn write_new_file(path: &Path, bytes: &[u8]) -> Result<(), InstallError> {
    let mut f = fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(path)?;
    f.write_all(bytes)?;
    Ok(())
}

/// The `git` invocations [`clone_git_source`] runs, as shown in the approval dialog. They run
/// in `<staging>/src` without a shell, with the host's Git configuration ignored.
#[must_use]
pub fn git_clone_steps(source: &crate::manifest::GitSource) -> Vec<Vec<String>> {
    let s = |v: &[&str]| v.iter().map(|x| (*x).to_string()).collect::<Vec<_>>();
    vec![
        s(&["git", "init", "--quiet"]),
        vec![
            "git".to_string(),
            "-c".to_string(),
            "protocol.allow=never".to_string(),
            "-c".to_string(),
            "protocol.https.allow=always".to_string(),
            // A public host must not send the fetch on to a private one.
            "-c".to_string(),
            "http.followRedirects=false".to_string(),
            "fetch".to_string(),
            "--quiet".to_string(),
            "--depth=1".to_string(),
            "--no-tags".to_string(),
            "--".to_string(),
            source.git.clone(),
            source.commit.clone(),
        ],
        s(&[
            "git",
            "-c",
            "core.symlinks=false",
            "-c",
            "core.hooksPath=/dev/null",
            "-c",
            "filter.lfs.smudge=",
            "-c",
            "filter.lfs.process=",
            "checkout",
            "--quiet",
            "--detach",
            "FETCH_HEAD",
        ]),
        s(&["git", "rev-parse", "HEAD"]),
    ]
}

/// The message for a failed `git` step. A fetch refused because the host answered with a
/// redirect (redirects are off, so a public host cannot send it to a private one) says what to
/// do about it.
fn git_failure_words(step: &[String], exit_code: i32, detail: &str) -> String {
    let lower = detail.to_ascii_lowercase();
    let redirected = step.iter().any(|a| a == "fetch")
        && (lower.contains("redirect")
            || ["301", "302", "303", "307", "308"]
                .iter()
                .any(|c| lower.contains(&format!("error: {c}"))));
    if redirected {
        return "The host redirected the fetch; use the repository's current HTTPS address"
            .to_string();
    }
    let name = step
        .iter()
        .skip(1)
        .find(|a| !a.starts_with('-') && !a.contains('='))
        .map_or("", String::as_str);
    format!("git {name} failed (exit {exit_code}): {detail}")
}

/// Fetch `source` at its pinned commit into `<staging>/src` through the policy sandbox runner:
/// env cleared, writes confined to the checkout, no hooks, symlinks checked out as plain files.
/// The checked-out commit must equal the pinned one; `.git` is removed afterwards.
pub async fn clone_git_source(
    incoming: &mut IncomingInstall,
    source: &crate::manifest::GitSource,
) -> Result<String, InstallError> {
    crate::manifest::validate_git_source(source).map_err(InstallError::InsecureUrl)?;
    let src = incoming.dir.join("src");
    fs::create_dir(&src)?;
    let mut env = BTreeMap::new();
    env.insert("GIT_CONFIG_NOSYSTEM".to_string(), "1".to_string());
    // HOME is the checkout: a `.gitconfig` in the repository must not become global config.
    env.insert("GIT_CONFIG_GLOBAL".to_string(), "/dev/null".to_string());
    env.insert("GIT_TERMINAL_PROMPT".to_string(), "0".to_string());
    let profile = SandboxProfile {
        working_dir: src.clone(),
        allow_network: true,
        use_os_sandbox: true,
        proxy_url: None,
        timeout_secs: GIT_STEP_TIMEOUT_SECS,
        max_output_bytes: 64 * 1024,
        env_allowlist: env,
        proxy_only: false,
        deny_read: Vec::new(),
        allow_read: Vec::new(),
        sysv_semaphores: false,
    };
    let mut head = String::new();
    for step in git_clone_steps(source) {
        let outcome = run_sandboxed_command(&step[0], &step[1..], &profile)
            .await
            .map_err(|e| InstallError::Archive(format!("git could not run: {e}")))?;
        if outcome.exit_code != 0 {
            let detail: String = outcome.stderr.trim().chars().take(400).collect();
            return Err(InstallError::Archive(git_failure_words(
                &step,
                outcome.exit_code,
                &detail,
            )));
        }
        head = outcome.stdout.trim().to_string();
    }
    if head != source.commit {
        return Err(InstallError::Archive(format!(
            "the checkout is at {head}, not the pinned commit {}",
            source.commit
        )));
    }
    let git_dir = src.join(".git");
    if fs::symlink_metadata(&git_dir).is_ok_and(|m| m.is_dir()) {
        fs::remove_dir_all(&git_dir)?;
    }
    ensure_no_symlinks_in_existing_tree(&src)?;
    incoming.checkout = Some(Checkout {
        commit: head.clone(),
        tree_sha256: provenance::tree_digest(&src, None)?,
    });
    Ok(head)
}

/// The manifest of a checked-out repository: its own `plugin.yaml` (paths rewritten to the
/// `src/` layout and pinned to `source`), or one made from a bare skill's `SKILL.md`. The
/// second value says whether the manifest was made up from the skill.
pub fn checkout_manifest(
    incoming: &IncomingInstall,
    source: &crate::manifest::GitSource,
) -> Result<(PluginManifest, bool), InstallError> {
    let src = incoming.dir.join("src");
    if fs::symlink_metadata(src.join("plugin.yaml")).is_ok_and(|m| m.is_file()) {
        let (mut manifest, _) = PluginManifest::load_from_dir(&src)
            .map_err(|e| InstallError::Archive(e.to_string()))?;
        copy_extra_files(incoming, &src, &manifest)?;
        manifest.guide = format!("src/{}", manifest.guide);
        manifest.source = Some(source.clone());
        manifest
            .validate()
            .map_err(|e| InstallError::Archive(e.to_string()))?;
        return Ok((manifest, false));
    }
    let skill_dir = find_skill_dir(&src).ok_or_else(|| {
        InstallError::Archive("the repository has neither a plugin.yaml nor a SKILL.md".to_string())
    })?;
    Ok((synthesize_skill_manifest(&src, &skill_dir, source)?, true))
}

/// `SKILL.md` at the root, else the first `skills/<name>/SKILL.md` (sorted), as a relative dir.
fn find_skill_dir(src: &Path) -> Option<String> {
    if fs::symlink_metadata(src.join("SKILL.md")).is_ok_and(|m| m.is_file()) {
        return Some(".".to_string());
    }
    let mut names: Vec<String> = fs::read_dir(src.join("skills"))
        .ok()?
        .flatten()
        .filter(|e| e.file_type().is_ok_and(|t| t.is_dir()))
        .filter_map(|e| e.file_name().into_string().ok())
        .filter(|n| {
            fs::symlink_metadata(src.join("skills").join(n).join("SKILL.md"))
                .is_ok_and(|m| m.is_file())
        })
        .collect();
    names.sort();
    names.into_iter().next().map(|n| format!("skills/{n}"))
}

/// The `name` and `description` of a `SKILL.md` front matter.
fn skill_front_matter(markdown: &str) -> (Option<String>, Option<String>) {
    let mut lines = markdown.lines();
    if lines.next().map(str::trim) != Some("---") {
        return (None, None);
    }
    let (mut name, mut description) = (None, None);
    for line in lines.take(64) {
        if line.trim() == "---" {
            break;
        }
        let Some((k, v)) = line.split_once(':') else {
            continue;
        };
        let v = v.trim().trim_matches(|c| c == '"' || c == '\'').trim();
        if v.is_empty() {
            continue;
        }
        match k.trim() {
            "name" => name = Some(v.to_string()),
            "description" => description = Some(v.to_string()),
            _ => {}
        }
    }
    (name, description)
}

/// The SPDX id of a licence text's opening, where it is one of the common ones.
#[must_use]
pub fn detect_license_spdx(text: &str) -> Option<&'static str> {
    let head: String = text
        .chars()
        .take(2000)
        .collect::<String>()
        .to_ascii_lowercase();
    let head = head.split_whitespace().collect::<Vec<_>>().join(" ");
    let table: &[(&str, &str)] = &[
        (
            "attribution-noncommercial-sharealike 4.0",
            "CC-BY-NC-SA-4.0",
        ),
        ("attribution-noncommercial 4.0", "CC-BY-NC-4.0"),
        ("attribution-sharealike 4.0", "CC-BY-SA-4.0"),
        (
            "gnu affero general public license version 3",
            "AGPL-3.0-only",
        ),
        (
            "gnu lesser general public license version 3",
            "LGPL-3.0-only",
        ),
        ("gnu general public license version 3", "GPL-3.0-only"),
        ("gnu general public license version 2", "GPL-2.0-only"),
        ("mozilla public license version 2.0", "MPL-2.0"),
        ("apache license version 2.0", "Apache-2.0"),
        ("mit license", "MIT"),
        ("permission is hereby granted, free of charge", "MIT"),
        ("isc license", "ISC"),
        ("this is free and unencumbered software", "Unlicense"),
        (
            "redistribution and use in source and binary forms",
            "BSD-3-Clause",
        ),
    ];
    let head = head.replace(", ", ",").replace(',', ", ");
    table
        .iter()
        .find(|(needle, _)| head.contains(needle))
        .map(|(_, id)| *id)
}

fn read_small_text(path: &Path, max: u64) -> Option<String> {
    let meta = fs::symlink_metadata(path).ok()?;
    if !meta.is_file() || meta.len() > max {
        return None;
    }
    fs::read_to_string(path).ok()
}

fn synthesize_skill_manifest(
    src: &Path,
    skill_dir: &str,
    source: &crate::manifest::GitSource,
) -> Result<PluginManifest, InstallError> {
    let skill_md = src.join(skill_dir).join("SKILL.md");
    let markdown = read_small_text(&skill_md, 256 * 1024)
        .ok_or_else(|| InstallError::Archive("SKILL.md is missing or too large".to_string()))?;
    let (fm_name, fm_desc) = skill_front_matter(&markdown);
    let repo_name = source
        .git
        .trim_end_matches('/')
        .trim_end_matches(".git")
        .rsplit('/')
        .next()
        .unwrap_or("skill")
        .to_string();
    let slug = |raw: &str| -> String {
        let mut s: String = raw
            .to_ascii_lowercase()
            .chars()
            .map(|c| if c.is_ascii_alphanumeric() { c } else { '-' })
            .collect();
        while s.contains("--") {
            s = s.replace("--", "-");
        }
        s.trim_matches('-')
            .chars()
            .take(48)
            .collect::<String>()
            .trim_matches('-')
            .to_string()
    };
    let id = [fm_name.as_deref().map(slug), Some(slug(&repo_name))]
        .into_iter()
        .flatten()
        .find(|s| s.len() >= 2)
        .ok_or_else(|| InstallError::Archive("cannot derive a plugin id".to_string()))?;
    let license = [
        "LICENSE",
        "LICENSE.md",
        "LICENSE.txt",
        "COPYING",
        ".github/LICENSE",
    ]
    .iter()
    .find_map(|n| read_small_text(&src.join(n), 256 * 1024))
    .and_then(|t| detect_license_spdx(&t))
    .unwrap_or("NOASSERTION");
    let mut summary = fm_desc.unwrap_or_else(|| format!("Coding-agent skill from {repo_name}"));
    summary = summary.chars().filter(|c| !c.is_control()).collect();
    if summary.chars().count() > 120 {
        summary = summary.chars().take(119).collect::<String>() + "…";
    }
    let guide = if skill_dir == "." {
        "src/SKILL.md".to_string()
    } else {
        format!("src/{skill_dir}/SKILL.md")
    };
    let skill_rel = if skill_dir == "." { "." } else { skill_dir };
    let manifest = PluginManifest {
        api_version: "penta/v1".to_string(),
        id: id.clone(),
        name: fm_name.unwrap_or(id),
        version: format!("0.0.0+{}", &source.commit[..12]),
        summary,
        suite: None,
        license: license.to_string(),
        capabilities: vec!["agent-skill".to_string()],
        suggest_when: crate::manifest::SuggestTriggers::default(),
        risk: ActionRisk::Passive,
        runtime: crate::manifest::PluginRuntime {
            tier: 3,
            ephemeral_supported: false,
            network: "none".to_string(),
            filesystem: "workspace_ro".to_string(),
            binary: None,
            mcp: None,
            container: None,
            host: None,
            skill: Some(crate::manifest::SkillRuntime {
                dir: skill_rel.to_string(),
                entry: "SKILL.md".to_string(),
            }),
        },
        parser: None,
        actions: Vec::new(),
        guide,
        files: Vec::new(),
        env: BTreeMap::new(),
        source: Some(source.clone()),
    };
    manifest
        .validate()
        .map_err(|e| InstallError::Archive(e.to_string()))?;
    Ok(manifest)
}

/// Who signed the staged install, as the install dialog shows before [`finalize_install`].
/// The signed files are everything staged; a checkout that is still as fetched, at the commit
/// `manifest` names, is held by that commit instead.
pub fn inspect_staged(
    incoming: &IncomingInstall,
    manifest: &PluginManifest,
    trust: &TrustRoots,
) -> Result<Provenance, ProvenanceError> {
    let pinned = match (&incoming.checkout, &manifest.source) {
        (Some(checkout), Some(source)) if checkout.commit == source.commit => {
            provenance::tree_digest(&incoming.dir.join("src"), None)? == checkout.tree_sha256
        }
        _ => false,
    };
    let digest = provenance::tree_digest(&incoming.dir, pinned.then_some("src"))?;
    let signature = provenance::read_signature(&incoming.dir)?;
    let found = provenance::inspect(Content::Bundle, &digest, signature.as_ref(), trust)?;
    // A signed install keeps its own `plugin.yaml`: it must say what the operator was shown.
    if matches!(found, Provenance::Signed { .. }) {
        let (staged, _) = PluginManifest::load_from_dir(&incoming.dir)
            .map_err(|e| ProvenanceError::Malformed(e.to_string()))?;
        if staged.digest() != manifest.digest() {
            return Err(ProvenanceError::DigestMismatch {
                expected: staged.digest(),
                actual: manifest.digest(),
            });
        }
    }
    Ok(found)
}

/// Move the staging directory to `plugins/<id>`. The provenance gate runs first, and a staged
/// install it refuses is removed. An unsigned install gets `manifest` written as its
/// `plugin.yaml`; a signed one keeps the file that was signed. An earlier install of the same
/// id is refused with [`InstallError::AlreadyInstalled`] unless `replace` (the operator
/// confirmed); it is then swapped out and kept until the new one is in place, so a failed move
/// loses nothing. Returns the plugin directory.
pub fn finalize_install(
    workspace: &Path,
    incoming: &IncomingInstall,
    manifest: &PluginManifest,
    replace: bool,
    check: ProvenanceCheck<'_>,
) -> Result<PathBuf, InstallError> {
    manifest
        .validate()
        .map_err(|e| InstallError::Archive(e.to_string()))?;
    let staged = crate::runner::confine_dir(workspace, &incoming.dir)
        .map_err(|e| InstallError::ArchiveEscape(e.to_string()))?;
    let found = inspect_staged(incoming, manifest, check.trust)
        .and_then(|found| provenance::require(found, check.unsigned));
    let found = match found {
        Ok(found) => found,
        Err(e) => {
            discard_incoming(workspace, incoming);
            return Err(e.into());
        }
    };
    if found == Provenance::Unsigned {
        let yaml =
            serde_yaml_ng::to_string(manifest).map_err(|e| InstallError::Archive(e.to_string()))?;
        let yaml_path = staged.join("plugin.yaml");
        if fs::symlink_metadata(&yaml_path).is_ok() {
            fs::remove_file(&yaml_path)?;
        }
        write_new_file(&yaml_path, yaml.as_bytes())?;
    }
    if let Some(program) = &incoming.program {
        let program = crate::runner::confine_dir(workspace, program)
            .map_err(|e| InstallError::ArchiveEscape(e.to_string()))?;
        fs::rename(program.join(PROGRAM_DIR), staged.join(PROGRAM_DIR))?;
        let _ = fs::remove_dir_all(&program);
    }
    let _ = fs::remove_file(staged.join(provenance::STAGING_MARKER));
    let plugins = crate::runner::confine_dir(workspace, &workspace.join("plugins"))
        .map_err(|e| InstallError::ArchiveEscape(e.to_string()))?;
    let target = plugins.join(&manifest.id);
    match fs::symlink_metadata(&target) {
        Ok(meta) if meta.file_type().is_symlink() => {
            return Err(InstallError::ArchiveEscape(format!(
                "plugins/{} is a symlink",
                manifest.id
            )));
        }
        Ok(_) if !replace => return Err(InstallError::AlreadyInstalled(manifest.id.clone())),
        Ok(_) => {}
        Err(e) if e.kind() == io::ErrorKind::NotFound => {
            fs::rename(&staged, &target)?;
            PluginManifest::load_from_dir(&target)
                .map_err(|e| InstallError::Archive(e.to_string()))?;
            return Ok(target);
        }
        Err(e) => return Err(InstallError::Io(e)),
    }
    let old = plugins.join(format!(".old-{}", manifest.id));
    if fs::symlink_metadata(&old).is_ok() {
        fs::remove_dir_all(&old)?;
    }
    fs::rename(&target, &old)?;
    if let Err(e) = fs::rename(&staged, &target) {
        fs::rename(&old, &target)?;
        return Err(InstallError::Io(e));
    }
    let _ = fs::remove_dir_all(&old);
    PluginManifest::load_from_dir(&target).map_err(|e| InstallError::Archive(e.to_string()))?;
    Ok(target)
}

/// Remove the installed plugin `plugins/<id>` and everything in it. `id` must be an id a
/// manifest allows ([`crate::manifest::is_valid_plugin_id`], the rule install uses; no path),
/// the folder a real directory (never a symlink) directly under the workspace's `plugins/`;
/// anything else is refused and nothing is deleted. A folder that is already gone counts as
/// removed, so a retry after a partial removal succeeds.
pub fn remove_installed(workspace: &Path, id: &str) -> Result<(), InstallError> {
    if !crate::manifest::is_valid_plugin_id(id) {
        return Err(InstallError::InvalidPluginId(id.to_string()));
    }
    let plugins_dir = workspace.join("plugins");
    match fs::symlink_metadata(&plugins_dir) {
        Ok(_) => {}
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(()),
        Err(e) => return Err(e.into()),
    }
    let plugins = crate::runner::confine_dir(workspace, &plugins_dir)
        .map_err(|e| InstallError::ArchiveEscape(e.to_string()))?;
    let target = plugins.join(id);
    let meta = match fs::symlink_metadata(&target) {
        Ok(meta) => meta,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(()),
        Err(e) => return Err(e.into()),
    };
    if meta.file_type().is_symlink() {
        return Err(InstallError::ArchiveEscape(format!(
            "plugins/{id} is a symlink"
        )));
    }
    if !meta.is_dir() {
        return Err(std::io::Error::other(format!("plugins/{id} is not a folder")).into());
    }
    let canon = crate::runner::confine_dir(workspace, &target)
        .map_err(|e| InstallError::ArchiveEscape(e.to_string()))?;
    if canon.parent() != Some(plugins.as_path()) {
        return Err(InstallError::ArchiveEscape(format!(
            "plugins/{id} is not directly under plugins/"
        )));
    }
    fs::remove_dir_all(&canon)?;
    Ok(())
}

/// Every plugin installed in the workspace (`plugins/<id>/plugin.yaml`), with its guide. A
/// directory whose manifest does not load, or names another id, is reported with the reason.
#[must_use]
pub fn list_installed_plugins(
    workspace: &Path,
) -> Vec<Result<(PluginManifest, String), (String, String)>> {
    let Ok(plugins) = crate::runner::confine_dir(workspace, &workspace.join("plugins")) else {
        return Vec::new();
    };
    let Ok(entries) = fs::read_dir(&plugins) else {
        return Vec::new();
    };
    let mut names: Vec<String> = entries
        .flatten()
        .filter(|e| e.file_type().is_ok_and(|t| t.is_dir()))
        .filter_map(|e| e.file_name().into_string().ok())
        .filter(|n| !n.starts_with('.'))
        .collect();
    names.sort();
    names
        .into_iter()
        .take(512)
        .map(
            |name| match PluginManifest::load_from_dir(plugins.join(&name)) {
                Ok((manifest, guide)) if manifest.id == name => Ok((manifest, guide)),
                Ok((manifest, _)) => {
                    let why = format!("the folder holds the manifest of '{}'", manifest.id);
                    Err((name, why))
                }
                Err(e) => Err((name, e.to_string())),
            },
        )
        .collect()
}

fn sanitize_relative_path(raw: &Path) -> Result<PathBuf, InstallError> {
    let raw_str = raw.to_string_lossy();
    if raw_str.contains('\\') || raw_str.contains('\0') {
        return Err(InstallError::ArchiveEscape(format!(
            "disallowed character in archive path: {}",
            raw.display()
        )));
    }
    let mut clean = PathBuf::new();
    for comp in raw.components() {
        match comp {
            Component::Normal(part) => clean.push(part),
            Component::CurDir => {}
            Component::ParentDir | Component::RootDir | Component::Prefix(_) => {
                return Err(InstallError::ArchiveEscape(raw.display().to_string()));
            }
        }
    }
    if clean.as_os_str().is_empty() {
        return Err(InstallError::ArchiveEscape(
            "empty archive path".to_string(),
        ));
    }
    Ok(clean)
}

fn ensure_no_symlink_components(dest_dir: &Path, rel: &Path) -> Result<(), InstallError> {
    let mut cursor = dest_dir.to_path_buf();
    for comp in rel.components() {
        if let Component::Normal(part) = comp {
            cursor.push(part);
            match fs::symlink_metadata(&cursor) {
                Ok(meta) if meta.file_type().is_symlink() => {
                    return Err(InstallError::ArchiveEscape(format!(
                        "disallowed symlink in destination path: {}",
                        cursor.display()
                    )));
                }
                Ok(_) => {}
                Err(err) if err.kind() == io::ErrorKind::NotFound => break,
                Err(err) => return Err(InstallError::Io(err)),
            }
        }
    }
    Ok(())
}

fn verify_confined_entrypoint(
    canonical_dest: &Path,
    candidate: &Path,
) -> Result<Option<PathBuf>, InstallError> {
    let meta = match fs::symlink_metadata(candidate) {
        Ok(meta) => meta,
        Err(err) if err.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(err) => return Err(InstallError::Io(err)),
    };
    if meta.file_type().is_symlink() {
        return Err(InstallError::ArchiveEscape(format!(
            "entrypoint '{}' is a symlink",
            candidate.display()
        )));
    }
    if !meta.is_file() {
        return Ok(None);
    }
    let canonical_entrypoint = fs::canonicalize(candidate)?;
    if !canonical_entrypoint.starts_with(canonical_dest) {
        return Err(InstallError::ArchiveEscape(format!(
            "entrypoint '{}' escapes destination directory '{}'",
            canonical_entrypoint.display(),
            canonical_dest.display()
        )));
    }
    Ok(Some(canonical_entrypoint))
}

fn find_entrypoint(dest_dir: &Path, entrypoint_name: &str) -> Result<PathBuf, InstallError> {
    let safe_rel = sanitize_relative_path(Path::new(entrypoint_name))?;
    let canonical_dest = fs::canonicalize(dest_dir)?;

    ensure_no_symlink_components(dest_dir, &safe_rel)?;
    let direct = dest_dir.join(&safe_rel);
    if let Some(found) = verify_confined_entrypoint(&canonical_dest, &direct)? {
        return Ok(found);
    }
    #[cfg(windows)]
    {
        let mut exe_rel = safe_rel.clone();
        if let Some(name) = exe_rel.file_name().and_then(|n| n.to_str())
            && !name.ends_with(".exe")
        {
            exe_rel.set_file_name(format!("{name}.exe"));
            ensure_no_symlink_components(dest_dir, &exe_rel)?;
            let exe = dest_dir.join(&exe_rel);
            if let Some(found) = verify_confined_entrypoint(&canonical_dest, &exe)? {
                return Ok(found);
            }
        }
    }

    if let Some(found) = find_entrypoint_in_dir(dest_dir, &canonical_dest, &safe_rel)? {
        return Ok(found);
    }
    Err(InstallError::EntrypointNotFound(
        entrypoint_name.to_string(),
    ))
}

fn entrypoint_matches_path(path: &Path, safe_rel: &Path) -> bool {
    if safe_rel.components().count() == 1 {
        let Some(target) = safe_rel.file_name().and_then(|n| n.to_str()) else {
            return false;
        };
        return path
            .file_name()
            .and_then(|n| n.to_str())
            .is_some_and(|n| n == target || n == format!("{target}.exe"));
    }
    #[cfg(not(windows))]
    {
        path.ends_with(safe_rel)
    }
    #[cfg(windows)]
    {
        if path.ends_with(safe_rel) {
            return true;
        }
        let mut exe_rel = safe_rel.to_path_buf();
        if let Some(name) = exe_rel.file_name().and_then(|n| n.to_str())
            && !name.ends_with(".exe")
        {
            exe_rel.set_file_name(format!("{name}.exe"));
            return path.ends_with(&exe_rel);
        }
        false
    }
}

fn find_entrypoint_in_dir(
    dir: &Path,
    canonical_dest: &Path,
    safe_rel: &Path,
) -> Result<Option<PathBuf>, InstallError> {
    let entries = fs::read_dir(dir)?;
    for entry_res in entries {
        let entry = entry_res?;
        let path = entry.path();
        let meta = fs::symlink_metadata(&path)?;
        if meta.file_type().is_symlink() {
            return Err(InstallError::ArchiveEscape(format!(
                "disallowed symlink encountered while locating entrypoint: {}",
                path.display()
            )));
        }
        if meta.is_file() && entrypoint_matches_path(&path, safe_rel) {
            let canonical_entrypoint = fs::canonicalize(&path)?;
            if !canonical_entrypoint.starts_with(canonical_dest) {
                return Err(InstallError::ArchiveEscape(format!(
                    "entrypoint '{}' escapes destination directory '{}'",
                    canonical_entrypoint.display(),
                    canonical_dest.display()
                )));
            }
            return Ok(Some(canonical_entrypoint));
        }
        if meta.is_dir() {
            let canonical_dir = fs::canonicalize(&path)?;
            if !canonical_dir.starts_with(canonical_dest) {
                return Err(InstallError::ArchiveEscape(format!(
                    "subdirectory '{}' escapes destination directory '{}'",
                    canonical_dir.display(),
                    canonical_dest.display()
                )));
            }
            if let Some(found) = find_entrypoint_in_dir(&path, canonical_dest, safe_rel)? {
                return Ok(Some(found));
            }
        }
    }
    Ok(None)
}

fn mark_executable(path: &Path) -> std::io::Result<()> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mut perms = fs::metadata(path)?.permissions();
        perms.set_mode(0o755);
        fs::set_permissions(path, perms)?;
    }
    #[cfg(not(unix))]
    {
        let _ = path;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::runner::EphemeralPluginDir;

    #[test]
    fn artifact_url_validation_requires_strict_https_and_allows_loopback_only_with_policy() {
        assert!(validate_artifact_url("https://releases.example.com/tool.tar.gz").is_ok());
        assert!(matches!(
            validate_artifact_url("http://127.0.0.1:8080/tool.tar.gz"),
            Err(InstallError::InsecureUrl(_))
        ));
        assert!(matches!(
            validate_artifact_url("http://localhost:8080/tool.tar.gz"),
            Err(InstallError::InsecureUrl(_))
        ));
        assert!(matches!(
            validate_artifact_url("http://releases.example.com/tool.tar.gz"),
            Err(InstallError::InsecureUrl(_))
        ));
        assert!(matches!(
            validate_artifact_url("file:///etc/passwd"),
            Err(InstallError::InsecureUrl(_))
        ));

        let loopback_policy = ArtifactDownloadPolicy::allowing_loopback();
        assert!(
            validate_artifact_url_with_policy("http://127.0.0.1:8080/tool.tar.gz", loopback_policy)
                .is_ok()
        );
        assert!(
            validate_artifact_url_with_policy("http://localhost:8080/tool.tar.gz", loopback_policy)
                .is_ok()
        );
        assert!(matches!(
            validate_artifact_url_with_policy(
                "http://releases.example.com/tool.tar.gz",
                loopback_policy
            ),
            Err(InstallError::InsecureUrl(_))
        ));
        assert!(matches!(
            validate_artifact_url_with_policy(
                "http://169.254.169.254/latest/meta-data",
                loopback_policy
            ),
            Err(InstallError::InsecureUrl(_))
        ));
    }

    #[test]
    fn zip_extractor_blocks_backslash_traversal_and_zip_bomb()
    -> Result<(), Box<dyn std::error::Error>> {
        let dest = EphemeralPluginDir::create(&std::env::temp_dir(), "inst-zip-hardening")?;

        // Backslash zip-slip blocked on all platforms
        let mut bs_buf = Cursor::new(Vec::new());
        {
            let mut zw = zip::ZipWriter::new(&mut bs_buf);
            zw.start_file(
                r"..\..\escape.txt",
                zip::write::SimpleFileOptions::default(),
            )?;
            zw.write_all(b"evil")?;
            zw.finish()?;
        }
        assert!(matches!(
            extract_zip_safe(&bs_buf.into_inner(), dest.path()),
            Err(InstallError::ArchiveEscape(_))
        ));

        // Zip bomb (2 MiB of zeros deflate-compressed -> ratio > 100:1)
        let mut bomb_buf = Cursor::new(Vec::new());
        {
            let mut zw = zip::ZipWriter::new(&mut bomb_buf);
            zw.start_file(
                "bomb.bin",
                zip::write::SimpleFileOptions::default()
                    .compression_method(zip::CompressionMethod::Deflated),
            )?;
            zw.write_all(&vec![0_u8; 2 * 1024 * 1024])?;
            zw.finish()?;
        }
        assert!(matches!(
            extract_zip_safe(&bomb_buf.into_inner(), dest.path()),
            Err(InstallError::ArchiveLimitExceeded(_))
        ));
        Ok(())
    }

    #[test]
    fn tar_gz_extractor_enforces_strict_allowlist_and_blocks_gzip_bomb()
    -> Result<(), Box<dyn std::error::Error>> {
        let dest = EphemeralPluginDir::create(&std::env::temp_dir(), "inst-tar-hardening")?;

        // Hardlink / FIFO blocked by allowlist
        let mut fifo_bytes = Vec::new();
        {
            let enc =
                flate2::write::GzEncoder::new(&mut fifo_bytes, flate2::Compression::default());
            let mut tb = tar::Builder::new(enc);
            let mut hdr = tar::Header::new_gnu();
            hdr.set_entry_type(tar::EntryType::Fifo);
            hdr.set_size(0);
            hdr.set_mode(0o644);
            tb.append_data(&mut hdr, "evil-fifo", &[][..])?;
            tb.finish()?;
        }
        assert!(matches!(
            extract_tar_gz_safe(&fifo_bytes, dest.path()),
            Err(InstallError::ArchiveEscape(_))
        ));

        // Gzip bomb blocked cleanly
        let mut bomb_bytes = Vec::new();
        {
            let enc = flate2::write::GzEncoder::new(&mut bomb_bytes, flate2::Compression::best());
            let mut tb = tar::Builder::new(enc);
            let zeros = vec![0_u8; 2 * 1024 * 1024];
            let mut hdr = tar::Header::new_gnu();
            hdr.set_size(zeros.len() as u64);
            hdr.set_mode(0o644);
            hdr.set_cksum();
            tb.append_data(&mut hdr, "bomb.bin", &zeros[..])?;
            tb.finish()?;
        }
        assert!(matches!(
            extract_tar_gz_safe(&bomb_bytes, dest.path()),
            Err(InstallError::ArchiveLimitExceeded(_))
        ));
        Ok(())
    }

    #[tokio::test]
    async fn streaming_download_enforces_incremental_chunk_limit()
    -> Result<(), Box<dyn std::error::Error>> {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        use tokio::net::TcpListener;

        let listener = TcpListener::bind("127.0.0.1:0").await?;
        let addr = listener.local_addr()?;
        let server = tokio::spawn(async move {
            if let Ok((mut sock, _)) = listener.accept().await {
                let mut req_buf = [0_u8; 512];
                let _ = sock.read(&mut req_buf).await;
                let resp = "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n\
                            28\r\n0123456789012345678901234567890123456789\r\n\
                            28\r\n0123456789012345678901234567890123456789\r\n\
                            0\r\n\r\n";
                let _ = sock.write_all(resp.as_bytes()).await;
            }
        });

        let client = reqwest::Client::new();
        let resp = client.get(format!("http://{addr}/bin")).send().await?;
        assert!(matches!(
            read_response_bounded(resp, 64).await,
            Err(InstallError::ArtifactTooLarge(64))
        ));
        let _ = server.await;
        Ok(())
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod remove_tests {
    use super::*;
    use std::sync::atomic::{AtomicUsize, Ordering};

    /// A fresh folder under the system temp directory, removed when dropped.
    struct TempDir(PathBuf);

    impl TempDir {
        fn new() -> Self {
            static N: AtomicUsize = AtomicUsize::new(0);
            let dir = std::env::temp_dir().join(format!(
                "penta-plugins-remove-{}-{}",
                std::process::id(),
                N.fetch_add(1, Ordering::Relaxed)
            ));
            fs::create_dir_all(&dir).unwrap();
            Self(dir)
        }

        fn path(&self) -> &Path {
            &self.0
        }
    }

    impl Drop for TempDir {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    fn workspace_with(id: &str) -> TempDir {
        let dir = TempDir::new();
        let plugin = dir.path().join("plugins").join(id);
        fs::create_dir_all(&plugin).unwrap();
        fs::write(plugin.join("plugin.yaml"), "x").unwrap();
        dir
    }

    #[test]
    fn an_id_with_an_underscore_removes_as_the_manifest_rule_allows_it() {
        let ws = workspace_with("foo_bar");
        assert!(crate::manifest::is_valid_plugin_id("foo_bar"));
        remove_installed(ws.path(), "foo_bar").unwrap();
        assert!(!ws.path().join("plugins/foo_bar").exists());
    }

    #[test]
    fn removing_what_is_already_gone_succeeds_so_a_retry_can_finish() {
        let ws = workspace_with("alpha");
        remove_installed(ws.path(), "alpha").unwrap();
        remove_installed(ws.path(), "alpha").unwrap();
        let empty = TempDir::new();
        remove_installed(empty.path(), "alpha").unwrap();
    }

    #[test]
    fn a_bad_id_is_not_labelled_an_archive_escape_but_a_symlink_is() {
        let ws = workspace_with("alpha");
        assert!(matches!(
            remove_installed(ws.path(), "../alpha"),
            Err(InstallError::InvalidPluginId(_))
        ));
        assert!(matches!(
            remove_installed(ws.path(), "Alpha"),
            Err(InstallError::InvalidPluginId(_))
        ));
        let elsewhere = TempDir::new();
        std::os::unix::fs::symlink(elsewhere.path(), ws.path().join("plugins/link")).unwrap();
        assert!(matches!(
            remove_installed(ws.path(), "link"),
            Err(InstallError::ArchiveEscape(_))
        ));
        assert!(ws.path().join("plugins/alpha").exists());
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod git_step_tests {
    use super::*;

    #[test]
    fn a_fetch_refused_for_a_redirect_says_to_use_the_current_address() {
        let source = crate::manifest::GitSource {
            git: "https://example.com/o/r".to_string(),
            commit: "a".repeat(40),
        };
        let steps = git_clone_steps(&source);
        let said = "The host redirected the fetch; use the repository's current HTTPS address";
        for detail in [
            "fatal: unable to update url base from redirection:\n  asked for: https://x/info/refs\n   redirect: http://y/info/refs",
            "fatal: unable to access 'https://x/o/r/': The requested URL returned error: 301",
            "warning: redirecting to https://x/o/r.git/",
        ] {
            assert_eq!(git_failure_words(&steps[1], 128, detail), said, "{detail}");
        }
        // Another failure, or a redirect word in a step that is not the fetch, keeps its detail.
        assert_eq!(
            git_failure_words(&steps[1], 128, "fatal: repository not found"),
            "git fetch failed (exit 128): fatal: repository not found"
        );
        assert!(git_failure_words(&steps[3], 1, "redirect").starts_with("git rev-parse failed"));
    }

    #[test]
    fn the_fetch_refuses_redirects_and_every_other_protocol() {
        let source = crate::manifest::GitSource {
            git: "https://example.com/o/r".to_string(),
            commit: "a".repeat(40),
        };
        let fetch = &git_clone_steps(&source)[1];
        let has = |flag: &str| fetch.windows(2).any(|w| w[0] == "-c" && w[1] == flag);
        assert!(has("http.followRedirects=false"));
        assert!(has("protocol.allow=never"));
        assert!(has("protocol.https.allow=always"));
        let config_end = fetch.iter().position(|a| a == "fetch").unwrap();
        assert!(fetch[..config_end].contains(&"http.followRedirects=false".to_string()));
    }
}
