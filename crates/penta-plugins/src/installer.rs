//! Real JIT plugin downloader, Ed25519 + SHA-256 verifier, zip-slip-proof archive extractor,
//! and OS-sandboxed Tier-1 executor with Luau output parsing.

use std::collections::BTreeMap;
use std::fs::{self, File};
use std::io::{self, Cursor, Read, Write};
use std::path::{Component, Path, PathBuf};

use flate2::read::GzDecoder;
use penta_core::{Actor, EventBus, EventKind};
use penta_policy::{
    SandboxBackend, SandboxProfile, ScopePolicy, run_sandboxed_command, verify_ed25519_hex,
};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use thiserror::Error;
use url::Url;

use crate::luau::run_sandboxed_parser;
use crate::manifest::PluginManifest;
use crate::registry::{PluginRegistry, RegistryError, verify_sha256};
use crate::runner::{RunnerError, render_and_gate_action_args};

/// Maximum compressed artifact download size (128 MiB).
pub const MAX_ARTIFACT_BYTES: usize = 128 * 1024 * 1024;
/// Maximum number of entries allowed inside a plugin archive.
pub const MAX_ARCHIVE_ENTRIES: usize = 4_096;
/// Maximum uncompressed size of any single extracted file (64 MiB).
pub const MAX_SINGLE_FILE_BYTES: u64 = 64 * 1024 * 1024;
/// Maximum cumulative uncompressed bytes extracted from a single archive (256 MiB).
pub const MAX_TOTAL_EXTRACTED_BYTES: u64 = 256 * 1024 * 1024;
/// Maximum allowed uncompressed-to-compressed expansion ratio (100:1) to block zip/gzip bombs.
pub const MAX_DECOMPRESSION_RATIO: u64 = 100;
/// Minimum extracted byte threshold before enforcing decompression ratio (avoids tiny-file false positives).
const MIN_RATIO_CHECK_BYTES: u64 = 64 * 1024;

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
    #[error("no artifact published for current platform '{0}'")]
    UnsupportedPlatform(String),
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

/// Verify an Ed25519-signed `registry.json` payload before parsing any plugin metadata.
pub fn verify_and_load_signed_registry(
    raw_json: &[u8],
    public_key_hex: &str,
    signature_hex: &str,
) -> Result<PluginRegistry, InstallError> {
    verify_ed25519_hex(public_key_hex, raw_json, signature_hex)
        .map_err(|e| InstallError::Signature(e.to_string()))?;
    let reg: PluginRegistry =
        serde_json::from_slice(raw_json).map_err(|e| InstallError::Archive(e.to_string()))?;
    Ok(reg)
}

/// Download a plugin artifact over HTTPS (or loopback HTTP for local tests), streaming chunks
/// with incremental size enforcement before SHA-256 verification and bounded archive extraction.
pub async fn install_artifact_from_url(
    url: &str,
    expected_sha256: &str,
    dest_dir: &Path,
    entrypoint_name: &str,
) -> Result<InstalledArtifact, InstallError> {
    let parsed = validate_artifact_url(url)?;
    let client = reqwest::Client::builder()
        .timeout(std::time::Duration::from_secs(60))
        .user_agent("Penta-JIT-Installer/0.2")
        .build()?;
    let resp = client.get(parsed).send().await?.error_for_status()?;
    let bytes = read_response_bounded(resp, MAX_ARTIFACT_BYTES).await?;

    install_artifact_bytes(url, &bytes, expected_sha256, dest_dir, entrypoint_name)
}

async fn read_response_bounded(
    mut resp: reqwest::Response,
    max_bytes: usize,
) -> Result<Vec<u8>, InstallError> {
    if resp
        .content_length()
        .is_some_and(|len| len > max_bytes as u64)
    {
        return Err(InstallError::ArtifactTooLarge(max_bytes));
    }

    let mut bytes = Vec::new();
    while let Some(chunk) = resp.chunk().await? {
        if bytes.len().saturating_add(chunk.len()) > max_bytes {
            return Err(InstallError::ArtifactTooLarge(max_bytes));
        }
        bytes.extend_from_slice(&chunk);
    }
    Ok(bytes)
}

fn validate_artifact_url(raw_url: &str) -> Result<Url, InstallError> {
    let parsed =
        Url::parse(raw_url).map_err(|e| InstallError::InsecureUrl(format!("{raw_url}: {e}")))?;
    match parsed.scheme() {
        "https" => Ok(parsed),
        "http" if matches!(parsed.host_str(), Some("127.0.0.1" | "localhost" | "[::1]")) => {
            Ok(parsed)
        }
        other => Err(InstallError::InsecureUrl(format!(
            "scheme '{other}' is forbidden for remote artifact download '{raw_url}' (https required)"
        ))),
    }
}

/// Verify raw artifact bytes (SHA-256 first!) and safely extract them into `dest_dir`.
pub fn install_artifact_bytes(
    source_name: &str,
    bytes: &[u8],
    expected_sha256: &str,
    dest_dir: &Path,
    entrypoint_name: &str,
) -> Result<InstalledArtifact, InstallError> {
    verify_sha256(bytes, expected_sha256)?;
    fs::create_dir_all(dest_dir)?;

    let lower = source_name.to_ascii_lowercase();
    if lower.ends_with(".tar.gz") || lower.ends_with(".tgz") {
        extract_tar_gz_safe(bytes, dest_dir)?;
    } else if lower.ends_with(".zip") {
        extract_zip_safe(bytes, dest_dir)?;
    } else {
        let safe_name = sanitize_relative_path(Path::new(entrypoint_name))?;
        let out_path = dest_dir.join(safe_name);
        if let Some(parent) = out_path.parent() {
            fs::create_dir_all(parent)?;
        }
        fs::write(&out_path, bytes)?;
        mark_executable(&out_path)?;
    }

    let entrypoint_path = find_entrypoint(dest_dir, entrypoint_name)
        .ok_or_else(|| InstallError::EntrypointNotFound(entrypoint_name.to_string()))?;
    mark_executable(&entrypoint_path)?;

    Ok(InstalledArtifact {
        entrypoint_path,
        sha256: expected_sha256.trim().to_ascii_lowercase(),
        bytes_downloaded: bytes.len(),
    })
}

/// Install the platform-appropriate binary declared in a `PluginManifest`.
pub async fn install_plugin_from_manifest(
    manifest: &PluginManifest,
    dest_dir: &Path,
    bus: Option<&EventBus>,
) -> Result<InstalledArtifact, InstallError> {
    let bin = manifest
        .runtime
        .binary
        .as_ref()
        .ok_or_else(|| InstallError::Archive("manifest has no runtime.binary".to_string()))?;
    let plat = current_platform_key();
    let artifact = bin
        .artifacts
        .get(&plat)
        .ok_or_else(|| InstallError::UnsupportedPlatform(plat.clone()))?;

    let installed =
        install_artifact_from_url(&artifact.url, &artifact.sha256, dest_dir, &bin.entrypoint)
            .await?;

    if let Some(bus) = bus {
        bus.publish_with_payload(
            Actor::Plugin,
            EventKind::PluginInstalled,
            format!(
                "Installed verified plugin '{}' ({plat}, {} bytes)",
                manifest.id, installed.bytes_downloaded
            ),
            json!({
                "plugin_id": manifest.id,
                "platform": plat,
                "sha256": installed.sha256,
                "entrypoint": installed.entrypoint_path.display().to_string(),
            }),
        );
    }
    Ok(installed)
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
        let out_path = dest_dir.join(&rel);
        if entry_type.is_dir() {
            fs::create_dir_all(&out_path)?;
        } else {
            if let Some(parent) = out_path.parent() {
                fs::create_dir_all(parent)?;
            }
            write_bounded_entry(&mut entry, &out_path, &mut total_extracted, compressed_len)?;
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
        if file.is_symlink() {
            return Err(InstallError::ArchiveEscape(format!(
                "disallowed symlink in zip: {}",
                file.name()
            )));
        }
        if file.name().contains('\\') {
            return Err(InstallError::ArchiveEscape(format!(
                "disallowed backslash path in zip: {}",
                file.name()
            )));
        }
        if file.size() > MAX_SINGLE_FILE_BYTES {
            return Err(InstallError::ArchiveLimitExceeded(format!(
                "zip entry '{}' declared size {} exceeds limit of {MAX_SINGLE_FILE_BYTES} bytes",
                file.name(),
                file.size()
            )));
        }
        let rel = sanitize_relative_path(Path::new(file.name()))?;
        let out_path = dest_dir.join(&rel);
        if file.is_dir() {
            fs::create_dir_all(&out_path)?;
        } else {
            if let Some(parent) = out_path.parent() {
                fs::create_dir_all(parent)?;
            }
            write_bounded_entry(&mut file, &out_path, &mut total_extracted, compressed_len)?;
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
    let args = render_and_gate_action_args(manifest, action_name, params, policy, approved)?;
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

fn sanitize_relative_path(raw: &Path) -> Result<PathBuf, InstallError> {
    if raw.to_string_lossy().contains('\\') {
        return Err(InstallError::ArchiveEscape(format!(
            "disallowed backslash in archive path: {}",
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

fn find_entrypoint(root: &Path, name: &str) -> Option<PathBuf> {
    let direct = root.join(name);
    if direct.is_file() {
        return Some(direct);
    }
    #[cfg(windows)]
    {
        let exe = root.join(format!("{name}.exe"));
        if exe.is_file() {
            return Some(exe);
        }
    }
    let entries = fs::read_dir(root).ok()?;
    for entry in entries.flatten() {
        let path = entry.path();
        if path.is_file()
            && path
                .file_name()
                .and_then(|n| n.to_str())
                .is_some_and(|n| n == name || n == format!("{name}.exe"))
        {
            return Some(path);
        }
        if path.is_dir()
            && let Some(found) = find_entrypoint(&path, name)
        {
            return Some(found);
        }
    }
    None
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
    fn artifact_url_validation_requires_https_except_loopback() {
        assert!(validate_artifact_url("https://releases.example.com/tool.tar.gz").is_ok());
        assert!(validate_artifact_url("http://127.0.0.1:8080/tool.tar.gz").is_ok());
        assert!(validate_artifact_url("http://localhost:8080/tool.tar.gz").is_ok());
        assert!(matches!(
            validate_artifact_url("http://releases.example.com/tool.tar.gz"),
            Err(InstallError::InsecureUrl(_))
        ));
        assert!(matches!(
            validate_artifact_url("file:///etc/passwd"),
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
