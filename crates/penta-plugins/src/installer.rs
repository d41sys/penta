//! Real JIT plugin downloader, Ed25519 + SHA-256 verifier, zip-slip-proof archive extractor,
//! and OS-sandboxed Tier-1 executor with Luau output parsing.

use std::collections::BTreeMap;
use std::fs;
use std::io::{Cursor, Read};
use std::path::{Component, Path, PathBuf};

use flate2::read::GzDecoder;
use penta_core::{Actor, EventBus, EventKind};
use penta_policy::{
    SandboxBackend, SandboxProfile, ScopePolicy, run_sandboxed_command, verify_ed25519_hex,
};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use thiserror::Error;

use crate::luau::run_sandboxed_parser;
use crate::manifest::PluginManifest;
use crate::registry::{PluginRegistry, RegistryError, verify_sha256};
use crate::runner::{RunnerError, render_and_gate_action_args};

const MAX_ARTIFACT_BYTES: usize = 128 * 1024 * 1024;

#[derive(Debug, Error)]
pub enum InstallError {
    #[error("HTTP download failed: {0}")]
    Http(#[from] reqwest::Error),
    #[error("artifact exceeds safety limit of {0} bytes")]
    ArtifactTooLarge(usize),
    #[error("SHA-256 verification failed: {0}")]
    Checksum(#[from] RegistryError),
    #[error("Ed25519 signature verification failed: {0}")]
    Signature(String),
    #[error("archive security violation (zip-slip/symlink blocked): {0}")]
    ArchiveEscape(String),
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

/// Download a plugin artifact over HTTP(S), verify its SHA-256 digest before touching disk,
/// safely extract `.tar.gz` / `.zip` / raw binary into `dest_dir`, and locate `entrypoint_name`.
pub async fn install_artifact_from_url(
    url: &str,
    expected_sha256: &str,
    dest_dir: &Path,
    entrypoint_name: &str,
) -> Result<InstalledArtifact, InstallError> {
    let client = reqwest::Client::builder()
        .timeout(std::time::Duration::from_secs(60))
        .user_agent("Penta-JIT-Installer/0.2")
        .build()?;
    let resp = client.get(url).send().await?.error_for_status()?;
    let bytes = resp.bytes().await?;
    if bytes.len() > MAX_ARTIFACT_BYTES {
        return Err(InstallError::ArtifactTooLarge(MAX_ARTIFACT_BYTES));
    }

    install_artifact_bytes(url, &bytes, expected_sha256, dest_dir, entrypoint_name)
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

/// Extract a `.tar.gz` archive strictly inside `dest_dir`, blocking zip-slip traversal,
/// absolute paths, symlinks, hardlinks, and device nodes.
pub fn extract_tar_gz_safe(
    archive_bytes: &[u8],
    dest_dir: &Path,
) -> Result<Vec<PathBuf>, InstallError> {
    fs::create_dir_all(dest_dir)?;
    let gz = GzDecoder::new(Cursor::new(archive_bytes));
    let mut archive = tar::Archive::new(gz);
    let mut extracted = Vec::new();

    for entry_res in archive
        .entries()
        .map_err(|e| InstallError::Archive(e.to_string()))?
    {
        let mut entry = entry_res.map_err(|e| InstallError::Archive(e.to_string()))?;
        let entry_type = entry.header().entry_type();
        if entry_type.is_symlink()
            || entry_type.is_hard_link()
            || entry_type.is_block_special()
            || entry_type.is_character_special()
            || entry_type.is_fifo()
        {
            return Err(InstallError::ArchiveEscape(format!(
                "disallowed tar entry type: {entry_type:?}"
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
        } else if entry_type.is_file() {
            if let Some(parent) = out_path.parent() {
                fs::create_dir_all(parent)?;
            }
            let mut buf = Vec::new();
            entry
                .read_to_end(&mut buf)
                .map_err(|e| InstallError::Archive(e.to_string()))?;
            fs::write(&out_path, &buf)?;
            extracted.push(out_path);
        }
    }
    Ok(extracted)
}

/// Extract a `.zip` archive strictly inside `dest_dir`, blocking zip-slip traversal,
/// absolute paths, and symlink entries.
pub fn extract_zip_safe(
    archive_bytes: &[u8],
    dest_dir: &Path,
) -> Result<Vec<PathBuf>, InstallError> {
    fs::create_dir_all(dest_dir)?;
    let mut archive = zip::ZipArchive::new(Cursor::new(archive_bytes))
        .map_err(|e| InstallError::Archive(e.to_string()))?;
    let mut extracted = Vec::new();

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
        let rel = sanitize_relative_path(Path::new(file.name()))?;
        let out_path = dest_dir.join(&rel);
        if file.is_dir() {
            fs::create_dir_all(&out_path)?;
        } else {
            if let Some(parent) = out_path.parent() {
                fs::create_dir_all(parent)?;
            }
            let mut buf = Vec::new();
            file.read_to_end(&mut buf)
                .map_err(|e| InstallError::Archive(e.to_string()))?;
            fs::write(&out_path, &buf)?;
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
