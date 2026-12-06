//! Declarative `plugin.yaml` schema, validation, and `GUIDE.md` loader (`docs/PLUGIN-SPEC.md`).

use std::collections::BTreeMap;
use std::fs;
use std::path::{Component, Path, PathBuf};

use penta_policy::ActionRisk;
use serde::{Deserialize, Serialize};
use thiserror::Error;
use url::Url;

const ALLOWED_NETWORK_MODES: &[&str] = &["proxy_required", "none"];
const ALLOWED_FILESYSTEM_MODES: &[&str] = &["workspace_ro", "workspace_rw", "none"];
const ALLOWED_MCP_TRANSPORTS: &[&str] = &["stdio", "streamable-http", "sse"];

#[derive(Debug, Error)]
pub enum ManifestError {
    #[error("manifest I/O error: {0}")]
    Io(#[from] std::io::Error),
    #[error("manifest YAML parse error: {0}")]
    Yaml(#[from] serde_yaml_ng::Error),
    #[error("invalid plugin manifest '{id}': {reason}")]
    Invalid { id: String, reason: String },
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct SuggestTriggers {
    #[serde(default)]
    pub tech: Vec<String>,
    #[serde(default)]
    pub asset_types: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BinaryArtifact {
    pub url: String,
    pub sha256: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BinaryRuntime {
    pub entrypoint: String,
    #[serde(default)]
    pub artifacts: BTreeMap<String, BinaryArtifact>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct McpRuntime {
    pub transport: String,
    #[serde(default)]
    pub command: Vec<String>,
    #[serde(default)]
    pub url: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ContainerRuntime {
    pub image: String,
    #[serde(default)]
    pub entrypoint: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PluginRuntime {
    pub tier: u8,
    #[serde(default = "default_true")]
    pub ephemeral_supported: bool,
    #[serde(default = "default_network")]
    pub network: String,
    #[serde(default = "default_fs")]
    pub filesystem: String,
    #[serde(default)]
    pub binary: Option<BinaryRuntime>,
    #[serde(default)]
    pub mcp: Option<McpRuntime>,
    #[serde(default)]
    pub container: Option<ContainerRuntime>,
}

const fn default_true() -> bool {
    true
}

fn default_network() -> String {
    "proxy_required".to_string()
}

fn default_fs() -> String {
    "workspace_ro".to_string()
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ActionParam {
    #[serde(rename = "type")]
    pub param_type: String,
    #[serde(default)]
    pub required: bool,
    #[serde(default)]
    pub scope_checked: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ActionOutput {
    pub format: String,
    pub ingest_as: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PluginAction {
    pub name: String,
    pub description: String,
    pub risk: ActionRisk,
    #[serde(default)]
    pub args_template: Vec<String>,
    #[serde(default)]
    pub params: BTreeMap<String, ActionParam>,
    #[serde(default)]
    pub output: Option<ActionOutput>,
}

/// Full declarative plugin manifest (`plugin.yaml`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PluginManifest {
    #[serde(rename = "apiVersion")]
    pub api_version: String,
    pub id: String,
    pub name: String,
    pub version: String,
    pub summary: String,
    #[serde(default)]
    pub suite: Option<String>,
    pub license: String,
    #[serde(default)]
    pub capabilities: Vec<String>,
    #[serde(default)]
    pub suggest_when: SuggestTriggers,
    pub risk: ActionRisk,
    pub runtime: PluginRuntime,
    #[serde(default)]
    pub parser: Option<String>,
    #[serde(default)]
    pub actions: Vec<PluginAction>,
    pub guide: String,
}

fn is_valid_sha256_hex(digest: &str) -> bool {
    digest.len() == 64
        && digest
            .bytes()
            .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

fn extract_template_placeholders(arg: &str) -> Result<Vec<&str>, String> {
    let mut placeholders = Vec::new();
    let mut rest = arg;
    while let Some(start) = rest.find("{{") {
        let after_open = &rest[start + 2..];
        let Some(end) = after_open.find("}}") else {
            return Err(format!("unclosed template placeholder in '{arg}'"));
        };
        let name = after_open[..end].trim();
        if name.is_empty() {
            return Err(format!("empty template placeholder in '{arg}'"));
        }
        placeholders.push(name);
        rest = &after_open[end + 2..];
    }
    Ok(placeholders)
}

fn has_unsupported_archive_ext(url: &str) -> bool {
    let lower = url
        .split(['?', '#'])
        .next()
        .unwrap_or(url)
        .to_ascii_lowercase();
    [
        ".dmg", ".tar.bz2", ".tbz2", ".tar.xz", ".txz", ".pkg", ".msi", ".deb", ".rpm",
    ]
    .iter()
    .any(|ext| lower.ends_with(ext))
}

fn is_valid_plugin_id(id: &str) -> bool {
    let bytes = id.as_bytes();
    if bytes.is_empty() || bytes.len() > 64 {
        return false;
    }
    if !matches!(bytes[0], b'a'..=b'z' | b'0'..=b'9') {
        return false;
    }
    bytes
        .iter()
        .all(|b| matches!(b, b'a'..=b'z' | b'0'..=b'9' | b'_' | b'-'))
}

fn has_windows_drive_prefix(raw: &str) -> bool {
    let bytes = raw.as_bytes();
    bytes.len() >= 2 && bytes[0].is_ascii_alphabetic() && bytes[1] == b':'
}

fn validate_strict_relative_path(raw: &str, field: &str) -> Result<(), String> {
    if raw.trim().is_empty() {
        return Err(format!("{field} must not be empty"));
    }
    if raw != raw.trim() {
        return Err(format!(
            "{field} must not have leading or trailing whitespace"
        ));
    }
    if raw.chars().any(char::is_control) {
        return Err(format!(
            "{field} must not contain control characters or NUL bytes"
        ));
    }
    if raw.contains('\\') {
        return Err(format!("{field} must not contain backslashes"));
    }
    if raw.starts_with('/') || raw.ends_with('/') {
        return Err(format!(
            "{field} must be a relative file path without leading or trailing '/'"
        ));
    }
    if has_windows_drive_prefix(raw) {
        return Err(format!("{field} must not contain a drive prefix"));
    }
    if raw.split('/').any(str::is_empty) {
        return Err(format!("{field} must not contain empty path segments"));
    }

    let mut has_normal = false;
    for comp in Path::new(raw).components() {
        match comp {
            Component::Normal(_) => has_normal = true,
            Component::CurDir => {}
            Component::ParentDir | Component::RootDir | Component::Prefix(_) => {
                return Err(format!(
                    "{field} must be a strict relative path without '..' or root/prefix components"
                ));
            }
        }
    }
    if !has_normal {
        return Err(format!("{field} must reference a file path"));
    }
    Ok(())
}

fn validate_binary_entrypoint(entrypoint: &str) -> Result<(), String> {
    validate_strict_relative_path(entrypoint, "runtime.binary.entrypoint")?;
    if !entrypoint
        .chars()
        .all(|c| c.is_ascii_alphanumeric() || matches!(c, '/' | '.' | '_' | '-'))
    {
        return Err(
            "runtime.binary.entrypoint may only contain ASCII letters, digits, '/', '.', '_', and '-'"
                .to_string(),
        );
    }
    Ok(())
}

fn validate_artifact_url(plat: &str, raw_url: &str) -> Result<(), String> {
    if raw_url.trim().is_empty()
        || raw_url != raw_url.trim()
        || raw_url.chars().any(char::is_control)
    {
        return Err(format!(
            "platform '{plat}' archive URL must be a valid HTTPS URL without whitespace or control characters"
        ));
    }
    let Some(after_scheme) = raw_url.strip_prefix("https://") else {
        return Err(format!(
            "platform '{plat}' archive URL '{raw_url}' must use the https:// scheme"
        ));
    };
    if after_scheme.is_empty() || after_scheme.starts_with(['/', '\\']) {
        return Err(format!(
            "platform '{plat}' archive URL '{raw_url}' must include a non-empty host"
        ));
    }
    let parsed = Url::parse(raw_url).map_err(|e| {
        format!("platform '{plat}' archive URL '{raw_url}' is not a valid URL: {e}")
    })?;
    if parsed.scheme() != "https" {
        return Err(format!(
            "platform '{plat}' archive URL '{raw_url}' must use the https scheme"
        ));
    }
    if parsed.host_str().is_none_or(str::is_empty) {
        return Err(format!(
            "platform '{plat}' archive URL '{raw_url}' must include a non-empty host"
        ));
    }
    if !parsed.username().is_empty() || parsed.password().is_some() {
        return Err(format!(
            "platform '{plat}' archive URL must not embed credentials"
        ));
    }
    Ok(())
}

fn resolve_contained_guide_path(
    canonical_dir: &Path,
    manifest: &PluginManifest,
) -> Result<PathBuf, ManifestError> {
    let mut current = canonical_dir.to_path_buf();
    for comp in Path::new(&manifest.guide).components() {
        match comp {
            Component::Normal(part) => {
                current.push(part);
                let meta = fs::symlink_metadata(&current)?;
                if meta.file_type().is_symlink() {
                    return Err(ManifestError::Invalid {
                        id: manifest.id.clone(),
                        reason: format!(
                            "guide path '{}' must not traverse or point through a symlink",
                            manifest.guide
                        ),
                    });
                }
            }
            Component::CurDir => {}
            Component::ParentDir | Component::RootDir | Component::Prefix(_) => {
                return Err(ManifestError::Invalid {
                    id: manifest.id.clone(),
                    reason: format!("guide path '{}' escapes plugin directory", manifest.guide),
                });
            }
        }
    }

    let canonical_guide = fs::canonicalize(&current)?;
    if !canonical_guide.starts_with(canonical_dir) || canonical_guide == canonical_dir {
        return Err(ManifestError::Invalid {
            id: manifest.id.clone(),
            reason: format!(
                "guide path '{}' resolves outside plugin directory",
                manifest.guide
            ),
        });
    }
    if !canonical_guide.is_file() {
        return Err(ManifestError::Invalid {
            id: manifest.id.clone(),
            reason: format!("guide path '{}' must be a regular file", manifest.guide),
        });
    }
    Ok(canonical_guide)
}

impl PluginManifest {
    pub fn load_from_dir(dir: impl AsRef<Path>) -> Result<(Self, String), ManifestError> {
        let dir = dir.as_ref();
        let canonical_dir = fs::canonicalize(dir)?;
        let raw = fs::read_to_string(canonical_dir.join("plugin.yaml"))?;
        let manifest: Self = serde_yaml_ng::from_str(&raw)?;
        manifest.validate()?;
        let canonical_guide = resolve_contained_guide_path(&canonical_dir, &manifest)?;
        let guide = fs::read_to_string(&canonical_guide)?;
        Ok((manifest, guide))
    }

    pub fn validate(&self) -> Result<(), ManifestError> {
        if self.api_version != "penta/v1" {
            return Err(ManifestError::Invalid {
                id: self.id.clone(),
                reason: format!("unsupported apiVersion '{}'", self.api_version),
            });
        }
        if !is_valid_plugin_id(&self.id) {
            return Err(ManifestError::Invalid {
                id: self.id.clone(),
                reason: "id must be 1..=64 ASCII characters starting with [a-z0-9] and containing only [a-z0-9_-]".to_string(),
            });
        }
        if self.name.trim().is_empty() {
            return Err(ManifestError::Invalid {
                id: self.id.clone(),
                reason: "name is required".to_string(),
            });
        }
        if self.summary.chars().count() > 120 {
            return Err(ManifestError::Invalid {
                id: self.id.clone(),
                reason: "summary must be concise (<= 120 chars)".to_string(),
            });
        }
        if !ALLOWED_NETWORK_MODES.contains(&self.runtime.network.as_str()) {
            return Err(ManifestError::Invalid {
                id: self.id.clone(),
                reason: format!(
                    "unsupported runtime.network '{}' (expected one of: {})",
                    self.runtime.network,
                    ALLOWED_NETWORK_MODES.join(", ")
                ),
            });
        }
        if !ALLOWED_FILESYSTEM_MODES.contains(&self.runtime.filesystem.as_str()) {
            return Err(ManifestError::Invalid {
                id: self.id.clone(),
                reason: format!(
                    "unsupported runtime.filesystem '{}' (expected one of: {})",
                    self.runtime.filesystem,
                    ALLOWED_FILESYSTEM_MODES.join(", ")
                ),
            });
        }
        match self.runtime.tier {
            1 => {
                if self.runtime.binary.is_none() && self.runtime.mcp.is_none() {
                    return Err(ManifestError::Invalid {
                        id: self.id.clone(),
                        reason: "tier 1 plugin must declare either runtime.binary or runtime.mcp"
                            .to_string(),
                    });
                }
            }
            2 => {
                let Some(container) = &self.runtime.container else {
                    return Err(ManifestError::Invalid {
                        id: self.id.clone(),
                        reason: "tier 2 plugin must declare runtime.container".to_string(),
                    });
                };
                let valid_pin =
                    container
                        .image
                        .split_once("@sha256:")
                        .is_some_and(|(img, digest)| {
                            !img.trim().is_empty() && is_valid_sha256_hex(digest)
                        });
                if !valid_pin {
                    return Err(ManifestError::Invalid {
                        id: self.id.clone(),
                        reason:
                            "tier 2 container image must be pinned with @sha256:<64-lowercase-hex>"
                                .to_string(),
                    });
                }
            }
            other => {
                return Err(ManifestError::Invalid {
                    id: self.id.clone(),
                    reason: format!("unsupported runtime.tier {other} (expected 1 or 2)"),
                });
            }
        }
        if let Some(bin) = &self.runtime.binary {
            validate_binary_entrypoint(&bin.entrypoint).map_err(|reason| {
                ManifestError::Invalid {
                    id: self.id.clone(),
                    reason,
                }
            })?;
            for (plat, art) in &bin.artifacts {
                if !is_valid_sha256_hex(&art.sha256) {
                    return Err(ManifestError::Invalid {
                        id: self.id.clone(),
                        reason: format!(
                            "platform '{plat}' sha256 must be a 64-character lowercase hex digest"
                        ),
                    });
                }
                validate_artifact_url(plat, &art.url).map_err(|reason| ManifestError::Invalid {
                    id: self.id.clone(),
                    reason,
                })?;
                if has_unsupported_archive_ext(&art.url) {
                    return Err(ManifestError::Invalid {
                        id: self.id.clone(),
                        reason: format!(
                            "platform '{plat}' archive URL '{}' uses an unsupported installer format (use .tar.gz, .tgz, .zip, raw binary, or Tier 2 container)",
                            art.url
                        ),
                    });
                }
            }
        }
        if let Some(mcp) = &self.runtime.mcp
            && !ALLOWED_MCP_TRANSPORTS.contains(&mcp.transport.as_str())
        {
            return Err(ManifestError::Invalid {
                id: self.id.clone(),
                reason: format!(
                    "unsupported runtime.mcp.transport '{}' (expected one of: {})",
                    mcp.transport,
                    ALLOWED_MCP_TRANSPORTS.join(", ")
                ),
            });
        }
        for action in &self.actions {
            for arg in &action.args_template {
                let placeholders = extract_template_placeholders(arg).map_err(|reason| {
                    ManifestError::Invalid {
                        id: self.id.clone(),
                        reason: format!("action '{}': {reason}", action.name),
                    }
                })?;
                for param in placeholders {
                    if !action.params.contains_key(param) {
                        return Err(ManifestError::Invalid {
                            id: self.id.clone(),
                            reason: format!(
                                "action '{}' references undeclared parameter '{{{{{param}}}}}'",
                                action.name
                            ),
                        });
                    }
                }
            }
        }
        validate_strict_relative_path(&self.guide, "guide").map_err(|reason| {
            ManifestError::Invalid {
                id: self.id.clone(),
                reason,
            }
        })?;
        Ok(())
    }
}
