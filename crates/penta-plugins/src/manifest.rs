//! Declarative `plugin.yaml` schema, validation, and `GUIDE.md` loader (`docs/PLUGIN-SPEC.md`).

use std::collections::BTreeMap;
use std::fs;
use std::path::Path;

use penta_policy::ActionRisk;
use serde::{Deserialize, Serialize};
use thiserror::Error;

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

impl PluginManifest {
    pub fn load_from_dir(dir: impl AsRef<Path>) -> Result<(Self, String), ManifestError> {
        let dir = dir.as_ref();
        let raw = fs::read_to_string(dir.join("plugin.yaml"))?;
        let manifest: Self = serde_yaml_ng::from_str(&raw)?;
        manifest.validate()?;
        let guide = fs::read_to_string(dir.join(&manifest.guide))?;
        Ok((manifest, guide))
    }

    pub fn validate(&self) -> Result<(), ManifestError> {
        if self.api_version != "penta/v1" {
            return Err(ManifestError::Invalid {
                id: self.id.clone(),
                reason: format!("unsupported apiVersion '{}'", self.api_version),
            });
        }
        if self.id.trim().is_empty() || self.name.trim().is_empty() {
            return Err(ManifestError::Invalid {
                id: self.id.clone(),
                reason: "id and name are required".to_string(),
            });
        }
        if self.summary.chars().count() > 120 {
            return Err(ManifestError::Invalid {
                id: self.id.clone(),
                reason: "summary must be concise (<= 120 chars)".to_string(),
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
                if let Some(bin) = &self.runtime.binary {
                    for (plat, art) in &bin.artifacts {
                        if !is_valid_sha256_hex(&art.sha256) {
                            return Err(ManifestError::Invalid {
                                id: self.id.clone(),
                                reason: format!(
                                    "platform '{plat}' sha256 must be a 64-character lowercase hex digest"
                                ),
                            });
                        }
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
        if self.guide.trim().is_empty() {
            return Err(ManifestError::Invalid {
                id: self.id.clone(),
                reason: "every plugin must provide a beginner GUIDE.md".to_string(),
            });
        }
        Ok(())
    }
}
