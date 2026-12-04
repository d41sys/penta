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
        if self.summary.len() > 140 {
            return Err(ManifestError::Invalid {
                id: self.id.clone(),
                reason: "summary must be concise (<= 140 chars)".to_string(),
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
                        if art.sha256.trim().is_empty() {
                            return Err(ManifestError::Invalid {
                                id: self.id.clone(),
                                reason: format!("missing sha256 digest for platform '{plat}'"),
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
                if !container.image.contains("@sha256:") {
                    return Err(ManifestError::Invalid {
                        id: self.id.clone(),
                        reason: "tier 2 container image must be pinned with @sha256: digest"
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
        if self.guide.trim().is_empty() {
            return Err(ManifestError::Invalid {
                id: self.id.clone(),
                reason: "every plugin must provide a beginner GUIDE.md".to_string(),
            });
        }
        Ok(())
    }
}
